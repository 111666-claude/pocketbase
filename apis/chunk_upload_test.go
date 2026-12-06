package apis_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
)

// -------------------------------------------------------------------
// helpers
// -------------------------------------------------------------------

func chunkSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// chunkFixture is the fixed 3-chunk file used by the verification scenario:
// 12345 deterministic bytes split with chunkSize 5000 -> [5000, 5000, 2345].
func chunkFixture() (data []byte, chunkSize int64, chunks [][]byte) {
	data = make([]byte, 12345)
	for i := range data {
		data[i] = byte((i*31 + 7) & 0xff)
	}
	chunkSize = 5000
	chunks = [][]byte{data[0:5000], data[5000:10000], data[10000:12345]}
	return data, chunkSize, chunks
}

func chunkStrPtr(s string) *string { return &s }

type chunkTestEnv struct {
	t       *testing.T
	app     *tests.TestApp
	server  *httptest.Server
	client  *http.Client
	baseURL string
	dataDir string

	superToken string
	userToken  string
	user2Token string
	userID     string
	user2ID    string
}

func newChunkTestEnv(t *testing.T, ttlSeconds int, configure func(col *core.Collection)) *chunkTestEnv {
	t.Helper()

	if ttlSeconds > 0 {
		t.Setenv("PB_CHUNK_UPLOAD_TTL", fmt.Sprintf("%d", ttlSeconds))
	}

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatalf("NewTestApp: %v", err)
	}
	t.Cleanup(func() { app.Cleanup() })

	col := core.NewBaseCollection("chunk_e2e")
	col.Fields.Add(&core.FileField{
		Name:      "doc",
		MaxSize:   64 << 20,
		MaxSelect: 1,
	})
	if configure != nil {
		configure(col)
	}
	if err := app.Save(col); err != nil {
		t.Fatalf("save chunk collection: %v", err)
	}

	// Use the seeded test accounts and mint fresh tokens for this app instance.
	super, err := app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		t.Fatalf("find superuser: %v", err)
	}
	superToken, err := super.NewAuthToken()
	if err != nil {
		t.Fatalf("super token: %v", err)
	}

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatalf("find user: %v", err)
	}
	userToken, err := user.NewAuthToken()
	if err != nil {
		t.Fatalf("user token: %v", err)
	}

	user2, err := app.FindAuthRecordByEmail("users", "test2@example.com")
	if err != nil {
		t.Fatalf("find user2: %v", err)
	}
	user2Token, err := user2.NewAuthToken()
	if err != nil {
		t.Fatalf("user2 token: %v", err)
	}

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return &chunkTestEnv{
		t:          t,
		app:        app,
		server:     server,
		client:     server.Client(),
		baseURL:    server.URL,
		dataDir:    app.DataDir(),
		superToken: superToken,
		userToken:  userToken,
		user2Token: user2Token,
		userID:     user.Id,
		user2ID:    user2.Id,
	}
}

func (env *chunkTestEnv) apiURL(format string, args ...any) string {
	return env.baseURL + "/api/files/chunk-sessions" + fmt.Sprintf(format, args...)
}

// jsonRequest performs a JSON API request and returns the status and parsed body.
func (env *chunkTestEnv) jsonRequest(method, url, token string, body any) (int, map[string]any, []byte) {
	env.t.Helper()

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			env.t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		env.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}

	res, err := env.client.Do(req)
	if err != nil {
		env.t.Fatalf("request %s %s: %v", method, url, err)
	}
	defer res.Body.Close()

	raw, _ := io.ReadAll(res.Body)
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)

	return res.StatusCode, parsed, raw
}

func (env *chunkTestEnv) createSession(token string, req map[string]any) (int, map[string]any) {
	status, parsed, _ := env.jsonRequest(http.MethodPost, env.apiURL(""), token, req)
	return status, parsed
}

// putChunk uploads a raw chunk with the given checksum.
func (env *chunkTestEnv) putChunk(token, sessionID string, index int, chunkSHA string, b []byte) (int, map[string]any) {
	env.t.Helper()

	u := env.apiURL("/%s/chunks/%d?sha256=%s", sessionID, index, chunkSHA)

	req, err := http.NewRequest(http.MethodPut, u, bytes.NewReader(b))
	if err != nil {
		env.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if token != "" {
		req.Header.Set("Authorization", token)
	}

	res, err := env.client.Do(req)
	if err != nil {
		env.t.Fatalf("put chunk %d: %v", index, err)
	}
	defer res.Body.Close()

	raw, _ := io.ReadAll(res.Body)
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)

	return res.StatusCode, parsed
}

// abortChunkMidStream opens a raw TCP connection, sends the chunk request
// headers with the full Content-Length, writes only `sent` bytes and then
// drops the connection — simulating a weak-network interruption.
func (env *chunkTestEnv) abortChunkMidStream(sessionID string, index int, chunkSHA string, totalLen, sent int) {
	env.t.Helper()

	u, err := url.Parse(env.baseURL)
	if err != nil {
		env.t.Fatal(err)
	}

	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		env.t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	reqLine := fmt.Sprintf(
		"PUT /api/files/chunk-sessions/%s/chunks/%d?sha256=%s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n",
		sessionID, index, chunkSHA, u.Host, totalLen,
	)

	if _, err := conn.Write([]byte(reqLine)); err != nil {
		env.t.Fatalf("write headers: %v", err)
	}
	if _, err := conn.Write(make([]byte, sent)); err != nil {
		env.t.Fatalf("write partial body: %v", err)
	}
	// Hard drop: close the socket without reading any response.
	if err := conn.Close(); err != nil {
		env.t.Logf("close abort conn: %v", err)
	}
}

func (env *chunkTestEnv) sessionDir(sessionID string) string {
	return filepath.Join(env.dataDir, "chunk_uploads", sessionID)
}

func (env *chunkTestEnv) waitForPathGone(rel string, timeout time.Duration) {
	env.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(env.dataDir, "chunk_uploads", rel)); os.IsNotExist(err) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	env.t.Fatalf("path %s was not removed within %s", rel, timeout)
}

func walkFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return files
}

// contentFiles returns the actual stored content files under root, excluding
// the local blob driver's ".attrs" metadata sidecars and generated thumbs.
func contentFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, f := range walkFiles(t, root) {
		base := filepath.Base(f)
		if strings.HasSuffix(base, ".attrs") {
			continue
		}
		rel, _ := filepath.Rel(root, f)
		if strings.HasPrefix(filepath.ToSlash(rel), "thumbs_") {
			continue
		}
		files = append(files, f)
	}
	return files
}

func (env *chunkTestEnv) downloadFile(collectionName, recordID, filename, token string) (int, []byte) {
	env.t.Helper()

	u := fmt.Sprintf("%s/api/files/%s/%s/%s", env.baseURL, collectionName, recordID, url.PathEscape(filename))
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	if token != "" {
		req.Header.Set("Authorization", token)
	}

	res, err := env.client.Do(req)
	if err != nil {
		env.t.Fatalf("download: %v", err)
	}
	defer res.Body.Close()

	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

// -------------------------------------------------------------------
// headline scenario: fixed 3 chunks, out-of-order + retransmit +
// mid-transfer disconnect, concurrent finalize once, byte/record/temp checks
// -------------------------------------------------------------------

func TestChunkUploadHTTPFixedThreeChunksScenario(t *testing.T) {
	t.Parallel()

	env := newChunkTestEnv(t, 0, nil)
	data, chunkSize, chunks := chunkFixture()
	fullSHA := chunkSHA256(data)
	chunkSHAs := []string{chunkSHA256(chunks[0]), chunkSHA256(chunks[1]), chunkSHA256(chunks[2])}

	// 1. Create the session (superuser; collection rules are nil => superuser only).
	status, created := env.createSession(env.superToken, map[string]any{
		"collection": "chunk_e2e",
		"field":      "doc",
		"filename":   "fixed-3chunk.dat",
		"size":       len(data),
		"chunkSize":  chunkSize,
		"sha256":     fullSHA,
	})
	if status != http.StatusCreated {
		t.Fatalf("create session status=%d body=%v", status, created)
	}

	sessionID, _ := created["id"].(string)
	if sessionID == "" {
		t.Fatalf("missing session id in response: %v", created)
	}
	if chunksCount, _ := created["chunks"].(float64); int(chunksCount) != 3 {
		t.Fatalf("expected 3 chunks in create response, got %v", created["chunks"])
	}
	if _, ok := created["expiresAt"].(string); !ok {
		t.Fatalf("expected expiresAt in response: %v", created)
	}
	t.Logf("created session %s (expires %v)", sessionID, created["expiresAt"])

	// 2. Mid-transfer interruption of chunk 0: declare 5000 bytes, send 2000, drop.
	env.abortChunkMidStream(sessionID, 0, chunkSHAs[0], len(chunks[0]), 2000)

	// Wait for the server to process the broken body and remove the in-progress
	// temp chunk (the manager deletes <i>.tmp on any read error).
	tmpPath := filepath.Join(env.sessionDir(sessionID), "chunks", "0.tmp")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(tmpPath); os.IsNotExist(err) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("interrupted chunk temp file should be cleaned up (err=%v)", err)
	}

	// The interrupted chunk must not appear as received and no .part may exist.
	st, statusBody, _ := env.jsonRequest(http.MethodGet, env.apiURL("/%s", sessionID), env.superToken, nil)
	if st != http.StatusOK {
		t.Fatalf("status after abort: %d %v", st, statusBody)
	}
	missing, _ := statusBody["missingChunks"].([]any)
	foundZero := false
	for _, m := range missing {
		if m == float64(0) {
			foundZero = true
		}
	}
	if !foundZero {
		t.Fatalf("expected chunk 0 to be missing after abort, got %v", statusBody["missingChunks"])
	}
	if _, err := os.Stat(filepath.Join(env.sessionDir(sessionID), "chunks", "0.part")); !os.IsNotExist(err) {
		t.Fatalf("interrupted chunk must not leave a 0.part file (err=%v)", err)
	}

	// 3. Out-of-order uploads with repeated retransmission.
	if st, ack := env.putChunk(env.superToken, sessionID, 1, chunkSHAs[1], chunks[1]); st != http.StatusOK || ack["duplicate"] == true {
		t.Fatalf("upload chunk 1: status=%d ack=%v", st, ack)
	}

	if st, ack := env.putChunk(env.superToken, sessionID, 1, chunkSHAs[1], chunks[1]); st != http.StatusOK || ack["duplicate"] != true {
		t.Fatalf("retransmit chunk 1 must be idempotent duplicate: status=%d ack=%v", st, ack)
	}

	if st, ack := env.putChunk(env.superToken, sessionID, 2, chunkSHAs[2], chunks[2]); st != http.StatusOK {
		t.Fatalf("upload chunk 2: status=%d ack=%v", st, ack)
	}

	// Retransmit chunk 1 a third time (still idempotent).
	if st, ack := env.putChunk(env.superToken, sessionID, 1, chunkSHAs[1], chunks[1]); st != http.StatusOK || ack["duplicate"] != true {
		t.Fatalf("third chunk 1 submit must be duplicate: status=%d ack=%v", st, ack)
	}

	// 4. Retry the interrupted chunk 0 in full.
	if st, ack := env.putChunk(env.superToken, sessionID, 0, chunkSHAs[0], chunks[0]); st != http.StatusOK || ack["duplicate"] == true {
		t.Fatalf("retry chunk 0 after disconnect: status=%d ack=%v", st, ack)
	}

	// Status must show all chunks received.
	st, body, _ := env.jsonRequest(http.MethodGet, env.apiURL("/%s", sessionID), env.superToken, nil)
	if st != http.StatusOK {
		t.Fatalf("final status: %d %v", st, body)
	}
	received, _ := body["receivedChunks"].([]any)
	if len(received) != 3 {
		t.Fatalf("expected 3 received chunks, got %v", body["receivedChunks"])
	}
	if missingNow, _ := body["missingChunks"].([]any); len(missingNow) != 0 {
		t.Fatalf("expected no missing chunks, got %v", body["missingChunks"])
	}

	// A conflicting checksum for an accepted index must be rejected with 409.
	conflict := append([]byte(nil), chunks[1]...)
	conflict[0] ^= 0xff
	st, _ = env.putChunk(env.superToken, sessionID, 1, chunkSHA256(conflict), conflict)
	if st != http.StatusConflict {
		t.Fatalf("conflicting chunk checksum expected 409, got %d", st)
	}

	// 5. Concurrent finalize: exactly one succeeds.
	const finalizers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	statuses := make([]int, finalizers)
	bodies := make([]map[string]any, finalizers)

	for i := 0; i < finalizers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			statuses[i], bodies[i], _ = env.jsonRequest(
				http.MethodPost, env.apiURL("/%s/finalize", sessionID), env.superToken, map[string]any{},
			)
		}(i)
	}
	close(start)
	wg.Wait()

	successCount, conflictCount := 0, 0
	var winner map[string]any
	for i, code := range statuses {
		switch code {
		case http.StatusCreated:
			successCount++
			winner = bodies[i]
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("concurrent finalize #%d returned unexpected status %d body=%v", i, code, bodies[i])
		}
	}
	if successCount != 1 || conflictCount != finalizers-1 {
		t.Fatalf("concurrent finalize: expected 1x201 + %dx409, got %dx201 + %dx409 (all=%v)",
			finalizers-1, successCount, conflictCount, statuses)
	}
	if winner == nil {
		t.Fatal("no winning finalize response")
	}

	recordID, _ := winner["id"].(string)
	docName, _ := winner["doc"].(string)
	if recordID == "" || docName == "" {
		t.Fatalf("winning record missing id/doc: %v", winner)
	}
	t.Logf("finalized record %s file %s", recordID, docName)

	// The losing finalize responses should point at the committed record.
	for i, code := range statuses {
		if code == http.StatusConflict {
			if rid, _ := bodies[i]["data"].(map[string]any)["recordId"].(string); rid != recordID {
				t.Fatalf("loser #%d conflict data recordId=%v want %s", i, bodies[i]["data"], recordID)
			}
		}
	}

	// 6. Record count: exactly one record in the collection.
	records, err := env.app.FindRecordsByFilter("chunk_e2e", "", "", 100, 0)
	if err != nil {
		t.Fatalf("count records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected exactly 1 record, got %d", len(records))
	}
	if records[0].Id != recordID {
		t.Fatalf("record id mismatch: db=%s response=%s", records[0].Id, recordID)
	}

	// 7. Final bytes via the public file download route must match the fixture.
	dlStatus, downloaded := env.downloadFile("chunk_e2e", recordID, docName, env.superToken)
	if dlStatus != http.StatusOK {
		t.Fatalf("download status=%d", dlStatus)
	}
	if !bytes.Equal(downloaded, data) {
		t.Fatalf("downloaded bytes mismatch: got %d bytes sha=%s, want %d bytes sha=%s",
			len(downloaded), chunkSHA256(downloaded), len(data), fullSHA)
	}

	// The on-disk storage layout uses the collection id (not its name).
	collection, err := env.app.FindCachedCollectionByNameOrId("chunk_e2e")
	if err != nil || collection == nil {
		t.Fatalf("find chunk_e2e collection: %v", err)
	}

	// And the bytes on disk in the record storage path must match too.
	storageFile := filepath.Join(env.dataDir, "storage", collection.Id, recordID, docName)
	onDisk, err := os.ReadFile(storageFile)
	if err != nil {
		t.Fatalf("read stored file %s: %v", storageFile, err)
	}
	if !bytes.Equal(onDisk, data) {
		t.Fatalf("stored bytes mismatch: %d vs %d", len(onDisk), len(data))
	}

	// The record storage directory must contain exactly the one final content
	// file (the local blob driver also keeps a ".attrs" metadata sidecar).
	storageDir := filepath.Join(env.dataDir, "storage", collection.Id, recordID)
	storageFiles := contentFiles(t, storageDir)
	if len(storageFiles) != 1 || filepath.Base(storageFiles[0]) != docName {
		t.Fatalf("storage dir contents = %v, want only %s", storageFiles, docName)
	}

	// 8. Temp directory verification: session chunks/assembled are gone and
	// the manifest records completion.
	sessionDir := env.sessionDir(sessionID)
	entries, err := os.ReadDir(sessionDir)
	if err != nil {
		t.Fatalf("read session dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "session.json" {
			t.Fatalf("session dir should contain only session.json after commit, found %s", e.Name())
		}
	}

	manifestRaw, err := os.ReadFile(filepath.Join(sessionDir, "session.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["status"] != "completed" {
		t.Fatalf("manifest status=%v want completed", manifest["status"])
	}
	if manifest["committedRecordId"] != recordID || manifest["committedFilename"] != docName {
		t.Fatalf("manifest commit info mismatch: %v", manifest)
	}

	// No chunk part/tmp or assembled file may remain anywhere under chunk_uploads.
	chunkRoot := filepath.Join(env.dataDir, "chunk_uploads")
	for _, f := range walkFiles(t, chunkRoot) {
		base := filepath.Base(f)
		if len(base) >= 5 && base[len(base)-5:] == ".part" {
			t.Fatalf("leftover chunk part file: %s", f)
		}
		if len(base) >= 4 && base[len(base)-4:] == ".tmp" {
			t.Fatalf("leftover chunk temp file: %s", f)
		}
		if base == "assembled" || base == "assembled.tmp" {
			t.Fatalf("leftover assembled file: %s", f)
		}
	}

	// 9. Half-files must not be downloadable through the file route: probing
	// the staging paths through /api/files must yield 404.
	probeURLs := []string{
		fmt.Sprintf("%s/api/files/chunk_uploads/%s/chunks/0.part", env.baseURL, sessionID),
		fmt.Sprintf("%s/api/files/chunk_e2e/%s/%s", env.baseURL, recordID, "0.part"),
	}
	for _, u := range probeURLs {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("Authorization", env.superToken)
		res, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("probe %s: %v", u, err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("probe %s expected 404, got %d", u, res.StatusCode)
		}
	}

	t.Logf("SCENARIO OK: %d bytes verified; records=%d; chunk temp cleaned; final file downloadable",
		len(data), len(records))
}

// -------------------------------------------------------------------
// permissions, field limits and type enforcement
// -------------------------------------------------------------------

func TestChunkUploadHTTPPermissionsAndLimits(t *testing.T) {
	t.Parallel()

	env := newChunkTestEnv(t, 0, func(col *core.Collection) {
		// Regular authenticated users may create; the field is tiny and
		// restricted to plain text to exercise size/type enforcement.
		col.CreateRule = chunkStrPtr(`@request.auth.id != ""`)
		col.UpdateRule = chunkStrPtr(`@request.auth.id != ""`)
		for _, f := range col.Fields {
			if ff, ok := f.(*core.FileField); ok && ff.Name == "doc" {
				ff.MaxSize = 1024
				ff.MimeTypes = []string{"text/plain"}
			}
		}
	})

	// Guest cannot create a session.
	if st, body := env.createSession("", map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "a.txt",
		"size": 10, "chunkSize": 10, "sha256": chunkSHA256([]byte("hello")),
	}); st != http.StatusForbidden {
		t.Fatalf("guest create expected 403, got %d body=%v", st, body)
	}

	// Declared size over the field MaxSize is rejected.
	if st, body := env.createSession(env.userToken, map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "big.txt",
		"size": 2048, "chunkSize": 2048, "sha256": chunkSHA256(make([]byte, 2048)),
	}); st != http.StatusBadRequest {
		t.Fatalf("oversize create expected 400, got %d body=%v", st, body)
	}

	// A valid small text session owned by user1.
	textPayload := []byte("hello chunked upload world\n")
	sessStatus, created := env.createSession(env.userToken, map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "note.txt",
		"size": len(textPayload), "chunkSize": len(textPayload),
		"sha256": chunkSHA256(textPayload),
	})
	if sessStatus != http.StatusCreated {
		t.Fatalf("user create session: %d %v", sessStatus, created)
	}
	sid, _ := created["id"].(string)

	if st, ack := env.putChunk(env.userToken, sid, 0, chunkSHA256(textPayload), textPayload); st != http.StatusOK {
		t.Fatalf("upload text chunk: %d %v", st, ack)
	}

	// Another authenticated user cannot access the session.
	for _, tc := range []struct {
		name   string
		method string
		url    string
	}{
		{"status", http.MethodGet, env.apiURL("/%s", sid)},
		{"finalize", http.MethodPost, env.apiURL("/%s/finalize", sid)},
		{"cancel", http.MethodDelete, env.apiURL("/%s", sid)},
	} {
		st, body, _ := env.jsonRequest(tc.method, tc.url, env.user2Token, map[string]any{})
		if st != http.StatusForbidden {
			t.Fatalf("user2 %s expected 403, got %d body=%v", tc.name, st, body)
		}
	}
	if st, _ := env.putChunk(env.user2Token, sid, 0, chunkSHA256(textPayload), textPayload); st != http.StatusForbidden {
		t.Fatalf("user2 putChunk expected 403, got %d", st)
	}

	// Owner cancels -> 204 and directory removed.
	st, _, _ := env.jsonRequest(http.MethodDelete, env.apiURL("/%s", sid), env.userToken, nil)
	if st != http.StatusNoContent {
		t.Fatalf("cancel expected 204, got %d", st)
	}
	env.waitForPathGone(filepath.Join("chunk_uploads", sid), 2*time.Second)

	// Mime type enforcement at finalize: binary content against text/plain.
	// The field MaxSize is 1024 bytes, so keep the payload within the limit.
	binary := make([]byte, 512)
	for i := range binary {
		binary[i] = byte((i*13 + 5) & 0xff)
	}
	mimeStatus, mimeSess := env.createSession(env.userToken, map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "binary.bin",
		"size": len(binary), "chunkSize": len(binary),
		"sha256": chunkSHA256(binary),
	})
	if mimeStatus != http.StatusCreated {
		t.Fatalf("mime session create: %d %v", mimeStatus, mimeSess)
	}
	mimeSID, _ := mimeSess["id"].(string)
	if st, ack := env.putChunk(env.userToken, mimeSID, 0, chunkSHA256(binary), binary); st != http.StatusOK {
		t.Fatalf("upload binary chunk: %d %v", st, ack)
	}

	st, body, _ := env.jsonRequest(http.MethodPost, env.apiURL("/%s/finalize", mimeSID), env.userToken, map[string]any{})
	if st != http.StatusBadRequest {
		t.Fatalf("mime violation finalize expected 400, got %d body=%v", st, body)
	}
	dataMap, _ := body["data"].(map[string]any)
	docErr, _ := dataMap["doc"].(map[string]any)
	if code, _ := docErr["code"].(string); code != "validation_invalid_mime_type" {
		t.Fatalf("expected validation_invalid_mime_type on doc, got data=%v", body["data"])
	}

	// Failed commit must purge the temp session and create no record.
	env.waitForPathGone(filepath.Join("chunk_uploads", mimeSID), 2*time.Second)
	records, err := env.app.FindRecordsByFilter("chunk_e2e", "", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("expected no records after rejected finalize, got %d", len(records))
	}
}

// -------------------------------------------------------------------
// update mode: existing record permissions and old-file replacement
// -------------------------------------------------------------------

func TestChunkUploadHTTPUpdateMode(t *testing.T) {
	t.Parallel()

	env := newChunkTestEnv(t, 0, nil)

	// Collection with update rule allowing any authenticated user; create is
	// superuser-only (CreateRule stays nil).
	updCol := core.NewBaseCollection("chunk_upd")
	updCol.Fields.Add(&core.FileField{Name: "doc", MaxSize: 1 << 20})
	updCol.UpdateRule = chunkStrPtr(`@request.auth.id != ""`)
	if err := env.app.Save(updCol); err != nil {
		t.Fatalf("save upd collection: %v", err)
	}

	// Seed a record as superuser (empty file field).
	rec := core.NewRecord(updCol)
	rec.Set("title", "before")
	if err := env.app.Save(rec); err != nil {
		t.Fatalf("seed record: %v", err)
	}
	recordID := rec.Id

	payload1 := []byte("first version content\n")
	payload2 := []byte("second version with different bytes\n")

	finalizeAsUser := func(payload []byte, filename string) (int, map[string]any, string) {
		sidStatus, sess := env.createSession(env.userToken, map[string]any{
			"collection": "chunk_upd", "field": "doc", "recordId": recordID,
			"filename": filename, "size": len(payload), "chunkSize": len(payload),
			"sha256": chunkSHA256(payload),
		})
		if sidStatus != http.StatusCreated {
			t.Fatalf("create update session: %d %v", sidStatus, sess)
		}
		sid, _ := sess["id"].(string)
		if st, ack := env.putChunk(env.userToken, sid, 0, chunkSHA256(payload), payload); st != http.StatusOK {
			t.Fatalf("put update chunk: %d %v", st, ack)
		}
		st, body, _ := env.jsonRequest(http.MethodPost, env.apiURL("/%s/finalize", sid), env.userToken, map[string]any{})
		return st, body, sid
	}

	// First update by the regular user (satisfies UpdateRule).
	st, body, _ := finalizeAsUser(payload1, "v1.txt")
	if st != http.StatusOK {
		t.Fatalf("user update finalize expected 200, got %d body=%v", st, body)
	}
	doc1, _ := body["doc"].(string)
	if doc1 == "" {
		t.Fatalf("update response missing doc: %v", body)
	}

	dl, got := env.downloadFile("chunk_upd", recordID, doc1, env.userToken)
	if dl != http.StatusOK || !bytes.Equal(got, payload1) {
		t.Fatalf("download v1: status=%d bytesMatch=%v", dl, bytes.Equal(got, payload1))
	}

	// Second update replaces the file; the old file must be deleted by the
	// FileField interceptor (single file field semantics).
	st, body, _ = finalizeAsUser(payload2, "v2.txt")
	if st != http.StatusOK {
		t.Fatalf("second update finalize expected 200, got %d body=%v", st, body)
	}
	doc2, _ := body["doc"].(string)
	if doc2 == "" || doc2 == doc1 {
		t.Fatalf("new doc filename expected to differ: doc1=%q doc2=%q", doc1, doc2)
	}

	dl, got = env.downloadFile("chunk_upd", recordID, doc2, env.userToken)
	if dl != http.StatusOK || !bytes.Equal(got, payload2) {
		t.Fatalf("download v2: status=%d bytesMatch=%v", dl, bytes.Equal(got, payload2))
	}

	storageDir := filepath.Join(env.dataDir, "storage", updCol.Id, recordID)
	files := contentFiles(t, storageDir)
	if len(files) != 1 || filepath.Base(files[0]) != doc2 {
		t.Fatalf("after replacement storage=%v, want only %s (old %s should be deleted)", files, doc2, doc1)
	}

	// The old filename must no longer be downloadable.
	if dl, _ := env.downloadFile("chunk_upd", recordID, doc1, env.userToken); dl != http.StatusNotFound {
		t.Fatalf("old replaced file expected 404, got %d", dl)
	}

	// Update rule denial: a rule that only matches a fixed unrelated id must
	// make the record invisible to the user (404, no existence leak).
	denyCol := core.NewBaseCollection("chunk_deny")
	denyCol.Fields.Add(&core.FileField{Name: "doc", MaxSize: 1 << 20})
	denyCol.UpdateRule = chunkStrPtr(`@request.auth.id = "aaaaaaaaaaaaaaa"`)
	if err := env.app.Save(denyCol); err != nil {
		t.Fatal(err)
	}
	denyRec := core.NewRecord(denyCol)
	if err := env.app.Save(denyRec); err != nil {
		t.Fatal(err)
	}

	st, body = env.createSession(env.userToken, map[string]any{
		"collection": "chunk_deny", "field": "doc", "recordId": denyRec.Id,
		"filename": "x.txt", "size": 3, "chunkSize": 3,
		"sha256": chunkSHA256([]byte("abc")),
	})
	if st != http.StatusNotFound {
		t.Fatalf("update under failing rule expected 404, got %d body=%v", st, body)
	}
}

// -------------------------------------------------------------------
// expiry and malformed requests
// -------------------------------------------------------------------

func TestChunkUploadHTTPExpiryAndBadRequests(t *testing.T) {
	// Note: this test intentionally does not call t.Parallel() because the
	// 1-second TTL is injected via PB_CHUNK_UPLOAD_TTL with t.Setenv, which
	// is process-global and must not race with other router constructions.

	// 1 second TTL for this env; the router/manager reads the env at construction.
	env := newChunkTestEnv(t, 1, nil)

	payload := []byte("expiring session data")
	st, created := env.createSession(env.superToken, map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "exp.txt",
		"size": len(payload), "chunkSize": len(payload), "sha256": chunkSHA256(payload),
	})
	if st != http.StatusCreated {
		t.Fatalf("create: %d %v", st, created)
	}
	sid, _ := created["id"].(string)

	time.Sleep(1200 * time.Millisecond)

	st, body, _ := env.jsonRequest(http.MethodGet, env.apiURL("/%s", sid), env.superToken, nil)
	if st != http.StatusGone {
		t.Fatalf("expired status expected 410, got %d body=%v", st, body)
	}
	env.waitForPathGone(filepath.Join("chunk_uploads", sid), 2*time.Second)

	// Cancel on a fresh session returns 204 and purges the directory.
	st, created = env.createSession(env.superToken, map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "cancel.txt",
		"size": 5, "chunkSize": 5, "sha256": chunkSHA256([]byte("12345")),
	})
	if st != http.StatusCreated {
		t.Fatalf("create cancel session: %d %v", st, created)
	}
	cancelSID, _ := created["id"].(string)

	st, _, _ = env.jsonRequest(http.MethodDelete, env.apiURL("/%s", cancelSID), env.superToken, nil)
	if st != http.StatusNoContent {
		t.Fatalf("cancel expected 204, got %d", st)
	}
	env.waitForPathGone(filepath.Join("chunk_uploads", cancelSID), 2*time.Second)

	// Unknown session -> 404.
	st, _, _ = env.jsonRequest(http.MethodGet, env.apiURL("/cs_doesnotexist0000000000000000"), env.superToken, nil)
	if st != http.StatusNotFound {
		t.Fatalf("unknown session expected 404, got %d", st)
	}

	// Invalid chunk index -> 400.
	st, created = env.createSession(env.superToken, map[string]any{
		"collection": "chunk_e2e", "field": "doc", "filename": "badidx.txt",
		"size": 10, "chunkSize": 5, "sha256": chunkSHA256(make([]byte, 10)),
	})
	if st != http.StatusCreated {
		t.Fatalf("create: %d %v", st, created)
	}
	badSID, _ := created["id"].(string)
	badURL := env.apiURL("/%s/chunks/notanindex?sha256=%s", badSID, chunkSHA256([]byte("x")))
	req, _ := http.NewRequest(http.MethodPut, badURL, bytes.NewReader([]byte("x")))
	req.Header.Set("Authorization", env.superToken)
	res, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-numeric chunk index expected 400, got %d", res.StatusCode)
	}

	// Finalize with missing chunks -> 400 and session cleanup.
	st, body, _ = env.jsonRequest(http.MethodPost, env.apiURL("/%s/finalize", badSID), env.superToken, map[string]any{})
	if st != http.StatusBadRequest {
		t.Fatalf("finalize incomplete expected 400, got %d body=%v", st, body)
	}
	env.waitForPathGone(filepath.Join("chunk_uploads", badSID), 2*time.Second)

	// Malformed create body -> 400.
	req2, _ := http.NewRequest(http.MethodPost, env.apiURL(""), bytes.NewReader([]byte(`{not json`)))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", env.superToken)
	res2, err := env.client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed create expected 400, got %d", res2.StatusCode)
	}
}
