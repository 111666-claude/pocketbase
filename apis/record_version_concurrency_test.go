package apis_test

// End-to-end verification for the optional record version precondition
// (optimistic concurrency control).
//
// The headline test drives two real concurrent HTTP clients against a record
// that has a file field and asserts the required invariants:
//   - exactly one of the two updates succeeds (200) and the other gets 409
//     with the current version;
//   - the winning field value, version and uploaded attachment are the ones
//     of the single successful request (the loser's file is not replacing
//     anything and is cleaned up);
//   - exactly one realtime "update" broadcast is emitted for the record.
//
// The remaining tests cover the deterministic stale fast-path (no request
// hooks / file replacement / broadcast), delete preconditions, the alternative
// version channels, legacy no-version compatibility and the no-leakage
// guarantees for private or cross-collection records.

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
	"github.com/pocketbase/pocketbase/tools/subscriptions"
	"github.com/pocketbase/pocketbase/tools/types"
)

const rvRaceCollection = "rv_race_records"

type rvEnv struct {
	t      *testing.T
	app    *tests.TestApp
	server *httptest.Server
	http   *http.Client

	broker   *subscriptions.DefaultClient
	msgMu    sync.Mutex
	msgs     []subscriptions.Message
	stop     chan struct{}
	readerWg sync.WaitGroup

	afterUpdateSuccess atomic.Int64
	updateRequest      atomic.Int64
	deleteRequest      atomic.Int64
	afterDeleteSuccess atomic.Int64
}

func newRVEnv(t *testing.T) *rvEnv {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatalf("NewTestApp: %v", err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		app.Cleanup()
		t.Fatalf("NewRouter: %v", err)
	}

	mux, err := pbRouter.BuildMux()
	if err != nil {
		app.Cleanup()
		t.Fatalf("BuildMux: %v", err)
	}

	server := httptest.NewServer(mux)

	env := &rvEnv{
		t:      t,
		app:    app,
		server: server,
		http:   &http.Client{Timeout: 20 * time.Second},
		stop:   make(chan struct{}),
	}

	t.Cleanup(func() {
		close(env.stop)
		env.readerWg.Wait()
		server.Close()
		app.Cleanup()
	})

	// Direct broker subscriber so broadcast state can be asserted without an
	// SSE client. The broadcast hooks are bound by apis.NewRouter.
	env.broker = subscriptions.NewDefaultClient()
	app.SubscriptionsBroker().Register(env.broker)

	env.readerWg.Add(1)
	go func() {
		defer env.readerWg.Done()
		ch := env.broker.Channel()
		for {
			select {
			case <-env.stop:
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				env.msgMu.Lock()
				env.msgs = append(env.msgs, msg)
				env.msgMu.Unlock()
			}
		}
	}()

	app.OnRecordAfterUpdateSuccess(rvRaceCollection).BindFunc(func(e *core.RecordEvent) error {
		env.afterUpdateSuccess.Add(1)
		return e.Next()
	})
	app.OnRecordUpdateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		env.updateRequest.Add(1)
		return e.Next()
	})
	app.OnRecordDeleteRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		env.deleteRequest.Add(1)
		return e.Next()
	})
	app.OnRecordAfterDeleteSuccess(rvRaceCollection).BindFunc(func(e *core.RecordEvent) error {
		env.afterDeleteSuccess.Add(1)
		return e.Next()
	})

	return env
}

func (env *rvEnv) url(path string) string {
	return env.server.URL + "/api" + path
}

func (env *rvEnv) doJSON(method, path string, body any, headers map[string]string) (int, map[string]any, http.Header, []byte) {
	env.t.Helper()

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			env.t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, env.url(path), reader)
	if err != nil {
		env.t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := env.http.Do(req)
	if err != nil {
		env.t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	parsed := map[string]any{}
	_ = json.Unmarshal(raw, &parsed)

	return resp.StatusCode, parsed, resp.Header, raw
}

func (env *rvEnv) doMultipart(method, path string, body *bytes.Buffer, contentType string, headers map[string]string) (int, map[string]any, http.Header, []byte) {
	env.t.Helper()

	req, err := http.NewRequest(method, env.url(path), body)
	if err != nil {
		env.t.Fatalf("NewRequest multipart: %v", err)
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := env.http.Do(req)
	if err != nil {
		env.t.Fatalf("http multipart %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	parsed := map[string]any{}
	_ = json.Unmarshal(raw, &parsed)

	return resp.StatusCode, parsed, resp.Header, raw
}

// rvMultipart builds a multipart body with plain fields and one optional file.
func rvMultipart(fields map[string]string, fileField, fileName string, content []byte) (*bytes.Buffer, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	for key, value := range fields {
		if err := mw.WriteField(key, value); err != nil {
			panic(err)
		}
	}

	if fileField != "" {
		part, err := mw.CreateFormFile(fileField, fileName)
		if err != nil {
			panic(err)
		}
		if _, err := part.Write(content); err != nil {
			panic(err)
		}
	}

	if err := mw.Close(); err != nil {
		panic(err)
	}

	return &buf, mw.FormDataContentType()
}

// rvCreateCollection creates a test collection. A nil rules pointer leaves
// the collection's default (nil) API rules, i.e. superusers-only access;
// pass types.Pointer("") for a fully public collection.
func rvCreateCollection(t *testing.T, app *tests.TestApp, name string, withFile bool, rules *string) *core.Collection {
	t.Helper()

	col := core.NewBaseCollection(name)
	if rules != nil {
		col.ListRule = rules
		col.ViewRule = rules
		col.CreateRule = rules
		col.UpdateRule = rules
		col.DeleteRule = rules
	}

	col.Fields.Add(&core.TextField{Name: "title"})
	if withFile {
		col.Fields.Add(&core.FileField{Name: "doc"})
	}

	if err := app.Save(col); err != nil {
		t.Fatalf("save collection %q: %v", name, err)
	}

	return col
}

// rvMainFiles returns the regular attachment file names in a record storage
// directory, excluding the driver's ".attrs" metadata sidecars.
func rvMainFiles(t *testing.T, dir string) []string {
	t.Helper()
	names := rvListDir(t, dir)
	main := make([]string, 0, len(names))
	for _, name := range names {
		if strings.HasSuffix(name, ".attrs") {
			continue
		}
		main = append(main, name)
	}
	return main
}

func rvRecordDir(app *tests.TestApp, col *core.Collection, recordID string) string {
	return filepath.Join(app.DataDir(), "storage", col.Id, recordID)
}

func rvListDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func rvReadFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file %s: %v", path, err)
	}
	return string(raw)
}

type rvBroadcastEvent struct {
	Action string
	Record map[string]any
}

func (env *rvEnv) snapshotMessages() []subscriptions.Message {
	env.msgMu.Lock()
	defer env.msgMu.Unlock()
	out := make([]subscriptions.Message, len(env.msgs))
	copy(out, env.msgs)
	return out
}

// rvWaitForEvent waits until a broadcast event with the given action/id exists.
func (env *rvEnv) rvWaitForEvent(action, recordID string, timeout time.Duration) (rvBroadcastEvent, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, msg := range env.snapshotMessages() {
			var event rvBroadcastEvent
			if json.Unmarshal(msg.Data, &event) != nil {
				continue
			}
			if event.Action == action && event.Record["id"] == recordID {
				return event, true
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	return rvBroadcastEvent{}, false
}

// rvCountEvents counts broadcast events for the record/action observed so far.
func (env *rvEnv) rvCountEvents(action, recordID string) int {
	count := 0
	for _, msg := range env.snapshotMessages() {
		var event rvBroadcastEvent
		if json.Unmarshal(msg.Data, &event) != nil {
			continue
		}
		if event.Action == action && event.Record["id"] == recordID {
			count++
		}
	}
	return count
}

func rvVersionFromBody(t *testing.T, body map[string]any) int64 {
	t.Helper()
	raw, ok := body["version"]
	if !ok {
		t.Fatalf("response missing version: %v", body)
	}
	switch v := raw.(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	default:
		t.Fatalf("unexpected version type %T (%v)", raw, raw)
		return 0
	}
}

// ---------------------------------------------------------------------------
// Headline scenario: two concurrent clients, one file-field record.
// ---------------------------------------------------------------------------

func TestRecordVersionTwoConcurrentClientsWithFile(t *testing.T) {
	env := newRVEnv(t)
	publicRules := types.Pointer("")
	col := rvCreateCollection(t, env.app, rvRaceCollection, true, publicRules)
	env.broker.Subscribe(col.Name + "/*")

	// initial record + attachment (version 1). Uploaded names are normalized
	// with a random suffix by the filesystem layer, so the response doc is the
	// canonical stored name.
	initBody, initCT := rvMultipart(
		map[string]string{"title": "initial"},
		"doc", "initial.txt", []byte("INITIAL-ATTACHMENT-CONTENT\n"),
	)
	status, created, _, raw := env.doMultipart(http.MethodPost,
		"/collections/"+col.Name+"/records", initBody, initCT, nil)
	if status != http.StatusOK {
		t.Fatalf("create record expected 200, got %d: %s", status, raw)
	}
	recordID, _ := created["id"].(string)
	if recordID == "" {
		t.Fatalf("create response missing id: %s", raw)
	}
	if v := rvVersionFromBody(t, created); v != 1 {
		t.Fatalf("initial version expected 1, got %d (body %s)", v, raw)
	}
	initialDoc, _ := created["doc"].(string)
	if !strings.HasPrefix(initialDoc, "initial_") || !strings.HasSuffix(initialDoc, ".txt") {
		t.Fatalf("initial doc unexpected stored name %q (body %s)", initialDoc, raw)
	}

	// let the create broadcast settle before the race
	if _, ok := env.rvWaitForEvent("create", recordID, 3*time.Second); !ok {
		t.Fatal("timed out waiting for create broadcast")
	}

	type clientAttempt struct {
		label    string
		title    string
		fileName string
		content  string
	}
	clients := []clientAttempt{
		{label: "client-A", title: "winner-title-A", fileName: "client-a.txt", content: "CONTENT-FROM-CLIENT-A-AAAA\n"},
		{label: "client-B", title: "winner-title-B", fileName: "client-b.txt", content: "CONTENT-FROM-CLIENT-B-BBBB\n"},
	}

	// prepare both requests up front and release them simultaneously
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	type raceResult struct {
		label  string
		status int
		body   map[string]any
		header http.Header
		raw    []byte
	}
	results := make(chan raceResult, len(clients))

	for _, c := range clients {
		body, contentType := rvMultipart(
			map[string]string{
				"title":   c.title,
				"version": "1", // both clients observed version 1
			},
			"doc", c.fileName, []byte(c.content),
		)

		req, err := http.NewRequest(http.MethodPatch,
			env.url("/collections/"+col.Name+"/records/"+recordID), body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", contentType)

		wg.Add(1)
		go func(c clientAttempt, req *http.Request) {
			defer wg.Done()
			<-barrier

			resp, err := env.http.Do(req)
			if err != nil {
				t.Errorf("%s request failed: %v", c.label, err)
				return
			}
			defer resp.Body.Close()
			respRaw, _ := io.ReadAll(resp.Body)
			parsed := map[string]any{}
			_ = json.Unmarshal(respRaw, &parsed)
			results <- raceResult{
				label:  c.label,
				status: resp.StatusCode,
				body:   parsed,
				header: resp.Header.Clone(),
				raw:    respRaw,
			}
		}(c, req)
	}

	// give both goroutines time to park on the barrier, then release
	time.Sleep(200 * time.Millisecond)
	close(barrier)
	wg.Wait()
	close(results)

	var success *raceResult
	var conflict *raceResult
	for r := range results {
		r := r
		t.Logf("%s -> status %d body=%s", r.label, r.status, string(r.raw))
		switch r.status {
		case http.StatusOK:
			if success != nil {
				t.Fatalf("expected exactly one success, got two: %s and %s", success.label, r.label)
			}
			success = &r
		case http.StatusConflict:
			if conflict != nil {
				t.Fatalf("expected exactly one conflict, got two: %s and %s", conflict.label, r.label)
			}
			conflict = &r
		default:
			t.Fatalf("unexpected status %d for %s: %s", r.status, r.label, r.raw)
		}
	}

	if success == nil || conflict == nil {
		t.Fatalf("expected one 200 and one 409, got success=%v conflict=%v", success != nil, conflict != nil)
	}

	// the winner response carries the advanced version and its own payload
	if v := rvVersionFromBody(t, success.body); v != 2 {
		t.Fatalf("winner version expected 2, got %d", v)
	}
	winnerTitle, _ := success.body["title"].(string)
	winnerDoc, _ := success.body["doc"].(string)
	var winner clientAttempt
	for _, c := range clients {
		if c.title == winnerTitle {
			winner = c
		}
	}
	if winner.label == "" || winnerDoc == "" {
		t.Fatalf("winner payload mismatch: title=%q doc=%q", winnerTitle, winnerDoc)
	}
	if !strings.HasSuffix(winnerDoc, ".txt") || winnerDoc == winner.fileName {
		t.Fatalf("winner stored doc %q should be the normalized form of upload %q", winnerDoc, winner.fileName)
	}
	if got := success.header.Get("X-Record-Version"); got != "2" {
		t.Fatalf("winner X-Record-Version header expected 2, got %q", got)
	}
	if got := success.header.Get("ETag"); got != `"2"` {
		t.Fatalf("winner ETag expected \"2\", got %q", got)
	}

	// the stale response returns the CURRENT version only (no record content)
	if status, _ := conflict.body["status"].(float64); int(status) != http.StatusConflict {
		t.Fatalf("conflict envelope status expected 409, got %v", conflict.body["status"])
	}
	data, _ := conflict.body["data"].(map[string]any)
	if data == nil {
		t.Fatalf("conflict body missing data: %s", conflict.raw)
	}
	if cv, _ := data["version"].(float64); int64(cv) != 2 {
		t.Fatalf("conflict data.version expected 2, got %v (body %s)", data["version"], conflict.raw)
	}
	if cv, _ := data["currentVersion"].(float64); int64(cv) != 2 {
		t.Fatalf("conflict data.currentVersion expected 2, got %v", data["currentVersion"])
	}
	if ev, _ := data["expectedVersion"].(float64); int64(ev) != 1 {
		t.Fatalf("conflict data.expectedVersion expected 1, got %v", data["expectedVersion"])
	}
	if got := conflict.header.Get("X-Record-Version"); got != "2" {
		t.Fatalf("conflict X-Record-Version expected 2, got %q", got)
	}
	// the conflict envelope must not leak either client's field payload
	if bytes.Contains(conflict.raw, []byte("winner-title-")) || bytes.Contains(conflict.raw, []byte("CONTENT-FROM-CLIENT")) {
		t.Fatalf("conflict response leaked record/payload content: %s", conflict.raw)
	}

	// persisted state: exactly the winner's field values and version
	fresh, err := env.app.FindRecordById(col, recordID)
	if err != nil {
		t.Fatalf("refetch record: %v", err)
	}
	if fresh.Version() != 2 {
		t.Fatalf("persisted version expected 2, got %d", fresh.Version())
	}
	if fresh.GetString("title") != winner.title {
		t.Fatalf("persisted title expected %q, got %q", winner.title, fresh.GetString("title"))
	}
	if fresh.GetString("doc") != winnerDoc {
		t.Fatalf("persisted doc expected %q, got %q", winnerDoc, fresh.GetString("doc"))
	}

	// attachment state on disk: exactly one main attachment — the winner's
	// normalized file with the winner content. The initial attachment was
	// replaced and the loser upload was removed by the failure cleanup.
	dir := rvRecordDir(env.app, col, recordID)
	allNames := rvListDir(t, dir)
	mainNames := rvMainFiles(t, dir)
	t.Logf("record dir %s contains %v (main: %v)", dir, allNames, mainNames)
	if len(mainNames) != 1 || mainNames[0] != winnerDoc {
		t.Fatalf("attachment dir expected only main file %q, got main=%v all=%v", winnerDoc, mainNames, allNames)
	}
	if content := rvReadFile(t, filepath.Join(dir, winnerDoc)); content != winner.content {
		t.Fatalf("winner attachment content mismatch: %q", content)
	}
	// no orphan metadata sidecars without their main file is implicitly
	// covered by the driver deleting attrs together with the file; assert the
	// loser/initial requested names can never appear as main files.
	for _, name := range mainNames {
		if name == initialDoc {
			t.Fatalf("initial attachment %q was not replaced", name)
		}
	}

	// broadcast state: exactly one update event for the record, carrying the
	// winner state and the advanced version.
	event, ok := env.rvWaitForEvent("update", recordID, 5*time.Second)
	if !ok {
		t.Fatal("timed out waiting for the update broadcast")
	}
	time.Sleep(400 * time.Millisecond) // allow any duplicate/async sends to land
	if count := env.rvCountEvents("update", recordID); count != 1 {
		t.Fatalf("expected exactly 1 update broadcast, got %d (messages: %+v)", count, env.snapshotMessages())
	}
	if rvVersionFromBody(t, event.Record) != 2 {
		t.Fatalf("broadcast record version expected 2, got %v", event.Record["version"])
	}
	if event.Record["title"] != winner.title || event.Record["doc"] != winnerDoc {
		t.Fatalf("broadcast payload mismatch: %+v", event.Record)
	}
	if count := env.rvCountEvents("delete", recordID); count != 0 {
		t.Fatalf("unexpected delete broadcast count %d", count)
	}

	// exactly one successful model update hook for the collection
	if got := env.afterUpdateSuccess.Load(); got != 1 {
		t.Fatalf("OnRecordAfterUpdateSuccess for %s expected 1, got %d", rvRaceCollection, got)
	}
}

// ---------------------------------------------------------------------------
// Deterministic stale fast-path, delete precondition, channels and legacy.
// ---------------------------------------------------------------------------

func TestRecordVersionStaleDeleteChannelsAndLegacy(t *testing.T) {
	env := newRVEnv(t)
	col := rvCreateCollection(t, env.app, "rv_seq_records", true, types.Pointer(""))
	env.broker.Subscribe(col.Name + "/*")

	// R2: create with first attachment, then a successful versioned update
	// that replaces the attachment (version 1 -> 2).
	r2Body, r2CT := rvMultipart(map[string]string{"title": "r2-first"}, "doc", "r2-first.txt", []byte("FIRST\n"))
	st, created, _, raw := env.doMultipart(http.MethodPost,
		"/collections/"+col.Name+"/records", r2Body, r2CT, nil)
	if st != http.StatusOK {
		t.Fatalf("create R2: %d %s", st, raw)
	}
	r2ID, _ := created["id"].(string)

	updBody, updCT := rvMultipart(map[string]string{"title": "r2-two", "version": "1"},
		"doc", "r2-second.txt", []byte("SECOND-CONTENT\n"))
	st, upd, _, raw := env.doMultipart(http.MethodPatch,
		"/collections/"+col.Name+"/records/"+r2ID, updBody, updCT, nil)
	if st != http.StatusOK || rvVersionFromBody(t, upd) != 2 {
		t.Fatalf("versioned update R2 expected 200/v2, got %d %s", st, raw)
	}
	r2SecondDoc, _ := upd["doc"].(string)
	if !strings.Contains(r2SecondDoc, "r2_second_") {
		t.Fatalf("unexpected normalized R2 attachment name %q", r2SecondDoc)
	}
	if _, ok := env.rvWaitForEvent("update", r2ID, 3*time.Second); !ok {
		t.Fatal("missing R2 update broadcast")
	}

	// Stale request still holding version 1, carrying a new file and title.
	reqHooksBefore := env.updateRequest.Load()
	succHooksBefore := env.afterUpdateSuccess.Load()
	staleBody, staleCT := rvMultipart(map[string]string{"title": "r2-stale-attempt", "version": "1"},
		"doc", "r2-stale.txt", []byte("STALE-SHOULD-NOT-LAND\n"))
	st, conflict, _, raw := env.doMultipart(http.MethodPatch,
		"/collections/"+col.Name+"/records/"+r2ID, staleBody, staleCT, nil)
	if st != http.StatusConflict {
		t.Fatalf("stale update expected 409, got %d: %s", st, raw)
	}
	data, _ := conflict["data"].(map[string]any)
	if cv, _ := data["version"].(float64); int64(cv) != 2 {
		t.Fatalf("stale conflict current version expected 2, got %v", data["version"])
	}
	if env.updateRequest.Load() != reqHooksBefore {
		t.Fatalf("stale request must not trigger OnRecordUpdateRequest (before=%d after=%d)",
			reqHooksBefore, env.updateRequest.Load())
	}
	if env.afterUpdateSuccess.Load() != succHooksBefore {
		t.Fatal("stale request must not trigger OnRecordAfterUpdateSuccess")
	}

	// no file replacement: only the v2 attachment remains with its content;
	// the stale upload was never written to the record directory.
	dir := rvRecordDir(env.app, col, r2ID)
	if main := rvMainFiles(t, dir); len(main) != 1 || main[0] != r2SecondDoc {
		t.Fatalf("after stale PATCH dir expected main [%s], got %v (all %v)",
			r2SecondDoc, main, rvListDir(t, dir))
	}
	if content := rvReadFile(t, filepath.Join(dir, r2SecondDoc)); content != "SECOND-CONTENT\n" {
		t.Fatalf("existing attachment changed: %q", content)
	}
	for _, name := range rvMainFiles(t, dir) {
		if strings.Contains(name, "stale") {
			t.Fatalf("stale upload attachment %q must not be stored", name)
		}
	}
	fresh, err := env.app.FindRecordById(col, r2ID)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.GetString("title") != "r2-two" || fresh.Version() != 2 {
		t.Fatalf("R2 state changed by stale request: title=%q version=%d", fresh.GetString("title"), fresh.Version())
	}
	time.Sleep(300 * time.Millisecond)
	if count := env.rvCountEvents("update", r2ID); count != 1 {
		t.Fatalf("R2 expected exactly 1 update broadcast (the v2 write), got %d", count)
	}

	// Delete precondition: wrong version -> 409 + current version, record stays,
	// no delete hooks/broadcast.
	delHooksBefore := env.deleteRequest.Load()
	delSuccBefore := env.afterDeleteSuccess.Load()
	st, conflictDel, _, raw := env.doJSON(http.MethodDelete,
		"/collections/"+col.Name+"/records/"+r2ID+"?version=999", nil, nil)
	if st != http.StatusConflict {
		t.Fatalf("stale delete expected 409, got %d: %s", st, raw)
	}
	dData, _ := conflictDel["data"].(map[string]any)
	if cv, _ := dData["version"].(float64); int64(cv) != 2 {
		t.Fatalf("stale delete conflict version expected 2, got %v", dData["version"])
	}
	if env.deleteRequest.Load() != delHooksBefore || env.afterDeleteSuccess.Load() != delSuccBefore {
		t.Fatal("stale delete triggered delete hooks")
	}
	if _, err := env.app.FindRecordById(col, r2ID); err != nil {
		t.Fatalf("record must still exist after stale delete: %v", err)
	}

	// correct version delete -> 204 and gone
	st, _, _, raw = env.doJSON(http.MethodDelete,
		"/collections/"+col.Name+"/records/"+r2ID+"?version=2", nil, nil)
	if st != http.StatusNoContent {
		t.Fatalf("versioned delete expected 204, got %d: %s", st, raw)
	}
	if _, err := env.app.FindRecordById(col, r2ID); err == nil {
		t.Fatal("record should be deleted")
	}
	if _, ok := env.rvWaitForEvent("delete", r2ID, 3*time.Second); !ok {
		t.Fatal("missing delete broadcast")
	}

	// Alternative channels + legacy compatibility on R4/R5 (text-only collection)
	textCol := rvCreateCollection(t, env.app, "rv_text_records", false, types.Pointer(""))

	// legacy create (no version concept on POST) then legacy PATCH without any
	// precondition must keep working with last-write-wins semantics.
	st, r4, _, raw := env.doJSON(http.MethodPost,
		"/collections/"+textCol.Name+"/records",
		map[string]any{"title": "r4-created"}, nil)
	if st != http.StatusOK {
		t.Fatalf("legacy create R4: %d %s", st, raw)
	}
	r4ID, _ := r4["id"].(string)
	if rvVersionFromBody(t, r4) != 1 {
		t.Fatalf("R4 initial version expected 1")
	}
	st, r4upd, _, raw := env.doJSON(http.MethodPatch,
		"/collections/"+textCol.Name+"/records/"+r4ID,
		map[string]any{"title": "r4-legacy-update"}, nil)
	if st != http.StatusOK {
		t.Fatalf("legacy PATCH without version expected 200, got %d: %s", st, raw)
	}
	if rvVersionFromBody(t, r4upd) != 2 || r4upd["title"] != "r4-legacy-update" {
		t.Fatalf("legacy PATCH response unexpected: %s", raw)
	}
	st, _, _, raw = env.doJSON(http.MethodDelete,
		"/collections/"+textCol.Name+"/records/"+r4ID, nil, nil)
	if st != http.StatusNoContent {
		t.Fatalf("legacy DELETE without version expected 204, got %d: %s", st, raw)
	}

	// header channels: X-Record-Version then If-Match
	st, r5, _, raw := env.doJSON(http.MethodPost,
		"/collections/"+textCol.Name+"/records",
		map[string]any{"title": "r5"}, nil)
	if st != http.StatusOK {
		t.Fatalf("create R5: %d %s", st, raw)
	}
	r5ID, _ := r5["id"].(string)

	st, r5a, hdr, raw := env.doJSON(http.MethodPatch,
		"/collections/"+textCol.Name+"/records/"+r5ID,
		map[string]any{"title": "r5-via-x-header"},
		map[string]string{"X-Record-Version": "1"})
	if st != http.StatusOK || rvVersionFromBody(t, r5a) != 2 {
		t.Fatalf("X-Record-Version PATCH expected 200/v2, got %d: %s", st, raw)
	}
	if hdr.Get("ETag") != `"2"` {
		t.Fatalf("expected ETag \"2\", got %q", hdr.Get("ETag"))
	}

	st, r5b, _, raw := env.doJSON(http.MethodPatch,
		"/collections/"+textCol.Name+"/records/"+r5ID,
		map[string]any{"title": "r5-via-ifmatch"},
		map[string]string{"If-Match": `"2"`})
	if st != http.StatusOK || rvVersionFromBody(t, r5b) != 3 {
		t.Fatalf("If-Match PATCH expected 200/v3, got %d: %s", st, raw)
	}

	// stale If-Match against current v3 -> 409 with current version 3
	st, c5, _, raw := env.doJSON(http.MethodPatch,
		"/collections/"+textCol.Name+"/records/"+r5ID,
		map[string]any{"title": "r5-stale-ifmatch"},
		map[string]string{"If-Match": `"1"`})
	if st != http.StatusConflict {
		t.Fatalf("stale If-Match expected 409, got %d: %s", st, raw)
	}
	c5data, _ := c5["data"].(map[string]any)
	if cv, _ := c5data["version"].(float64); int64(cv) != 3 {
		t.Fatalf("stale If-Match conflict version expected 3, got %v", c5data["version"])
	}

	// JSON body "version" channel with a stale seen version -> 409/current
	st, c5j, _, raw := env.doJSON(http.MethodPatch,
		"/collections/"+textCol.Name+"/records/"+r5ID,
		map[string]any{"title": "r5-stale-json-body", "version": 1}, nil)
	if st != http.StatusConflict {
		t.Fatalf("stale JSON body version expected 409, got %d: %s", st, raw)
	}
	c5jData, _ := c5j["data"].(map[string]any)
	if cv, _ := c5jData["version"].(float64); int64(cv) != 3 {
		t.Fatalf("stale JSON body conflict version expected 3, got %v", c5jData["version"])
	}
	if c5jData["expectedVersion"] != float64(1) {
		t.Fatalf("expectedVersion expected 1, got %v", c5jData["expectedVersion"])
	}

	// malformed version -> 400
	st, _, _, raw = env.doJSON(http.MethodPatch,
		"/collections/"+textCol.Name+"/records/"+r5ID+"?version=not-a-number",
		map[string]any{"title": "bad"}, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("malformed version expected 400, got %d: %s", st, raw)
	}
}

// ---------------------------------------------------------------------------
// Reads expose the version on view and list responses.
// ---------------------------------------------------------------------------

func TestRecordVersionReturnedByReadEndpoints(t *testing.T) {
	env := newRVEnv(t)
	col := rvCreateCollection(t, env.app, "rv_read_records", false, types.Pointer(""))

	// create via HTTP
	st, created, _, raw := env.doJSON(http.MethodPost,
		"/collections/"+col.Name+"/records",
		map[string]any{"title": "read-me"}, nil)
	if st != http.StatusOK {
		t.Fatalf("create: %d %s", st, raw)
	}
	id, _ := created["id"].(string)
	if rvVersionFromBody(t, created) != 1 {
		t.Fatal("create response should expose version 1")
	}

	// view
	st, view, _, raw := env.doJSON(http.MethodGet,
		"/collections/"+col.Name+"/records/"+id, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("view: %d %s", st, raw)
	}
	if rvVersionFromBody(t, view) != 1 {
		t.Fatalf("view response should expose version 1, got %s", raw)
	}

	// list (items)
	st, list, _, raw := env.doJSON(http.MethodGet,
		"/collections/"+col.Name+"/records", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("list: %d %s", st, raw)
	}
	items, _ := list["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d (body %s)", len(items), raw)
	}
	item, _ := items[0].(map[string]any)
	if item == nil || rvVersionFromBody(t, item) != 1 {
		t.Fatalf("list item should expose version 1: %s", raw)
	}

	// a successful update advances the version on the next read
	st, updated, _, raw := env.doJSON(http.MethodPatch,
		"/collections/"+col.Name+"/records/"+id,
		map[string]any{"title": "read-me-updated", "version": 1}, nil)
	if st != http.StatusOK || rvVersionFromBody(t, updated) != 2 {
		t.Fatalf("versioned update expected 200/v2: %d %s", st, raw)
	}
	st, view2, _, raw := env.doJSON(http.MethodGet,
		"/collections/"+col.Name+"/records/"+id, nil, nil)
	if st != http.StatusOK || rvVersionFromBody(t, view2) != 2 {
		t.Fatalf("after update view should expose version 2: %d %s", st, raw)
	}
}

// ---------------------------------------------------------------------------
// Security: cross-collection and unauthorized records must not leak the
// current version or record content through the conflict channel.
// ---------------------------------------------------------------------------

func TestRecordVersionConflictNoLeakAcrossCollectionsAndRules(t *testing.T) {
	env := newRVEnv(t)

	// private collection: nil rules => superusers only
	private := rvCreateCollection(t, env.app, "rv_private_coll", false, nil)
	secretRec := core.NewRecord(private)
	secretRec.Set("title", "TOPSECRET-PRIVATE-CONTENT")
	if err := env.app.Save(secretRec); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/collections/" + private.Name + "/records/" + secretRec.Id},
		{http.MethodPatch, "/collections/" + private.Name + "/records/" + secretRec.Id + "?version=1"},
		{http.MethodDelete, "/collections/" + private.Name + "/records/" + secretRec.Id + "?version=1"},
	} {
		st, body, _, raw := env.doJSON(tc.method, tc.path,
			map[string]any{"title": "guest-attempt", "version": 1}, nil)
		if st != http.StatusForbidden && st != http.StatusNotFound {
			t.Fatalf("%s %s as guest expected 403/404, got %d: %s", tc.method, tc.path, st, raw)
		}
		if bytes.Contains(raw, []byte("TOPSECRET-PRIVATE-CONTENT")) {
			t.Fatalf("private record content leaked in %s response: %s", tc.path, raw)
		}
		if _, hasVersion := body["version"]; hasVersion {
			t.Fatalf("private record version leaked in %s response: %s", tc.path, raw)
		}
		if data, ok := body["data"].(map[string]any); ok {
			if _, leak := data["version"]; leak {
				t.Fatalf("private current version leaked in conflict data: %s", raw)
			}
		}
	}

	// two public collections; an id from A must not be addressable via B
	publicRules := types.Pointer("")
	collA := rvCreateCollection(t, env.app, "rv_coll_a", false, publicRules)
	collB := rvCreateCollection(t, env.app, "rv_coll_b", false, publicRules)

	recA := core.NewRecord(collA)
	recA.Set("title", "A-SECRET-CROSS-COLLECTION")
	if err := env.app.Save(recA); err != nil {
		t.Fatal(err)
	}

	crossPath := "/collections/" + collB.Name + "/records/" + recA.Id
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, crossPath},
		{http.MethodPatch, crossPath + "?version=1"},
		{http.MethodDelete, crossPath + "?version=1"},
	} {
		st, _, _, raw := env.doJSON(tc.method, tc.path,
			map[string]any{"title": "cross", "version": 1}, nil)
		if st != http.StatusNotFound {
			t.Fatalf("cross-collection %s expected 404, got %d: %s", tc.method, st, raw)
		}
		if bytes.Contains(raw, []byte("A-SECRET-CROSS-COLLECTION")) {
			t.Fatalf("cross-collection content leaked: %s", raw)
		}
	}

	// rule-protected collection requiring auth: guest update with a valid
	// version still gets 404 via the access-rule filtered fetch.
	ownerRule := types.Pointer("@request.auth.id != ''")
	owned := rvCreateCollection(t, env.app, "rv_owner_coll", false, ownerRule)
	ownedRec := core.NewRecord(owned)
	ownedRec.Set("title", "OWNER-ONLY-CONTENT")
	if err := env.app.Save(ownedRec); err != nil {
		t.Fatal(err)
	}
	st, _, _, raw := env.doJSON(http.MethodPatch,
		"/collections/"+owned.Name+"/records/"+ownedRec.Id+"?version=1",
		map[string]any{"title": "guest", "version": 1}, nil)
	if st != http.StatusNotFound && st != http.StatusForbidden {
		t.Fatalf("guest update on rule-protected record expected 404/403, got %d: %s", st, raw)
	}
	if bytes.Contains(raw, []byte("OWNER-ONLY-CONTENT")) {
		t.Fatalf("owner record content leaked: %s", raw)
	}
}
