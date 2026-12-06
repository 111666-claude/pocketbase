package chunkupload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fixedFixture returns the deterministic 3-chunk fixture used by the tests:
// 12345 bytes split into chunks of 5000 -> [5000, 5000, 2345].
func fixedFixture(t *testing.T) (data []byte, chunkSize int64, chunks [][]byte) {
	t.Helper()

	data = make([]byte, 12345)
	for i := range data {
		data[i] = byte((i*31 + 7) & 0xff)
	}

	chunkSize = 5000
	chunks = [][]byte{
		data[0:5000],
		data[5000:10000],
		data[10000:12345],
	}

	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if int64(len(c)) != chunkLength(int64(len(data)), chunkSize, i) {
			t.Fatalf("chunk %d length mismatch", i)
		}
	}

	return data, chunkSize, chunks
}

func newTestManager(t *testing.T, opts ...func(*Manager)) *Manager {
	t.Helper()
	m := NewManager(t.TempDir())
	for _, opt := range opts {
		opt(m)
	}
	t.Cleanup(m.Stop)
	return m
}

func createFixtureSession(t *testing.T, m *Manager, data []byte, chunkSize int64) *Session {
	t.Helper()

	sess, err := m.Create(t.Context(), CreateInput{
		CollectionID: "col1",
		FieldName:    "doc",
		Filename:     "fixed-3chunk.bin",
		Size:         int64(len(data)),
		ChunkSize:    chunkSize,
		SHA256:       sha256Hex(data),
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	return sess
}

func putChunkBytes(t *testing.T, m *Manager, sess *Session, index int, b []byte) *ChunkResult {
	t.Helper()

	res, err := m.PutChunk(t.Context(), sess.ID, index, sha256Hex(b), bytes.NewReader(b))
	if err != nil {
		t.Fatalf("PutChunk(%d) failed: %v", index, err)
	}

	return res
}

func TestCreateValidation(t *testing.T) {
	t.Parallel()

	m := newTestManager(t)

	cases := []struct {
		name string
		in   CreateInput
	}{
		{"missing collection", CreateInput{FieldName: "f", Filename: "a.txt", Size: 1, SHA256: sha256Hex([]byte("x"))}},
		{"missing field", CreateInput{CollectionID: "c", Filename: "a.txt", Size: 1, SHA256: sha256Hex([]byte("x"))}},
		{"missing filename", CreateInput{CollectionID: "c", FieldName: "f", Size: 1, SHA256: sha256Hex([]byte("x"))}},
		{"zero size", CreateInput{CollectionID: "c", FieldName: "f", Filename: "a.txt", Size: 0, SHA256: sha256Hex([]byte("x"))}},
		{"bad digest", CreateInput{CollectionID: "c", FieldName: "f", Filename: "a.txt", Size: 1, SHA256: "nope"}},
		{"oversize vs field", CreateInput{CollectionID: "c", FieldName: "f", Filename: "a.txt", Size: 100, MaxFileSize: 10, SHA256: sha256Hex([]byte("x"))}},
		{"chunk too big", CreateInput{CollectionID: "c", FieldName: "f", Filename: "a.txt", Size: 100, ChunkSize: MaxChunkSize + 1, SHA256: sha256Hex([]byte("x"))}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := m.Create(t.Context(), tc.in); !errors.Is(err, ErrBadRequest) {
				t.Fatalf("expected ErrBadRequest, got %v", err)
			}
		})
	}
}

func TestFixedThreeChunksOutOfOrderRetransmitAndFinalize(t *testing.T) {
	t.Parallel()

	data, chunkSize, chunks := fixedFixture(t)
	m := newTestManager(t)
	sess := createFixtureSession(t, m, data, chunkSize)

	if sess.Chunks != 3 {
		t.Fatalf("expected 3 chunks in manifest, got %d", sess.Chunks)
	}

	// Upload in out-of-order sequence: 1, then 2, then retransmit 1, then 0.
	r1 := putChunkBytes(t, m, sess, 1, chunks[1])
	if r1.Duplicate {
		t.Fatal("first upload of chunk 1 must not be duplicate")
	}

	putChunkBytes(t, m, sess, 2, chunks[2])

	// Idempotent retransmit of chunk 1 with the same checksum.
	r1b := putChunkBytes(t, m, sess, 1, chunks[1])
	if !r1b.Duplicate {
		t.Fatal("retransmitted chunk 1 must be reported as duplicate")
	}

	// Retransmit again through the raw reader path to exercise the stat check.
	res, err := m.PutChunk(t.Context(), sess.ID, 1, sha256Hex(chunks[1]), bytes.NewReader(chunks[1]))
	if err != nil || !res.Duplicate {
		t.Fatalf("second retransmit expected duplicate success, got res=%+v err=%v", res, err)
	}

	// Chunk 0 arrives last.
	putChunkBytes(t, m, sess, 0, chunks[0])

	got, err := m.Get(t.Context(), sess.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if missing := MissingChunks(got); len(missing) != 0 {
		t.Fatalf("expected no missing chunks, got %v", missing)
	}
	if recv := ReceivedChunks(got); !sort.IntsAreSorted(recv) || len(recv) != 3 {
		t.Fatalf("unexpected received chunks: %v", recv)
	}

	// A different checksum for an accepted index must conflict.
	bad := append([]byte(nil), chunks[0]...)
	bad[0] ^= 0xff
	_, err = m.PutChunk(t.Context(), sess.ID, 0, sha256Hex(bad), bytes.NewReader(bad))
	if !errors.Is(err, ErrChunkExists) {
		t.Fatalf("expected ErrChunkExists for conflicting re-submission, got %v", err)
	}

	// Wrong chunk checksum on a new index is rejected and no part is stored.
	badChunk := []byte("this is not the real chunk 2 content")
	_, err = m.PutChunk(t.Context(), sess.ID, 2, sha256Hex(badChunk), bytes.NewReader(badChunk))
	// index 2 already exists with a different hash -> ErrChunkExists takes precedence.
	if !errors.Is(err, ErrChunkExists) {
		t.Fatalf("expected ErrChunkExists, got %v", err)
	}

	// Finalize: the commit callback receives the assembled verified file.
	var assembled []byte
	var commitCalls int
	finalized, err := m.Finalize(t.Context(), sess.ID, func(assembledPath string, s *Session) (string, string, error) {
		commitCalls++
		b, readErr := os.ReadFile(assembledPath)
		if readErr != nil {
			return "", "", readErr
		}
		assembled = b
		return "rec123", "fixed_abcdefghij.bin", nil
	})
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	if commitCalls != 1 {
		t.Fatalf("expected exactly 1 commit call, got %d", commitCalls)
	}
	if !bytes.Equal(assembled, data) {
		t.Fatalf("assembled bytes mismatch: got %d bytes, want %d", len(assembled), len(data))
	}
	if sha256Hex(assembled) != sess.SHA256 {
		t.Fatal("assembled digest mismatch")
	}
	if finalized.Status != StatusCompleted || finalized.CommittedRecordID != "rec123" {
		t.Fatalf("unexpected finalized session: %+v", finalized)
	}

	// Chunk bytes and assembled staging file must be gone; only manifest remains.
	sessionDir := m.sessionDir(sess.ID)
	if _, err := os.Stat(filepath.Join(sessionDir, "chunks")); !os.IsNotExist(err) {
		t.Fatalf("chunks dir should be removed after finalize, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionDir, "assembled")); !os.IsNotExist(err) {
		t.Fatalf("assembled file should be removed after finalize, stat err=%v", err)
	}
	entries, _ := os.ReadDir(sessionDir)
	for _, e := range entries {
		if e.Name() == "session.json" {
			continue
		}
		t.Fatalf("unexpected leftover session entry after finalize: %s", e.Name())
	}

	// A second finalize must fail as already completed and never call commit again.
	_, err = m.Finalize(t.Context(), sess.ID, func(string, *Session) (string, string, error) {
		commitCalls++
		return "", "", nil
	})
	if !errors.Is(err, ErrAlreadyCompleted) {
		t.Fatalf("expected ErrAlreadyCompleted on second finalize, got %v", err)
	}
	if commitCalls != 1 {
		t.Fatalf("commit callback must not run again, calls=%d", commitCalls)
	}
}

func TestConcurrentFinalizeOnlyOneCommit(t *testing.T) {
	t.Parallel()

	data, chunkSize, chunks := fixedFixture(t)
	m := newTestManager(t)
	sess := createFixtureSession(t, m, data, chunkSize)

	for i, c := range chunks {
		putChunkBytes(t, m, sess, i, c)
	}

	const n = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	var mu sync.Mutex
	commits := 0
	results := make([]error, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start

			_, err := m.Finalize(t.Context(), sess.ID, func(string, *Session) (string, string, error) {
				mu.Lock()
				commits++
				mu.Unlock()
				// Small delay to widen the race window (the per-session lock
				// still serializes the whole operation).
				time.Sleep(20 * time.Millisecond)
				return "rec-concurrent", "f.bin", nil
			})
			results[i] = err
		}(i)
	}

	close(start)
	wg.Wait()

	if commits != 1 {
		t.Fatalf("expected exactly 1 commit invocation, got %d", commits)
	}

	var completed, conflict int
	for _, err := range results {
		switch {
		case err == nil:
			completed++
		case errors.Is(err, ErrAlreadyCompleted), errors.Is(err, ErrFinalizing):
			conflict++
		default:
			t.Fatalf("unexpected finalize error: %v", err)
		}
	}

	if completed != 1 || conflict != n-1 {
		t.Fatalf("expected 1 success and %d conflicts, got success=%d conflict=%d", n-1, completed, conflict)
	}
}

func TestFinalizeDigestMismatchCleansSession(t *testing.T) {
	t.Parallel()

	data, chunkSize, chunks := fixedFixture(t)
	m := newTestManager(t)

	// Create a session declaring the correct digest...
	sess := createFixtureSession(t, m, data, chunkSize)

	// ...but upload a corrupted chunk 0 (same length, different bytes/hash).
	corrupt := append([]byte(nil), chunks[0]...)
	corrupt[10] ^= 0xff

	// Directly store the corrupted bytes with the *correct* chunk checksum of
	// the original chunk would fail checksum verification; instead simulate a
	// manifest/assembly corruption by uploading all chunks normally and then
	// tampering with a part file before finalize.
	for i, c := range chunks {
		putChunkBytes(t, m, sess, i, c)
	}

	partPath := m.chunkPartPath(sess.ID, 0)
	f, err := os.OpenFile(partPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xff}, 0); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	commitCalled := false
	_, err = m.Finalize(t.Context(), sess.ID, func(string, *Session) (string, string, error) {
		commitCalled = true
		return "", "", nil
	})
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}
	if commitCalled {
		t.Fatal("commit must not be called when digest verification fails")
	}

	// The whole session directory must be purged.
	if _, err := os.Stat(m.sessionDir(sess.ID)); !os.IsNotExist(err) {
		t.Fatalf("session dir should be removed after digest failure, stat err=%v", err)
	}
}

func TestCancelRemovesSession(t *testing.T) {
	t.Parallel()

	data, chunkSize, chunks := fixedFixture(t)
	m := newTestManager(t)
	sess := createFixtureSession(t, m, data, chunkSize)
	putChunkBytes(t, m, sess, 0, chunks[0])

	if _, err := m.Cancel(t.Context(), sess.ID); err != nil {
		t.Fatalf("Cancel failed: %v", err)
	}

	if _, err := m.Get(t.Context(), sess.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after cancel, got %v", err)
	}

	if _, err := m.Cancel(t.Context(), sess.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second cancel expected ErrNotFound, got %v", err)
	}
}

func TestExpiryLazyAndSweep(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	m := NewManager(root).WithTTL(50 * time.Millisecond)
	t.Cleanup(m.Stop)

	sess, err := m.Create(t.Context(), CreateInput{
		CollectionID: "c", FieldName: "f", Filename: "a.bin",
		Size: 1, ChunkSize: 1, SHA256: sha256Hex([]byte("a")),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Lazy expiry on Get.
	time.Sleep(80 * time.Millisecond)
	if _, err := m.Get(t.Context(), sess.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if _, err := os.Stat(m.sessionDir(sess.ID)); !os.IsNotExist(err) {
		t.Fatal("expired session dir should be removed by Get")
	}

	// Sweep removes expired sessions without an access.
	sess2, err := m.Create(t.Context(), CreateInput{
		CollectionID: "c", FieldName: "f", Filename: "b.bin",
		Size: 1, ChunkSize: 1, SHA256: sha256Hex([]byte("b")),
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)

	removed, err := m.Sweep(t.Context())
	if err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected 1 swept session, got %d", removed)
	}
	if _, err := os.Stat(m.sessionDir(sess2.ID)); !os.IsNotExist(err) {
		t.Fatal("swept session dir should be removed")
	}
}

func TestInterruptedChunkLeavesNoPartAndRetrySucceeds(t *testing.T) {
	t.Parallel()

	data, chunkSize, chunks := fixedFixture(t)
	m := newTestManager(t)
	sess := createFixtureSession(t, m, data, chunkSize)

	// Simulate a connection dropping mid-body: the reader yields an error
	// after a partial read (equivalent to a broken TCP connection).
	partial := bytes.NewReader(chunks[0][:1234])
	broken := &failingReader{Reader: partial, failAfter: 1234, err: errors.New("connection reset by peer")}

	_, err := m.PutChunk(t.Context(), sess.ID, 0, sha256Hex(chunks[0]), broken)
	if err == nil {
		t.Fatal("expected the interrupted chunk write to fail")
	}

	// No final part may exist; a tmp file may have been removed by the manager.
	if _, err := os.Stat(m.chunkPartPath(sess.ID, 0)); !os.IsNotExist(err) {
		t.Fatal("partial/interrupted chunk must not produce a .part file")
	}

	// Status still reports chunk 0 missing.
	got, err := m.Get(t.Context(), sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(MissingChunks(got)) != 3 || MissingChunks(got)[0] != 0 {
		t.Fatalf("chunk 0 should be missing, got missing=%v", MissingChunks(got))
	}

	// Retry the full chunk successfully.
	res := putChunkBytes(t, m, sess, 0, chunks[0])
	if res.Duplicate {
		t.Fatal("retried chunk after interruption must be stored, not duplicate")
	}

	// Complete the rest and finalize with byte verification.
	putChunkBytes(t, m, sess, 1, chunks[1])
	putChunkBytes(t, m, sess, 2, chunks[2])

	var gotBytes []byte
	_, err = m.Finalize(t.Context(), sess.ID, func(p string, _ *Session) (string, string, error) {
		b, err := os.ReadFile(p)
		gotBytes = b
		return "rec", "f.bin", err
	})
	if err != nil {
		t.Fatalf("finalize after retry failed: %v", err)
	}
	if !bytes.Equal(gotBytes, data) {
		t.Fatal("bytes after interrupted-then-retried upload do not match")
	}
}

type failingReader struct {
	io.Reader
	readBytes int
	failAfter int
	err       error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.readBytes >= r.failAfter {
		return 0, r.err
	}
	n, err := r.Reader.Read(p)
	r.readBytes += n
	if r.readBytes >= r.failAfter {
		// Fail on the next read; but if this read crossed the threshold,
		// report the bytes first and the error afterwards via the next call.
		return n, nil
	}
	return n, err
}

func TestSessionIDPathSafety(t *testing.T) {
	t.Parallel()

	m := newTestManager(t)
	for _, id := range []string{"../etc", "cs_../x", "cs_short", "not-a-session"} {
		if _, err := m.Get(t.Context(), id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("id %q: expected ErrNotFound, got %v", id, err)
		}
	}

	sess := createFixtureSession(t, m, []byte("abc"), 1)
	if !validSessionID(sess.ID) {
		t.Fatalf("generated id %q must be valid", sess.ID)
	}
	if !strings.HasPrefix(sess.ID, sessionIDPrefix) {
		t.Fatalf("session id %q missing prefix", sess.ID)
	}
}
