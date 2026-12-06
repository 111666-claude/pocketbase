// Package chunkupload implements a file-backed, time-limited chunked upload
// session store for the PocketBase chunked file upload API.
//
// Each session is isolated in its own directory under the configured root:
//
//	<root>/<sessionID>/session.json    - durable session manifest (atomic writes)
//	<root>/<sessionID>/chunks/<i>.part - verified chunk bytes
//	<root>/<sessionID>/chunks/<i>.tmp  - chunk currently being written
//	<root>/<sessionID>/assembled       - fully assembled and digest-verified file
//
// Chunk writes are atomic (temp file + rename) and idempotent for the same
// chunk index + checksum. All staging state lives on the local data dir and
// is never served by the regular file download routes (which only resolve
// files stored under a record's storage path). The assembled file is handed
// to the record pipeline, which copies it into the configured regular
// filesystem (local storage or S3) and performs the usual field validations.
package chunkupload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pocketbase/pocketbase/tools/security"
)

const (
	// DefaultTTL is the default lifetime of a chunk upload session.
	DefaultTTL = 2 * time.Hour

	// DefaultChunkSize is used when the client doesn't declare a chunk size.
	DefaultChunkSize int64 = 1 << 20 // 1 MiB

	// MaxChunkSize is the largest accepted chunk. It stays comfortably below
	// the global API request body limit (32 MiB) even after middleware wrapping.
	MaxChunkSize int64 = 16 << 20 // 16 MiB

	// sessionIDPrefix prefixes every generated session id.
	sessionIDPrefix = "cs_"

	// sessionIDRandomLen is the number of random alphanumeric chars in a session id.
	sessionIDRandomLen = 24

	// JanitorSweepInterval is the default interval between expired-session sweeps.
	JanitorSweepInterval = 5 * time.Minute
)

var (
	// SHA256HexRegexp matches a lowercase/uppercase 64 char hex SHA-256 digest.
	SHA256HexRegexp = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

	sessionIDRegexp = regexp.MustCompile(`^cs_[a-z0-9]{16,64}$`)
)

// Status defines the lifecycle state of a session manifest.
type Status string

const (
	// StatusActive accepts chunk uploads and status queries.
	StatusActive Status = "active"

	// StatusFinalizing is the claim state while the final commit is running.
	StatusFinalizing Status = "finalizing"

	// StatusCompleted means the assembled file was associated with a record.
	// The chunk bytes are removed but the manifest is retained until expiry
	// so that late concurrent finalize attempts receive a stable conflict.
	StatusCompleted Status = "completed"
)

// Sentinel errors mapped to HTTP statuses by the API layer.
var (
	ErrNotFound         = errors.New("chunk upload session not found")
	ErrExpired          = errors.New("chunk upload session expired")
	ErrAlreadyCompleted = errors.New("chunk upload session has already been finalized")
	ErrFinalizing       = errors.New("chunk upload finalization is already in progress")
	ErrChunkExists      = errors.New("chunk index already uploaded with a different checksum")
	ErrChunkOutOfRange  = errors.New("chunk index is out of range")
	ErrChecksumMismatch = errors.New("chunk checksum mismatch")
	ErrLengthMismatch   = errors.New("chunk length mismatch")
	ErrDigestMismatch   = errors.New("whole-file digest mismatch")
	ErrBadRequest       = errors.New("invalid chunk upload session request")
)

// ChunkMeta stores the verified metadata of a single received chunk.
type ChunkMeta struct {
	Index      int       `json:"index"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	ReceivedAt time.Time `json:"receivedAt"`
}

// Session is the durable manifest of a chunked upload session.
type Session struct {
	ID                string             `json:"id"`
	Status            Status             `json:"status"`
	CollectionID      string             `json:"collectionId"`
	FieldName         string             `json:"fieldName"`
	RecordID          string             `json:"recordId,omitempty"`
	AuthID            string             `json:"authId,omitempty"`
	AuthCollection    string             `json:"authCollection,omitempty"`
	Filename          string             `json:"filename"`
	Size              int64              `json:"size"`
	ChunkSize         int64              `json:"chunkSize"`
	Chunks            int                `json:"chunks"`
	SHA256            string             `json:"sha256"`
	CreatedAt         time.Time          `json:"createdAt"`
	ExpiresAt         time.Time          `json:"expiresAt"`
	CompletedAt       *time.Time         `json:"completedAt,omitempty"`
	CommittedRecordID string             `json:"committedRecordId,omitempty"`
	CommittedFilename string             `json:"committedFilename,omitempty"`
	ChunksMeta        map[int]*ChunkMeta `json:"chunksMeta"`
}

// CreateInput defines the validated-by-the-caller session creation parameters.
//
// The API layer is responsible for resolving the collection/file field and
// enforcing field size/type and record permission rules; the manager enforces
// the transport-level invariants (positive size, chunk bounds, digest format).
type CreateInput struct {
	CollectionID   string
	FieldName      string
	RecordID       string
	AuthID         string
	AuthCollection string
	Filename       string
	Size           int64
	ChunkSize      int64
	SHA256         string

	// MaxFileSize is the field's effective maximum file size in bytes.
	// A positive value additionally rejects an oversized declared total.
	MaxFileSize int64
}

// CommitFunc is invoked by [Manager.Finalize] after the chunks are assembled
// and the whole-file length/digest verified. It performs the record
// association (typically via the record upsert form). Returning an error
// aborts the finalize and causes the manager to remove the whole session
// staging directory.
type CommitFunc func(assembledPath string, sess *Session) (recordID string, finalFilename string, err error)

// Manager is a file-backed chunk session store.
//
// A Manager is safe for concurrent use. Per-session mutexes serialize chunk
// writes and finalize/cancel operations for the same session; different
// sessions proceed independently.
type Manager struct {
	root         string
	ttl          time.Duration
	maxChunkSize int64

	// locks maps session id -> *sync.Mutex.
	locks sync.Map

	stopOnce  sync.Once
	stopCh    chan struct{}
	janitorWg sync.WaitGroup
}

// NewManager creates a new session store rooted at root (created if missing).
func NewManager(root string) *Manager {
	m := &Manager{
		root:         root,
		ttl:          DefaultTTL,
		maxChunkSize: MaxChunkSize,
		stopCh:       make(chan struct{}),
	}

	if err := os.MkdirAll(root, 0o755); err != nil {
		// The first actual session operation will surface the error.
		_ = err
	}

	return m
}

// Root returns the staging root directory.
func (m *Manager) Root() string {
	return m.root
}

// WithTTL overrides the session lifetime (non-positive values are ignored).
func (m *Manager) WithTTL(ttl time.Duration) *Manager {
	if ttl > 0 {
		m.ttl = ttl
	}
	return m
}

// WithMaxChunkSize overrides the maximum accepted chunk size (non-positive
// values are ignored).
func (m *Manager) WithMaxChunkSize(max int64) *Manager {
	if max > 0 {
		m.maxChunkSize = max
	}
	return m
}

// Create validates the input, allocates a session id and persists a new
// session manifest and its chunk directory.
func (m *Manager) Create(ctx context.Context, in CreateInput) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	in.CollectionID = strings.TrimSpace(in.CollectionID)
	in.FieldName = strings.TrimSpace(in.FieldName)
	in.RecordID = strings.TrimSpace(in.RecordID)
	in.AuthID = strings.TrimSpace(in.AuthID)
	in.AuthCollection = strings.TrimSpace(in.AuthCollection)
	in.Filename = strings.TrimSpace(in.Filename)
	in.SHA256 = strings.ToLower(strings.TrimSpace(in.SHA256))

	if in.CollectionID == "" || in.FieldName == "" {
		return nil, fmt.Errorf("%w: collection and field are required", ErrBadRequest)
	}
	if in.Filename == "" {
		return nil, fmt.Errorf("%w: filename is required", ErrBadRequest)
	}
	if len(in.Filename) > 255 {
		return nil, fmt.Errorf("%w: filename is too long", ErrBadRequest)
	}
	if in.Size <= 0 {
		return nil, fmt.Errorf("%w: size must be a positive number", ErrBadRequest)
	}
	if in.MaxFileSize > 0 && in.Size > in.MaxFileSize {
		return nil, fmt.Errorf("%w: declared size %d exceeds the field maximum of %d bytes", ErrBadRequest, in.Size, in.MaxFileSize)
	}
	if !SHA256HexRegexp.MatchString(in.SHA256) {
		return nil, fmt.Errorf("%w: sha256 must be a 64 char hex digest", ErrBadRequest)
	}

	if in.ChunkSize <= 0 {
		in.ChunkSize = DefaultChunkSize
	}
	if in.ChunkSize > m.maxChunkSize {
		return nil, fmt.Errorf("%w: chunkSize must be <= %d bytes", ErrBadRequest, m.maxChunkSize)
	}
	if in.ChunkSize > in.Size {
		// A chunk larger than the whole file is meaningless; collapse to one chunk.
		in.ChunkSize = in.Size
	}

	chunks := int((in.Size + in.ChunkSize - 1) / in.ChunkSize)
	if chunks < 1 {
		return nil, fmt.Errorf("%w: invalid chunk layout", ErrBadRequest)
	}

	now := time.Now().UTC()
	sess := &Session{
		ID:             newSessionID(),
		Status:         StatusActive,
		CollectionID:   in.CollectionID,
		FieldName:      in.FieldName,
		RecordID:       in.RecordID,
		AuthID:         in.AuthID,
		AuthCollection: in.AuthCollection,
		Filename:       in.Filename,
		Size:           in.Size,
		ChunkSize:      in.ChunkSize,
		Chunks:         chunks,
		SHA256:         in.SHA256,
		CreatedAt:      now,
		ExpiresAt:      now.Add(m.ttl),
		ChunksMeta:     map[int]*ChunkMeta{},
	}

	dir := m.sessionDir(sess.ID)
	if err := os.MkdirAll(filepath.Join(dir, "chunks"), 0o755); err != nil {
		return nil, fmt.Errorf("failed to create session directory: %w", err)
	}

	if err := m.writeManifest(sess); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}

	return sess, nil
}

// Get loads a session manifest. An expired session is removed and
// [ErrExpired] is returned.
func (m *Manager) Get(ctx context.Context, id string) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sess, err := m.load(id)
	if err != nil {
		return nil, err
	}

	if m.isExpired(sess, time.Now().UTC()) {
		m.mustRemove(id)
		return nil, ErrExpired
	}

	return sess, nil
}

// PutChunk stores and verifies a single chunk.
//
// The chunk index and its hex SHA-256 checksum are validated against the
// session's declared layout. Re-submitting an already accepted chunk with the
// same checksum is a no-op success (duplicate=true); a different checksum for
// the same index returns [ErrChunkExists]. The reader is consumed at most the
// expected chunk length plus one byte to detect oversize submissions.
func (m *Manager) PutChunk(ctx context.Context, id string, index int, expectedSHA string, r io.Reader) (*ChunkResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if !validSessionID(id) {
		return nil, ErrNotFound
	}
	if index < 0 {
		return nil, fmt.Errorf("%w: %d", ErrChunkOutOfRange, index)
	}

	expectedSHA = strings.ToLower(strings.TrimSpace(expectedSHA))
	if !SHA256HexRegexp.MatchString(expectedSHA) {
		return nil, fmt.Errorf("%w: chunk sha256 checksum is required", ErrBadRequest)
	}

	mu := m.lockFor(id)
	mu.Lock()
	defer mu.Unlock()

	sess, err := m.load(id)
	if err != nil {
		return nil, err
	}

	if err := m.checkUsable(sess); err != nil {
		return nil, err
	}

	if index >= sess.Chunks {
		return nil, fmt.Errorf("%w: index %d (total %d)", ErrChunkOutOfRange, index, sess.Chunks)
	}

	wantLen := chunkLength(sess.Size, sess.ChunkSize, index)

	// Idempotent replay of an already verified chunk.
	if meta, ok := sess.ChunksMeta[index]; ok {
		if meta.SHA256 == expectedSHA && meta.Size == wantLen {
			if _, statErr := os.Stat(m.chunkPartPath(id, index)); statErr == nil {
				return &ChunkResult{Session: sess, Index: index, Duplicate: true}, nil
			}
			// The manifest says the chunk exists but the part file is gone;
			// fall through and rewrite it.
		} else {
			return nil, fmt.Errorf("%w: index %d", ErrChunkExists, index)
		}
	}

	tmpPath := m.chunkTmpPath(id, index)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("failed to create chunk temp file: %w", err)
	}

	hasher := sha256.New()
	// Limit to wantLen+1 so an over-long chunk is detected precisely.
	limited := io.LimitReader(r, wantLen+1)
	n, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	closeErr := f.Close()

	if copyErr != nil {
		_ = os.Remove(tmpPath)
		// Surface connection/body read errors as-is (e.g. client disconnect).
		return nil, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, closeErr
	}

	if n != wantLen {
		_ = os.Remove(tmpPath)
		if n > wantLen {
			return nil, fmt.Errorf("%w: chunk %d is %d bytes, expected %d", ErrLengthMismatch, index, n, wantLen)
		}
		return nil, fmt.Errorf("%w: chunk %d is %d bytes, expected %d", ErrLengthMismatch, index, n, wantLen)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if gotSHA != expectedSHA {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("%w: chunk %d", ErrChecksumMismatch, index)
	}

	if err := os.Rename(tmpPath, m.chunkPartPath(id, index)); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to finalize chunk file: %w", err)
	}

	sess.ChunksMeta[index] = &ChunkMeta{
		Index:      index,
		Size:       wantLen,
		SHA256:     gotSHA,
		ReceivedAt: time.Now().UTC(),
	}

	if err := m.writeManifest(sess); err != nil {
		return nil, err
	}

	return &ChunkResult{Session: sess, Index: index, Duplicate: false}, nil
}

// ChunkResult is the outcome of a [Manager.PutChunk] call.
type ChunkResult struct {
	Session   *Session
	Index     int
	Duplicate bool
}

// Finalize claims the session, verifies every chunk, assembles the whole
// file and checks its total length and SHA-256 digest, and then invokes
// commit to associate the assembled file with a record.
//
// The per-session lock is held for the whole operation so that concurrent
// finalize calls for the same session are serialized and exactly one commit
// callback runs. A second concurrent finalize receives [ErrAlreadyCompleted]
// (or [ErrFinalizing] if it somehow observes the claim state).
//
// Any verification or commit failure removes the entire session staging
// directory. On success the chunk bytes and assembled file are removed while
// the completed manifest is retained until its expiry.
func (m *Manager) Finalize(ctx context.Context, id string, commit CommitFunc) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validSessionID(id) {
		return nil, ErrNotFound
	}
	if commit == nil {
		return nil, fmt.Errorf("%w: commit callback is required", ErrBadRequest)
	}

	mu := m.lockFor(id)
	mu.Lock()
	defer mu.Unlock()

	sess, err := m.load(id)
	if err != nil {
		return nil, err
	}

	if m.isExpired(sess, time.Now().UTC()) {
		m.mustRemove(id)
		return nil, ErrExpired
	}

	switch sess.Status {
	case StatusCompleted:
		return sess, ErrAlreadyCompleted
	case StatusFinalizing:
		return sess, ErrFinalizing
	}

	// Claim the session so concurrent callers observe the in-progress state.
	sess.Status = StatusFinalizing
	if err := m.writeManifest(sess); err != nil {
		return nil, err
	}

	// Ensure every declared chunk was received.
	if len(sess.ChunksMeta) != sess.Chunks {
		_ = m.removeAll(id)
		return nil, fmt.Errorf("%w: received %d of %d chunks", ErrBadRequest, len(sess.ChunksMeta), sess.Chunks)
	}
	for i := 0; i < sess.Chunks; i++ {
		if _, ok := sess.ChunksMeta[i]; !ok {
			_ = m.removeAll(id)
			return nil, fmt.Errorf("%w: missing chunk %d", ErrBadRequest, i)
		}
	}

	// Assemble chunks in order while hashing the full stream.
	assembledTmp := filepath.Join(m.sessionDir(id), "assembled.tmp")
	out, err := os.OpenFile(assembledTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("failed to create assembled file: %w", err)
	}

	hasher := sha256.New()
	var total int64
	assembleErr := func() error {
		for i := 0; i < sess.Chunks; i++ {
			part, openErr := os.Open(m.chunkPartPath(id, i))
			if openErr != nil {
				return openErr
			}

			n, copyErr := io.Copy(io.MultiWriter(out, hasher), part)
			_ = part.Close()
			if copyErr != nil {
				return copyErr
			}

			meta := sess.ChunksMeta[i]
			if n != meta.Size {
				return fmt.Errorf("%w: chunk %d stored size %d does not match manifest %d", ErrLengthMismatch, i, n, meta.Size)
			}
			total += n
		}
		return nil
	}()

	closeErr := out.Close()

	if assembleErr != nil || closeErr != nil {
		_ = os.Remove(assembledTmp)
		_ = m.removeAll(id)
		if assembleErr != nil {
			return nil, assembleErr
		}
		return nil, closeErr
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if total != sess.Size {
		_ = m.removeAll(id)
		return nil, fmt.Errorf("%w: expected %d bytes, assembled %d", ErrLengthMismatch, sess.Size, total)
	}
	if !strings.EqualFold(gotSHA, sess.SHA256) {
		_ = m.removeAll(id)
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, sess.SHA256, gotSHA)
	}

	assembledPath := filepath.Join(m.sessionDir(id), "assembled")
	if err := os.Rename(assembledTmp, assembledPath); err != nil {
		_ = os.Remove(assembledTmp)
		_ = m.removeAll(id)
		return nil, fmt.Errorf("failed to finalize assembled file: %w", err)
	}

	// Associate the verified file with the record (one-shot).
	recordID, finalFilename, commitErr := commit(assembledPath, sess)
	if commitErr != nil {
		// Session-level failure: purge every temporary chunk.
		_ = m.removeAll(id)
		return nil, commitErr
	}

	// Success: remove the chunk bytes and the assembled staging file.
	_ = os.RemoveAll(filepath.Join(m.sessionDir(id), "chunks"))
	_ = os.Remove(assembledPath)

	completedAt := time.Now().UTC()
	sess.Status = StatusCompleted
	sess.CompletedAt = &completedAt
	sess.CommittedRecordID = recordID
	sess.CommittedFilename = finalFilename

	if err := m.writeManifest(sess); err != nil {
		// The record is already committed; do not fail the request because of
		// the tombstone manifest. We already removed the chunk data above.
		// Log via the returned session is not possible here; best-effort only.
		_ = err
	}

	return sess, nil
}

// Cancel permanently removes a session and all of its chunks.
//
// A completed session cannot be cancelled ([ErrAlreadyCompleted]); a session
// currently being finalized returns [ErrFinalizing].
func (m *Manager) Cancel(ctx context.Context, id string) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validSessionID(id) {
		return nil, ErrNotFound
	}

	mu := m.lockFor(id)
	mu.Lock()
	defer mu.Unlock()

	sess, err := m.load(id)
	if err != nil {
		return nil, err
	}

	switch sess.Status {
	case StatusCompleted:
		return sess, ErrAlreadyCompleted
	case StatusFinalizing:
		return sess, ErrFinalizing
	}

	if err := m.removeAll(id); err != nil {
		return nil, err
	}

	return sess, nil
}

// Sweep removes expired sessions (manifests whose ExpiresAt has passed).
// It is safe to call concurrently with session operations.
func (m *Manager) Sweep(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	entries, err := os.ReadDir(m.root)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}

	removed := 0
	now := time.Now().UTC()

	for _, entry := range entries {
		if !entry.IsDir() || !validSessionID(entry.Name()) {
			continue
		}

		id := entry.Name()
		sess, loadErr := m.load(id)
		if loadErr != nil {
			// A directory without a readable manifest may be a crashed
			// mid-creation session; leave it for the next sweep rather than
			// risk racing a freshly created session.
			continue
		}

		if !m.isExpired(sess, now) {
			continue
		}

		mu := m.lockFor(id)
		mu.Lock()
		removeErr := m.removeAll(id)
		mu.Unlock()

		if removeErr == nil {
			removed++
		}
	}

	return removed, nil
}

// StartJanitor starts a background goroutine that periodically sweeps expired
// sessions. It is idempotent with respect to [Manager.Stop].
func (m *Manager) StartJanitor(interval time.Duration) {
	if interval <= 0 {
		interval = JanitorSweepInterval
	}

	m.janitorWg.Add(1)
	go func() {
		defer m.janitorWg.Done()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_, _ = m.Sweep(ctx)
				cancel()
			}
		}
	}()
}

// Stop stops the janitor goroutine and waits for it to finish.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	m.janitorWg.Wait()
}

// ReceivedChunks returns the sorted indices of all received chunks.
func ReceivedChunks(sess *Session) []int {
	indices := make([]int, 0, len(sess.ChunksMeta))
	for i := range sess.ChunksMeta {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	return indices
}

// MissingChunks returns the sorted indices of chunks not yet received.
func MissingChunks(sess *Session) []int {
	received := make(map[int]struct{}, len(sess.ChunksMeta))
	for i := range sess.ChunksMeta {
		received[i] = struct{}{}
	}

	missing := make([]int, 0, sess.Chunks-len(received))
	for i := 0; i < sess.Chunks; i++ {
		if _, ok := received[i]; !ok {
			missing = append(missing, i)
		}
	}
	return missing
}

// -------------------------------------------------------------------
// internals
// -------------------------------------------------------------------

func (m *Manager) sessionDir(id string) string {
	return filepath.Join(m.root, id)
}

func (m *Manager) manifestPath(id string) string {
	return filepath.Join(m.sessionDir(id), "session.json")
}

func (m *Manager) chunkPartPath(id string, index int) string {
	return filepath.Join(m.sessionDir(id), "chunks", fmt.Sprintf("%d.part", index))
}

func (m *Manager) chunkTmpPath(id string, index int) string {
	return filepath.Join(m.sessionDir(id), "chunks", fmt.Sprintf("%d.tmp", index))
}

func (m *Manager) lockFor(id string) *sync.Mutex {
	v, _ := m.locks.LoadOrStore(id, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func (m *Manager) load(id string) (*Session, error) {
	if !validSessionID(id) {
		return nil, ErrNotFound
	}

	b, err := os.ReadFile(m.manifestPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return nil, err
	}

	var sess Session
	if err := json.Unmarshal(b, &sess); err != nil {
		return nil, fmt.Errorf("invalid session manifest: %w", err)
	}
	if sess.ID != id {
		return nil, fmt.Errorf("%w: manifest id mismatch", ErrNotFound)
	}
	if sess.ChunksMeta == nil {
		sess.ChunksMeta = map[int]*ChunkMeta{}
	}

	return &sess, nil
}

func (m *Manager) writeManifest(sess *Session) error {
	if sess.ChunksMeta == nil {
		sess.ChunksMeta = map[int]*ChunkMeta{}
	}

	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}

	tmpPath := m.manifestPath(sess.ID) + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return fmt.Errorf("failed to write session manifest: %w", err)
	}

	if err := os.Rename(tmpPath, m.manifestPath(sess.ID)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to persist session manifest: %w", err)
	}

	return nil
}

func (m *Manager) removeAll(id string) error {
	return os.RemoveAll(m.sessionDir(id))
}

func (m *Manager) mustRemove(id string) {
	_ = m.removeAll(id)
}

func (m *Manager) isExpired(sess *Session, now time.Time) bool {
	return now.After(sess.ExpiresAt)
}

// checkUsable ensures a session can accept chunk writes.
func (m *Manager) checkUsable(sess *Session) error {
	if m.isExpired(sess, time.Now().UTC()) {
		m.mustRemove(sess.ID)
		return ErrExpired
	}

	switch sess.Status {
	case StatusCompleted:
		return ErrAlreadyCompleted
	case StatusFinalizing:
		return ErrFinalizing
	default:
		return nil
	}
}

func chunkLength(totalSize, chunkSize int64, index int) int64 {
	start := int64(index) * chunkSize
	if start >= totalSize {
		return 0
	}

	end := start + chunkSize
	if end > totalSize {
		end = totalSize
	}

	return end - start
}

func newSessionID() string {
	return sessionIDPrefix + security.RandomStringWithAlphabet(sessionIDRandomLen, "abcdefghijklmnopqrstuvwxyz0123456789")
}

func validSessionID(id string) bool {
	return sessionIDRegexp.MatchString(id)
}
