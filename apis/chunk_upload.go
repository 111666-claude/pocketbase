package apis

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/forms"
	"github.com/pocketbase/pocketbase/tools/chunkupload"
	"github.com/pocketbase/pocketbase/tools/filesystem"
	"github.com/pocketbase/pocketbase/tools/hook"
	"github.com/pocketbase/pocketbase/tools/inflector"
	"github.com/pocketbase/pocketbase/tools/router"
	"github.com/pocketbase/pocketbase/tools/search"
	"github.com/pocketbase/pocketbase/tools/security"
)

// chunkUploadsDirName is the local staging directory (relative to the app
// data dir) used for chunk upload sessions. It is deliberately outside the
// regular storage directory so that staged chunks can never be served as
// record files.
const chunkUploadsDirName = "chunk_uploads"

// chunkUploadTTLEnv allows overriding the default session TTL (in seconds),
// mainly useful for tests and operators that want shorter-lived sessions.
const chunkUploadTTLEnv = "PB_CHUNK_UPLOAD_TTL"

// bindChunkUploadApi registers the resumable chunked upload endpoints for
// single file fields.
//
// Endpoints (all under /api/files/chunk-sessions):
//
//	POST   ""                                    create a session
//	GET    "/{sessionId}"                        session status / received chunks
//	PUT    "/{sessionId}/chunks/{index}"         upload (or idempotently resubmit) a chunk
//	POST   "/{sessionId}/finalize"               verify + assemble + associate to a record
//	DELETE "/{sessionId}"                         cancel and purge the session
func bindChunkUploadApi(app core.App, filesGroup *router.RouterGroup[*core.RequestEvent]) {
	ttl := chunkupload.DefaultTTL
	if raw := strings.TrimSpace(os.Getenv(chunkUploadTTLEnv)); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			ttl = time.Duration(secs) * time.Second
		}
	}

	mgr := chunkupload.NewManager(filepath.Join(app.DataDir(), chunkUploadsDirName)).WithTTL(ttl)

	// Best-effort cleanup of sessions left behind by a previous process run.
	sweepCtx, sweepCancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, _ = mgr.Sweep(sweepCtx)
	sweepCancel()

	mgr.StartJanitor(chunkupload.JanitorSweepInterval)

	api := &chunkUploadApi{mgr: mgr}

	group := filesGroup.Group("/chunk-sessions")
	group.POST("", api.createSession)
	group.GET("/{sessionId}", api.sessionStatus)
	group.PUT("/{sessionId}/chunks/{index}", api.putChunk)
	group.POST("/{sessionId}/finalize", api.finalize)
	group.DELETE("/{sessionId}", api.cancel)

	// Stop the background sweeper when the app terminates (also covers the
	// test app Cleanup() path which triggers OnTerminate).
	app.OnTerminate().Bind(&hook.Handler[*core.TerminateEvent]{
		Id: "pbChunkUploadJanitor",
		Func: func(e *core.TerminateEvent) error {
			mgr.Stop()
			return e.Next()
		},
	})
}

type chunkUploadApi struct {
	mgr *chunkupload.Manager
}

// -------------------------------------------------------------------
// request/response DTOs
// -------------------------------------------------------------------

type chunkSessionCreateRequest struct {
	// Collection is the collection name or id owning the file field.
	Collection string `json:"collection"`

	// Field is the name of a single (MaxSelect <= 1) file field.
	Field string `json:"field"`

	// RecordID is optional. When set the session targets an existing record
	// update; when empty the finalize creates a new record.
	RecordID string `json:"recordId"`

	// Filename is the client-provided original file name.
	Filename string `json:"filename"`

	// Size is the total expected file length in bytes.
	Size int64 `json:"size"`

	// ChunkSize is the declared chunk size in bytes (the last chunk may be
	// shorter). If omitted the server default (1 MiB) is used.
	ChunkSize int64 `json:"chunkSize"`

	// SHA256 is the lowercase/uppercase hex SHA-256 digest of the whole
	// file; it is verified again after assembly before the record is touched.
	SHA256 string `json:"sha256"`
}

type chunkSessionResponse struct {
	ID                string     `json:"id"`
	Status            string     `json:"status"`
	CollectionID      string     `json:"collectionId"`
	Field             string     `json:"field"`
	RecordID          string     `json:"recordId,omitempty"`
	Filename          string     `json:"filename"`
	Size              int64      `json:"size"`
	ChunkSize         int64      `json:"chunkSize"`
	Chunks            int        `json:"chunks"`
	SHA256            string     `json:"sha256"`
	ReceivedChunks    []int      `json:"receivedChunks"`
	MissingChunks     []int      `json:"missingChunks"`
	CreatedAt         time.Time  `json:"createdAt"`
	ExpiresAt         time.Time  `json:"expiresAt"`
	CompletedAt       *time.Time `json:"completedAt,omitempty"`
	CommittedRecordID string     `json:"committedRecordId,omitempty"`
	CommittedFilename string     `json:"committedFilename,omitempty"`
}

type chunkAckResponse struct {
	ID             string    `json:"id"`
	Status         string    `json:"status"`
	Index          int       `json:"index"`
	Duplicate      bool      `json:"duplicate"`
	ReceivedChunks []int     `json:"receivedChunks"`
	MissingChunks  []int     `json:"missingChunks"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

func newChunkSessionResponse(s *chunkupload.Session) chunkSessionResponse {
	return chunkSessionResponse{
		ID:                s.ID,
		Status:            string(s.Status),
		CollectionID:      s.CollectionID,
		Field:             s.FieldName,
		RecordID:          s.RecordID,
		Filename:          s.Filename,
		Size:              s.Size,
		ChunkSize:         s.ChunkSize,
		Chunks:            s.Chunks,
		SHA256:            s.SHA256,
		ReceivedChunks:    chunkupload.ReceivedChunks(s),
		MissingChunks:     chunkupload.MissingChunks(s),
		CreatedAt:         s.CreatedAt,
		ExpiresAt:         s.ExpiresAt,
		CompletedAt:       s.CompletedAt,
		CommittedRecordID: s.CommittedRecordID,
		CommittedFilename: s.CommittedFilename,
	}
}

// -------------------------------------------------------------------
// handlers
// -------------------------------------------------------------------

func (api *chunkUploadApi) createSession(e *core.RequestEvent) error {
	var req chunkSessionCreateRequest
	if err := e.BindBody(&req); err != nil {
		return e.BadRequestError("Failed to read the chunk upload session data.", err)
	}

	req.Collection = strings.TrimSpace(req.Collection)
	req.Field = strings.TrimSpace(req.Field)
	req.RecordID = strings.TrimSpace(req.RecordID)
	req.Filename = strings.TrimSpace(req.Filename)
	req.SHA256 = strings.TrimSpace(req.SHA256)

	if req.Collection == "" || req.Field == "" {
		return e.BadRequestError("Missing required collection and field parameters.", nil)
	}
	if req.Filename == "" || len(req.Filename) > 255 {
		return e.BadRequestError("Invalid or missing filename.", nil)
	}
	if req.Size <= 0 {
		return e.BadRequestError("Invalid file size.", nil)
	}
	if !chunkupload.SHA256HexRegexp.MatchString(req.SHA256) {
		return e.BadRequestError("Invalid sha256: expected a 64 character hex digest.", nil)
	}
	if req.ChunkSize > chunkupload.MaxChunkSize {
		return e.BadRequestError(fmt.Sprintf("chunkSize must not exceed %d bytes.", chunkupload.MaxChunkSize), nil)
	}

	collection, err := e.App.FindCachedCollectionByNameOrId(req.Collection)
	if err != nil || collection == nil {
		return e.NotFoundError("Missing collection context.", err)
	}
	if collection.IsView() {
		return e.BadRequestError("Chunked uploads are not supported for view collections.", nil)
	}

	field := findChunkFileField(collection, req.Field)
	if field == nil {
		return e.NotFoundError("Missing or invalid single file field.", nil)
	}

	// Hidden fields are not writable through the API for non-superusers
	// (mirrors recordDataFromRequest which strips hidden fields).
	if field.Hidden && !e.HasSuperuserAuth() {
		return e.NotFoundError("Missing or invalid file field.", nil)
	}

	requestInfo, err := e.RequestInfo()
	if err != nil {
		return e.BadRequestError("", err)
	}

	// Enforce the record permissions up-front so that clients on weak
	// networks don't spend bandwidth on a session they can't commit.
	if req.RecordID != "" {
		if _, err := authorizeChunkRecordUpdate(e, collection, req.RecordID, requestInfo); err != nil {
			return err
		}
	} else {
		if err := authorizeChunkRecordCreate(e, collection, requestInfo); err != nil {
			return err
		}
	}

	maxSize := effectiveFileFieldMaxSize(field)
	if req.Size > maxSize {
		return e.BadRequestError(
			fmt.Sprintf("The file size %d exceeds the field maximum allowed size of %d bytes.", req.Size, maxSize),
			nil,
		)
	}

	authID, authCollection := "", ""
	if e.Auth != nil {
		authID = e.Auth.Id
		authCollection = e.Auth.Collection().Name
	}

	sess, err := api.mgr.Create(e.Request.Context(), chunkupload.CreateInput{
		CollectionID:   collection.Id,
		FieldName:      field.Name,
		RecordID:       req.RecordID,
		AuthID:         authID,
		AuthCollection: authCollection,
		Filename:       req.Filename,
		Size:           req.Size,
		ChunkSize:      req.ChunkSize,
		SHA256:         req.SHA256,
		MaxFileSize:    maxSize,
	})
	if err != nil {
		return mapChunkSessionError(e, nil, err)
	}

	return e.JSON(http.StatusCreated, newChunkSessionResponse(sess))
}

func (api *chunkUploadApi) sessionStatus(e *core.RequestEvent) error {
	id := e.Request.PathValue("sessionId")

	sess, err := api.mgr.Get(e.Request.Context(), id)
	if err != nil {
		return mapChunkSessionError(e, nil, err)
	}

	if err := enforceSessionAccess(e, sess); err != nil {
		return err
	}

	return e.JSON(http.StatusOK, newChunkSessionResponse(sess))
}

func (api *chunkUploadApi) putChunk(e *core.RequestEvent) error {
	id := e.Request.PathValue("sessionId")

	index, err := strconv.Atoi(strings.TrimSpace(e.Request.PathValue("index")))
	if err != nil || index < 0 {
		return e.BadRequestError("Invalid chunk index: expected a non-negative integer.", nil)
	}

	// Resolve and authorize the session before touching the request body.
	sess, err := api.mgr.Get(e.Request.Context(), id)
	if err != nil {
		return mapChunkSessionError(e, nil, err)
	}
	if err := enforceSessionAccess(e, sess); err != nil {
		return err
	}

	chunkSHA := e.Request.URL.Query().Get("sha256")

	result, err := api.mgr.PutChunk(e.Request.Context(), id, index, chunkSHA, e.Request.Body)
	if err != nil {
		// A client disconnect while streaming the chunk surfaces as a raw
		// read error; the temp chunk is already removed by the manager.
		return mapChunkSessionError(e, sess, err)
	}

	ack := chunkAckResponse{
		ID:             result.Session.ID,
		Status:         string(result.Session.Status),
		Index:          result.Index,
		Duplicate:      result.Duplicate,
		ReceivedChunks: chunkupload.ReceivedChunks(result.Session),
		MissingChunks:  chunkupload.MissingChunks(result.Session),
		ExpiresAt:      result.Session.ExpiresAt,
	}

	return e.JSON(http.StatusOK, ack)
}

func (api *chunkUploadApi) finalize(e *core.RequestEvent) error {
	id := e.Request.PathValue("sessionId")

	sess, err := api.mgr.Get(e.Request.Context(), id)
	if err != nil {
		return mapChunkSessionError(e, nil, err)
	}
	if err := enforceSessionAccess(e, sess); err != nil {
		return err
	}

	collection, err := e.App.FindCachedCollectionByNameOrId(sess.CollectionID)
	if err != nil || collection == nil {
		return e.NotFoundError("Missing collection context.", err)
	}

	field := findChunkFileField(collection, sess.FieldName)
	if field == nil {
		return e.NotFoundError("Missing or invalid file field.", nil)
	}
	if field.Hidden && !e.HasSuperuserAuth() {
		return e.NotFoundError("Missing or invalid file field.", nil)
	}

	requestInfo, err := e.RequestInfo()
	if err != nil {
		return e.BadRequestError("", err)
	}

	// Re-check the record permissions with the finalize request's auth state
	// (permissions may have changed since the session was created).
	var targetRecord *core.Record
	if sess.RecordID != "" {
		targetRecord, err = authorizeChunkRecordUpdate(e, collection, sess.RecordID, requestInfo)
		if err != nil {
			return err
		}
	} else {
		if err := authorizeChunkRecordCreate(e, collection, requestInfo); err != nil {
			return err
		}
	}

	var savedRecord *core.Record

	finalized, finalizeErr := api.mgr.Finalize(e.Request.Context(), id, func(assembledPath string, s *chunkupload.Session) (string, string, error) {
		upload, fileErr := filesystem.NewFileFromLocalPath(assembledPath, s.Filename)
		if fileErr != nil {
			return "", "", fileErr
		}
		// The assembled length was just verified against s.Size.
		upload.Size = s.Size

		// Update the authorized existing record or create a new one carrying
		// only the chunked file field (other required fields are enforced by
		// the record validators).
		record := targetRecord
		if record == nil {
			record = core.NewRecord(collection)
		}

		form := forms.NewRecordUpsert(e.App, record)
		if e.HasSuperuserAuth() {
			form.GrantSuperuserAccess()
		}
		form.SetContext(e.Request.Context())
		form.Load(map[string]any{s.FieldName: upload})

		if submitErr := form.Submit(); submitErr != nil {
			return "", "", submitErr
		}

		savedRecord = record
		return record.Id, record.GetString(s.FieldName), nil
	})
	if finalizeErr != nil {
		// Concurrent loser / already completed: surface the committed target.
		if errors.Is(finalizeErr, chunkupload.ErrAlreadyCompleted) && finalized != nil {
			return chunkAlreadyCompletedError(finalized)
		}

		// Record association/validation errors (size, mime, required fields,
		// unique indexes, ...) are returned as the standard 400 payload so
		// clients get the same field-level details as the regular record API.
		if !isChunkSentinelError(finalizeErr) {
			return firstApiError(finalizeErr, e.BadRequestError("Failed to finalize chunk upload.", finalizeErr))
		}

		return mapChunkSessionError(e, finalized, finalizeErr)
	}

	if savedRecord == nil {
		return e.InternalServerError("Chunk finalization did not produce a record.", nil)
	}

	if err := EnrichRecord(e, savedRecord); err != nil {
		return firstApiError(err, e.InternalServerError("Failed to enrich record.", err))
	}

	status := http.StatusOK
	if sess.RecordID == "" {
		status = http.StatusCreated
	}

	return e.JSON(status, savedRecord)
}

func (api *chunkUploadApi) cancel(e *core.RequestEvent) error {
	id := e.Request.PathValue("sessionId")

	sess, err := api.mgr.Get(e.Request.Context(), id)
	if err != nil {
		return mapChunkSessionError(e, nil, err)
	}
	if err := enforceSessionAccess(e, sess); err != nil {
		return err
	}

	if _, err := api.mgr.Cancel(e.Request.Context(), id); err != nil {
		return mapChunkSessionError(e, sess, err)
	}

	return e.NoContent(http.StatusNoContent)
}

// -------------------------------------------------------------------
// permissions
// -------------------------------------------------------------------

// enforceSessionAccess ensures the current request may operate on the session.
//
// Access model:
//   - superusers always allowed;
//   - a session created by an authenticated auth record is bound to that
//     auth record id (the token identity is re-checked on every request);
//   - a guest-created session (AuthID empty) is a capability holder: the
//     unguessable random session id is the access credential.
func enforceSessionAccess(e *core.RequestEvent, sess *chunkupload.Session) error {
	if e.HasSuperuserAuth() {
		return nil
	}

	if sess.AuthID == "" {
		return nil
	}

	if e.Auth != nil && e.Auth.Id == sess.AuthID {
		return nil
	}

	return e.ForbiddenError("You are not allowed to access this chunk upload session.", nil)
}

// authorizeChunkRecordUpdate mirrors the record update handler's rule check:
// the record is fetched with the collection UpdateRule applied as a filter,
// so a missing/forbidden record surfaces as 404 (existence is not leaked).
func authorizeChunkRecordUpdate(
	e *core.RequestEvent,
	collection *core.Collection,
	recordID string,
	requestInfo *core.RequestInfo,
) (*core.Record, error) {
	hasSuperuserAuth := requestInfo.HasSuperuserAuth()

	if !hasSuperuserAuth && collection.UpdateRule == nil {
		return nil, e.ForbiddenError("Only superusers can update records in this collection.", nil)
	}

	ruleFunc := func(q *dbx.SelectQuery) error {
		if !hasSuperuserAuth && collection.UpdateRule != nil && *collection.UpdateRule != "" {
			resolver := core.NewRecordFieldResolver(e.App, collection, requestInfo, true)

			expr, err := search.FilterData(*collection.UpdateRule).BuildExpr(resolver)
			if err != nil {
				return err
			}
			q.AndWhere(expr)

			if err := resolver.UpdateQuery(q); err != nil {
				return err
			}
		}
		return nil
	}

	record, err := e.App.FindRecordById(collection, recordID, ruleFunc)
	if err != nil || record == nil {
		return nil, firstApiError(err, e.NotFoundError("", err))
	}

	return record, nil
}

// authorizeChunkRecordCreate checks the collection CreateRule using a
// synthetic single-row CTE built from a dummy record, matching the regular
// record create handler's evaluation strategy.
func authorizeChunkRecordCreate(
	e *core.RequestEvent,
	collection *core.Collection,
	requestInfo *core.RequestInfo,
) error {
	if requestInfo.HasSuperuserAuth() {
		return nil
	}

	if collection.CreateRule == nil {
		return e.ForbiddenError("Only superusers can create records in this collection.", nil)
	}

	if *collection.CreateRule == "" {
		return nil // public create rule
	}

	// Build a dummy record that carries the file field so rule expressions
	// referencing the field (eg. `doc != ""`) evaluate meaningfully.
	dummyRecord := core.NewRecord(collection)
	dummyRandomPart := "__chunk_create__" + security.PseudorandomString(6)
	dummyRecord.SetRaw(core.FieldNameId, "__temp_id__"+dummyRandomPart)
	dummyRecord.SetVerified(false)

	dummyExport, err := dummyRecord.DBExport(e.App)
	if err != nil {
		return e.BadRequestError("Failed to evaluate the collection create rule.", err)
	}

	dummyParams := make(dbx.Params, len(dummyExport))
	selects := make([]string, 0, len(dummyExport))
	for k, v := range dummyExport {
		k = inflector.Columnify(k)
		param := "__chunk_create__" + k
		dummyParams[param] = v
		selects = append(selects, "{:"+param+"} AS [["+k+"]]")
	}

	// Shallow clone the collection with unique names to avoid CTE/table
	// name collisions, same as the record create handler.
	dummyCollection := *collection
	dummyCollection.Id += dummyRandomPart
	dummyCollection.Name += inflector.Columnify(dummyRandomPart)

	withFrom := fmt.Sprintf("WITH {{%s}} as (SELECT %s)", dummyCollection.Name, strings.Join(selects, ","))

	ruleQuery := e.App.ConcurrentDB().Select("(1)").PreFragment(withFrom).From(dummyCollection.Name).AndBind(dummyParams)

	resolver := core.NewRecordFieldResolver(e.App, &dummyCollection, requestInfo, true)

	expr, err := search.FilterData(*collection.CreateRule).BuildExpr(resolver)
	if err != nil {
		return e.BadRequestError("Failed to evaluate the collection create rule.", err)
	}
	ruleQuery.AndWhere(expr)

	if err := resolver.UpdateQuery(ruleQuery); err != nil {
		return e.BadRequestError("Failed to evaluate the collection create rule.", err)
	}

	var exists int
	if err := ruleQuery.Limit(1).Row(&exists); err != nil || exists == 0 {
		return e.ForbiddenError("The request doesn't satisfy the collection create rule.", nil)
	}

	return nil
}

// -------------------------------------------------------------------
// helpers
// -------------------------------------------------------------------

func findChunkFileField(collection *core.Collection, name string) *core.FileField {
	field := collection.Fields.GetByName(name)
	if field == nil || field.Type() != core.FieldTypeFile {
		return nil
	}

	fileField, ok := field.(*core.FileField)
	if !ok {
		return nil
	}

	// This feature is scoped to a single file per session/field.
	if fileField.IsMultiple() {
		return nil
	}

	return fileField
}

func effectiveFileFieldMaxSize(f *core.FileField) int64 {
	if f.MaxSize <= 0 {
		return core.DefaultFileFieldMaxSize
	}
	return f.MaxSize
}

func isChunkSentinelError(err error) bool {
	return errors.Is(err, chunkupload.ErrNotFound) ||
		errors.Is(err, chunkupload.ErrExpired) ||
		errors.Is(err, chunkupload.ErrAlreadyCompleted) ||
		errors.Is(err, chunkupload.ErrFinalizing) ||
		errors.Is(err, chunkupload.ErrChunkExists) ||
		errors.Is(err, chunkupload.ErrChunkOutOfRange) ||
		errors.Is(err, chunkupload.ErrChecksumMismatch) ||
		errors.Is(err, chunkupload.ErrLengthMismatch) ||
		errors.Is(err, chunkupload.ErrDigestMismatch) ||
		errors.Is(err, chunkupload.ErrBadRequest)
}

// chunkAlreadyCompletedError builds the 409 response for a session that was
// already committed. The Data map is assigned directly (rather than passed as
// rawErrData) so the committed record/filename strings are not reinterpreted
// as field validation errors by [router.NewApiError].
func chunkAlreadyCompletedError(sess *chunkupload.Session) *router.ApiError {
	apiErr := router.NewApiError(http.StatusConflict, "Chunk upload session has already been finalized.", nil)
	apiErr.Data = map[string]any{
		"recordId":  sess.CommittedRecordID,
		"filename":  sess.CommittedFilename,
		"sessionId": sess.ID,
	}
	return apiErr
}

// mapChunkSessionError maps manager sentinel errors to HTTP API errors.
// The optional sess is used to enrich the already-completed conflict data.
func mapChunkSessionError(e *core.RequestEvent, sess *chunkupload.Session, err error) error {
	switch {
	case errors.Is(err, chunkupload.ErrNotFound):
		return e.NotFoundError("Chunk upload session not found.", err)

	case errors.Is(err, chunkupload.ErrExpired):
		return e.Error(http.StatusGone, "Chunk upload session has expired.", err)

	case errors.Is(err, chunkupload.ErrAlreadyCompleted):
		if sess != nil {
			return chunkAlreadyCompletedError(sess)
		}
		return router.NewApiError(http.StatusConflict, "Chunk upload session has already been finalized.", err)

	case errors.Is(err, chunkupload.ErrFinalizing):
		return e.Error(http.StatusConflict, "Chunk upload finalization is already in progress.", err)

	case errors.Is(err, chunkupload.ErrChunkExists):
		return e.Error(http.StatusConflict, "The chunk index was already uploaded with a different checksum.", err)

	case errors.Is(err, chunkupload.ErrChecksumMismatch):
		return e.BadRequestError("Chunk checksum verification failed.", err)

	case errors.Is(err, chunkupload.ErrLengthMismatch):
		return e.BadRequestError("Chunk length verification failed.", err)

	case errors.Is(err, chunkupload.ErrDigestMismatch):
		return e.BadRequestError("Whole-file digest verification failed.", err)

	case errors.Is(err, chunkupload.ErrChunkOutOfRange), errors.Is(err, chunkupload.ErrBadRequest):
		return e.BadRequestError("Invalid chunk upload request.", err)

	default:
		return e.InternalServerError("Chunk upload operation failed.", err)
	}
}
