package apis

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"
)

// Optional record version precondition (optimistic concurrency control).
//
// A client obtains the current record version from the "version" JSON field
// returned by every record read (list/view/create/update responses and
// realtime messages). To guard a write against lost updates it echoes the
// seen version back using ANY of the supported channels (in this priority):
//
//  1. the "version" field in the request body (JSON or multipart form),
//  2. the "version" query parameter (useful for DELETE),
//  3. the "X-Record-Version" / "X-Version" request header,
//  4. the standard "If-Match" header carrying the version ETag ("<n>").
//
// When the submitted version differs from the stored one (or the record was
// removed), the handler responds with 409 Conflict and a body whose "data"
// contains the CURRENT version ("version", "currentVersion") together with
// the expected one ("expectedVersion"). The stale write never reaches the
// persistence layer on the fast path, so it triggers no record request
// hooks, no file replacement and no realtime broadcast; the atomic SQL
// compare in the persistence layer is the race backstop for concurrent
// requests that both passed the initial check.
//
// Requests that omit any version precondition keep the historical
// last-write-wins behavior (old clients are unaffected). The version still
// advances on every successful write and is always returned by reads.
//
// The conflict response is only produced AFTER the record has been located
// in the URL's collection and passed the same access-rule filters as a normal
// read/write, so cross-collection ids and unauthorized records still yield
// 404/403 and never expose the current version or any record content.
const (
	recordVersionQueryParam  = core.RecordVersionField
	recordVersionHeader      = "X-Record-Version"
	recordVersionHeaderAlias = "X-Version"
	recordIfMatchHeader      = "If-Match"
)

// parseRecordVersionPrecondition extracts the optional seen-version from the
// request. The returned boolean reports whether a precondition was present.
//
// A present but malformed version yields a 400 ApiError. A non-numeric
// If-Match value (e.g. an unrelated ETag) is ignored instead of failing.
func parseRecordVersionPrecondition(
	e *core.RequestEvent,
	body map[string]any,
) (version int64, present bool, apiErr *router.ApiError) {
	// 1. body field (JSON or multipart)
	if body != nil {
		if raw, ok := body[core.RecordVersionField]; ok && raw != nil {
			v, err := parseRecordVersionValue(raw)
			if err != nil || v <= 0 {
				return 0, false, e.BadRequestError("Invalid record version precondition.", err)
			}
			return v, true, nil
		}
	}

	// 2. query parameter
	if raw := strings.TrimSpace(e.Request.URL.Query().Get(recordVersionQueryParam)); raw != "" {
		v, err := strconv.ParseInt(normalizeVersionToken(raw), 10, 64)
		if err != nil || v <= 0 {
			return 0, false, e.BadRequestError("Invalid record version precondition.", err)
		}
		return v, true, nil
	}

	// 3. custom headers
	for _, header := range []string{recordVersionHeader, recordVersionHeaderAlias} {
		if raw := strings.TrimSpace(e.Request.Header.Get(header)); raw != "" {
			v, err := parseRecordVersionValue(raw)
			if err != nil || v <= 0 {
				return 0, false, e.BadRequestError("Invalid record version precondition.", err)
			}
			return v, true, nil
		}
	}

	// 4. standard If-Match ETag precondition
	if raw := strings.TrimSpace(e.Request.Header.Get(recordIfMatchHeader)); raw != "" {
		if v, ok, err := parseIfMatchRecordVersion(raw); err != nil {
			return 0, false, e.BadRequestError("Invalid If-Match record version.", err)
		} else if ok {
			return v, true, nil
		}
	}

	return 0, false, nil
}

// parseRecordVersionValue normalizes a version value coming from a JSON
// number, a form/string value or an ETag-like token ("3", `"3"`, `W/"3"`).
func parseRecordVersionValue(raw any) (int64, error) {
	switch v := raw.(type) {
	case nil:
		return 0, errors.New("empty version")
	case int:
		if v <= 0 {
			return 0, fmt.Errorf("invalid version %d", v)
		}
		return int64(v), nil
	case int8:
		return parseRecordVersionValue(int64(v))
	case int16:
		return parseRecordVersionValue(int64(v))
	case int32:
		return parseRecordVersionValue(int64(v))
	case int64:
		if v <= 0 {
			return 0, fmt.Errorf("invalid version %d", v)
		}
		return v, nil
	case uint:
		return parseRecordVersionValue(int64(v))
	case uint64:
		return parseRecordVersionValue(int64(v))
	case float64:
		if v <= 0 || math.Trunc(v) != v {
			return 0, fmt.Errorf("invalid version %v", v)
		}
		return int64(v), nil
	case float32:
		return parseRecordVersionValue(float64(v))
	case json.Number:
		n, err := v.Int64()
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid version %q", v.String())
		}
		return n, nil
	case string:
		token := normalizeVersionToken(v)
		n, err := strconv.ParseInt(token, 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid version %q", v)
		}
		return n, nil
	default:
		return 0, fmt.Errorf("unsupported version value type %T", raw)
	}
}

// normalizeVersionToken strips ETag/quote wrappers and whitespace from a
// version token such as `W/"12"` or `"12"`.
func normalizeVersionToken(token string) string {
	token = strings.TrimSpace(token)
	token = strings.TrimPrefix(token, "W/")
	token = strings.TrimSpace(token)
	token = strings.Trim(token, `"`)
	return strings.TrimSpace(token)
}

// parseIfMatchRecordVersion extracts the first numeric record version from
// an If-Match header value. It returns present=false for "*" or for ETags
// that don't encode a numeric version.
func parseIfMatchRecordVersion(header string) (version int64, present bool, err error) {
	for _, token := range strings.Split(header, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if token == "*" {
			return 0, false, nil
		}
		n, parseErr := parseRecordVersionValue(token)
		if parseErr != nil {
			// skip unrelated/non-numeric ETags
			continue
		}
		return n, true, nil
	}
	return 0, false, nil
}

// newRecordVersionConflictApiError builds the standard conflict error
// envelope carrying the current version. The caller must have already
// authorized access to the record.
func newRecordVersionConflictApiError(e *core.RequestEvent, currentVersion, expectedVersion int64) *router.ApiError {
	apiErr := router.NewApiError(
		http.StatusConflict,
		"Record version conflict: the record was modified by another request. Reload the record and retry with the latest version.",
		nil,
	)
	apiErr.Data = map[string]any{
		core.RecordVersionField: currentVersion,
		"currentVersion":        currentVersion,
		"expectedVersion":       expectedVersion,
	}
	setRecordVersionHeaders(e, currentVersion)
	return apiErr
}

// recordVersionConflictApiError maps a persistence-level
// [core.RecordVersionConflictError] (the atomic CAS backstop for a race that
// passed the early check) to the public conflict response.
//
// The current version is re-fetched through the provided access-rule filter
// (the same one used by the handler's authorized fetch). If the record is
// gone or the caller no longer has access, a 404 is returned instead so that
// the conflict channel cannot be used to probe cross-collection or
// unauthorized records.
//
// It returns nil when writeErr is not a version conflict.
func recordVersionConflictApiError(
	e *core.RequestEvent,
	collection *core.Collection,
	recordId string,
	expectedVersion int64,
	ruleFunc func(q *dbx.SelectQuery) error,
	writeErr error,
) *router.ApiError {
	var conflictErr *core.RecordVersionConflictError
	if !errors.As(writeErr, &conflictErr) {
		return nil
	}

	currentVersion := expectedVersion
	record, fetchErr := e.App.FindRecordById(collection, recordId, ruleFunc)
	if fetchErr != nil || record == nil {
		return e.NotFoundError("", fetchErr)
	}
	currentVersion = record.Version()

	return newRecordVersionConflictApiError(e, currentVersion, expectedVersion)
}

// setRecordVersionHeaders exposes the record version through conventional
// response headers as a convenience for HTTP-level optimistic concurrency
// clients (the JSON "version" field remains the primary contract).
func setRecordVersionHeaders(e *core.RequestEvent, version int64) {
	if version <= 0 || e == nil || e.Response == nil {
		return
	}
	v := strconv.FormatInt(version, 10)
	header := e.Response.Header()
	header.Set(recordVersionHeader, v)
	header.Set("ETag", fmt.Sprintf(`"%s"`, v))
}
