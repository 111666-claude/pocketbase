package apis

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	validation "github.com/pocketbase/ozzo-validation/v4"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/hook"
	"github.com/pocketbase/pocketbase/tools/router"
	"github.com/pocketbase/pocketbase/tools/types"
)

// Service token middleware identifiers and priority.
const (
	DefaultLoadServiceTokenMiddlewareId       = "pbLoadServiceToken"
	DefaultLoadServiceTokenMiddlewarePriority = DefaultLoadAuthTokenMiddlewarePriority + 1
)

// serviceTokenRecordPathRegex matches exactly the collection record CRUD
// routes:
//
//	/api/collections/{collection}/records
//	/api/collections/{collection}/records/{id}
//
// Service tokens are never allowed to reach any other API surface (auth
// endpoints, collections administration, logs, backups, settings, ...).
var serviceTokenRecordPathRegex = regexp.MustCompile(`^/api/collections/[^/]+/records(?:/[^/]+)?/?$`)

// bindServiceTokenApi registers the superuser-only management endpoints for
// the revocable scoped service tokens.
func bindServiceTokenApi(app core.App, rg *router.RouterGroup[*core.RequestEvent]) {
	subGroup := rg.Group("/service-tokens").Bind(RequireSuperuserAuth())

	subGroup.POST("", serviceTokenCreate)
	subGroup.GET("", serviceTokenList)
	subGroup.GET("/{id}", serviceTokenView)
	subGroup.PATCH("/{id}", serviceTokenUpdate)
	subGroup.DELETE("/{id}", serviceTokenDelete)
	subGroup.POST("/{id}/revoke", serviceTokenRevoke)
	subGroup.POST("/{id}/rotate", serviceTokenRotate)
}

// loadServiceToken authenticates requests carrying a "pbst_" service token.
//
// On success it loads the token's owning auth record into e.Auth (so all
// original record rules keep working unchanged), stores the token row in the
// event context and attaches audit metadata to the request activity log.
//
// A presented but invalid/expired/revoked token is rejected immediately with
// 401 (the credential is explicit, so falling back to guest would only blur
// the revocation semantics). Requests without the service token prefix are
// left untouched and continue through the regular JWT auth path.
func loadServiceToken() *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id:       DefaultLoadServiceTokenMiddlewareId,
		Priority: DefaultLoadServiceTokenMiddlewarePriority,
		Func: func(e *core.RequestEvent) error {
			// already loaded by another middleware
			if e.Auth != nil {
				return e.Next()
			}

			rawToken := getAuthTokenFromRequest(e)
			if !strings.HasPrefix(rawToken, core.ServiceTokenPrefix) {
				return e.Next()
			}

			now := time.Now().UTC()

			token, err := core.FindServiceTokenByRawToken(e.App, rawToken)
			if err != nil {
				e.App.Logger().Debug("loadServiceToken lookup failure", "error", err)
				e.Set(RequestEventKeyLogMeta, core.ServiceTokenAuditMeta(nil, nil, map[string]any{
					"rejectReason": "unknown_token",
				}))
				return e.UnauthorizedError("Invalid service token.", nil)
			}

			if validateErr := core.ValidateServiceToken(token, now); validateErr != nil {
				e.App.Logger().Debug("loadServiceToken rejected", "error", validateErr)
				e.Set(RequestEventKeyLogMeta, core.ServiceTokenAuditMeta(token, nil, map[string]any{
					"rejectReason": validateErr.Error(),
				}))
				return e.UnauthorizedError("Service token is no longer valid.", validateErr)
			}

			owner, _, ownerErr := core.ServiceTokenOwner(e.App, token)
			if ownerErr != nil {
				e.App.Logger().Debug("loadServiceToken owner lookup failure", "error", ownerErr)
				e.Set(RequestEventKeyLogMeta, core.ServiceTokenAuditMeta(token, nil, map[string]any{
					"rejectReason": "owner_unavailable",
				}))
				return e.UnauthorizedError("The service token owner is no longer available.", ownerErr)
			}

			// establish the auth context before the route-surface check so that
			// even a denied request is attributed to the owning record in logs
			e.Auth = owner
			e.Set(core.ServiceTokenContextKey, token)

			// Restrict the credential to the collection record CRUD surface.
			if !serviceTokenRouteAllowed(e.Request.Method, e.Request.URL.Path) {
				e.Set(RequestEventKeyLogMeta, core.ServiceTokenAuditMeta(token, owner, map[string]any{
					"rejectReason": "route_out_of_scope",
					"deniedRoute":  e.Request.URL.Path,
				}))
				return e.ForbiddenError("Service tokens can only access collection record endpoints.", nil)
			}

			e.Set(RequestEventKeyLogMeta, core.ServiceTokenAuditMeta(token, owner, nil))

			return e.Next()
		},
	}
}

func serviceTokenRouteAllowed(method, path string) bool {
	// the batch endpoint internally dispatches the same record CRUD handlers,
	// which re-apply the per-collection/per-action scope gate
	if method == http.MethodPost && path == "/api/batch" {
		return true
	}

	return serviceTokenRecordPathRegex.MatchString(path)
}

// checkServiceTokenScope intersects the authenticated service token scope with
// the target collection and action of a record CRUD request.
//
// It is a no-op for regular user/superuser JWT authentication and guests.
// The scope comes exclusively from the persisted token row; request query,
// body or header values cannot influence it.
func checkServiceTokenScope(e *core.RequestEvent, collection *core.Collection, action string) error {
	token, ok := e.Get(core.ServiceTokenContextKey).(*core.Record)
	if !ok || token == nil {
		return nil
	}

	if !token.ServiceTokenAllowsAction(action) {
		return e.ForbiddenError(
			fmt.Sprintf("The service token scope does not permit the %q action.", action),
			nil,
		)
	}

	if !token.ServiceTokenAllowsCollection(collection) {
		return e.ForbiddenError(
			fmt.Sprintf("The service token scope does not include the %q collection.", collection.Name),
			nil,
		)
	}

	return nil
}

// -------------------------------------------------------------------
// Management API
// -------------------------------------------------------------------

type serviceTokenForm struct {
	Name            string   `form:"name" json:"name"`
	AuthCollection  string   `form:"authCollection" json:"authCollection"`
	AuthRecord      string   `form:"authRecord" json:"authRecord"`
	Collections     []string `form:"collections" json:"collections"`
	Actions         []string `form:"actions" json:"actions"`
	ExpiresAt       string   `form:"expiresAt" json:"expiresAt"`
	DurationSeconds int64    `form:"durationSeconds" json:"durationSeconds"`
}

func (form *serviceTokenForm) validate() error {
	return validation.ValidateStruct(form,
		validation.Field(&form.Name, validation.Required, validation.Length(1, 100)),
		validation.Field(&form.AuthCollection, validation.Required, validation.Length(1, 255)),
		validation.Field(&form.AuthRecord, validation.Required, validation.Length(1, 255)),
		validation.Field(&form.Collections, validation.Required, validation.Length(1, 100)),
		validation.Field(&form.Actions, validation.Required, validation.Length(1, 2)),
		validation.Field(&form.DurationSeconds, validation.Min(0)),
	)
}

// expiry resolves the requested absolute expiration from either the
// expiresAt string or the durationSeconds relative value.
func (form *serviceTokenForm) expiry() (time.Time, error) {
	if raw := strings.TrimSpace(form.ExpiresAt); raw != "" {
		return parseServiceTokenExpiry(raw)
	}

	if form.DurationSeconds > 0 {
		return time.Now().UTC().Add(time.Duration(form.DurationSeconds) * time.Second), nil
	}

	return time.Time{}, errors.New("either expiresAt (RFC3339 or \"2006-01-02 15:04:05.000Z\") or a positive durationSeconds is required")
}

type serviceTokenUpdateForm struct {
	Name            *string   `form:"name" json:"name"`
	Collections     *[]string `form:"collections" json:"collections"`
	Actions         *[]string `form:"actions" json:"actions"`
	ExpiresAt       string    `form:"expiresAt" json:"expiresAt"`
	DurationSeconds int64     `form:"durationSeconds" json:"durationSeconds"`
}

type serviceTokenRotateForm struct {
	Name            string `form:"name" json:"name"`
	DurationSeconds int64  `form:"durationSeconds" json:"durationSeconds"`
	// OverlapSeconds is a pointer so an explicit 0 (immediate cutover) can be
	// distinguished from an omitted value (default brief overlap).
	OverlapSeconds *int64 `form:"overlapSeconds" json:"overlapSeconds"`
}

func serviceTokenCreate(e *core.RequestEvent) error {
	form := &serviceTokenForm{}
	if err := e.BindBody(form); err != nil {
		return e.BadRequestError("Failed to read the submitted service token data.", err)
	}

	if err := form.validate(); err != nil {
		return e.BadRequestError("Invalid service token data.", err)
	}

	expiresAt, err := form.expiry()
	if err != nil {
		return e.BadRequestError("Invalid service token expiration.", err)
	}

	issued, err := core.CreateServiceToken(e.App, core.ServiceTokenParams{
		Name:           form.Name,
		AuthCollection: form.AuthCollection,
		AuthRecordID:   form.AuthRecord,
		Collections:    form.Collections,
		Actions:        form.Actions,
		ExpiresAt:      expiresAt,
	})
	if err != nil {
		return e.BadRequestError("Failed to create service token.", err)
	}

	return e.JSON(http.StatusOK, serviceTokenResponse(issued.Token, issued.Raw))
}

func serviceTokenList(e *core.RequestEvent) error {
	tokens := []*core.Record{}

	if err := e.App.RecordQuery(core.ServiceTokensCollectionName).
		OrderBy("created DESC").
		All(&tokens); err != nil {
		return e.InternalServerError("Failed to list service tokens.", err)
	}

	items := make([]map[string]any, 0, len(tokens))
	for _, token := range tokens {
		items = append(items, token.PublicExport())
	}

	return e.JSON(http.StatusOK, map[string]any{
		"items":      items,
		"totalItems": len(items),
	})
}

func serviceTokenView(e *core.RequestEvent) error {
	token, err := core.FindServiceTokenRecord(e.App, e.Request.PathValue("id"))
	if err != nil {
		return e.NotFoundError("Service token not found.", err)
	}

	return e.JSON(http.StatusOK, token.PublicExport())
}

func serviceTokenUpdate(e *core.RequestEvent) error {
	token, err := core.FindServiceTokenRecord(e.App, e.Request.PathValue("id"))
	if err != nil {
		return e.NotFoundError("Service token not found.", err)
	}

	form := &serviceTokenUpdateForm{}
	if err := e.BindBody(form); err != nil {
		return e.BadRequestError("Failed to read the submitted service token data.", err)
	}

	if form.Name != nil {
		name := strings.TrimSpace(*form.Name)
		if name == "" || len(name) > 100 {
			return e.BadRequestError("Invalid service token name.", nil)
		}
		token.Set(core.ServiceTokenFieldName, name)
	}

	if form.Actions != nil {
		actions := normalizeServiceTokenActions(*form.Actions)
		if len(actions) == 0 {
			return e.BadRequestError("At least one valid action (read and/or write) is required.", nil)
		}
		token.Set(core.ServiceTokenFieldActions, actions)
	}

	if form.Collections != nil {
		collectionIDs, err := resolveServiceTokenCollections(e.App, *form.Collections)
		if err != nil {
			return e.BadRequestError("Invalid allowed collections.", err)
		}
		token.Set(core.ServiceTokenFieldCollections, collectionIDs)
	}

	if raw := strings.TrimSpace(form.ExpiresAt); raw != "" {
		expiresAt, err := parseServiceTokenExpiry(raw)
		if err != nil {
			return e.BadRequestError("Invalid service token expiration.", err)
		}
		token.Set(core.ServiceTokenFieldExpiresAt, expiresAt.UTC())
	} else if form.DurationSeconds > 0 {
		token.Set(
			core.ServiceTokenFieldExpiresAt,
			time.Now().UTC().Add(time.Duration(form.DurationSeconds)*time.Second),
		)
	}

	if err := e.App.Save(token); err != nil {
		return firstApiError(err, e.BadRequestError("Failed to update service token.", err))
	}

	return e.JSON(http.StatusOK, token.PublicExport())
}

func serviceTokenDelete(e *core.RequestEvent) error {
	token, err := core.FindServiceTokenRecord(e.App, e.Request.PathValue("id"))
	if err != nil {
		return e.NotFoundError("Service token not found.", err)
	}

	if err := e.App.Delete(token); err != nil {
		return e.BadRequestError("Failed to delete service token.", err)
	}

	return e.NoContent(http.StatusNoContent)
}

func serviceTokenRevoke(e *core.RequestEvent) error {
	token, err := core.RevokeServiceToken(e.App, e.Request.PathValue("id"))
	if err != nil {
		return e.NotFoundError("Service token not found.", err)
	}

	return e.JSON(http.StatusOK, token.PublicExport())
}

func serviceTokenRotate(e *core.RequestEvent) error {
	form := &serviceTokenRotateForm{}
	// the body is optional for rotation
	if e.Request.ContentLength != 0 {
		if err := e.BindBody(form); err != nil {
			return e.BadRequestError("Failed to read the submitted rotation data.", err)
		}
	}

	params := core.ServiceTokenRotateParams{
		Name:     form.Name,
		Duration: time.Duration(form.DurationSeconds) * time.Second,
		Overlap:  core.DefaultServiceTokenRotationOverlap,
	}
	if form.OverlapSeconds != nil {
		params.Overlap = time.Duration(*form.OverlapSeconds) * time.Second
	}

	issued, _, err := core.RotateServiceToken(e.App, e.Request.PathValue("id"), params)
	if err != nil {
		return e.NotFoundError("Service token not found.", err)
	}

	return e.JSON(http.StatusOK, serviceTokenResponse(issued.Token, issued.Raw))
}

// -------------------------------------------------------------------
// Helpers
// -------------------------------------------------------------------

// serviceTokenResponse returns the token public export merged with the
// one-time plaintext credential (only for create/rotate responses).
func serviceTokenResponse(token *core.Record, rawToken string) map[string]any {
	data := token.PublicExport()
	if rawToken != "" {
		data["token"] = rawToken
	}
	return data
}

func normalizeServiceTokenActions(rawActions []string) []string {
	actions := make([]string, 0, len(rawActions))
	for _, raw := range rawActions {
		action := strings.ToLower(strings.TrimSpace(raw))
		if (action == core.ServiceTokenActionRead || action == core.ServiceTokenActionWrite) &&
			!slices.Contains(actions, action) {
			actions = append(actions, action)
		}
	}
	return actions
}

func resolveServiceTokenCollections(app core.App, identifiers []string) ([]string, error) {
	collectionIDs := make([]string, 0, len(identifiers))
	seen := map[string]struct{}{}

	for _, identifier := range identifiers {
		identifier = strings.TrimSpace(identifier)
		if identifier == "" {
			continue
		}

		col, err := app.FindCachedCollectionByNameOrId(identifier)
		if err != nil || col == nil {
			return nil, fmt.Errorf("allowed collection %q not found: %w", identifier, err)
		}

		if _, ok := seen[col.Id]; ok {
			continue
		}
		seen[col.Id] = struct{}{}
		collectionIDs = append(collectionIDs, col.Id)
	}

	if len(collectionIDs) == 0 {
		return nil, errors.New("at least one allowed collection is required")
	}

	return collectionIDs, nil
}

// parseServiceTokenExpiry parses the supported expiration formats:
// RFC3339/RFC3339Nano, the PocketBase date layout and a plain date.
func parseServiceTokenExpiry(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		types.DefaultDateLayout,
		"2006-01-02 15:04:05",
		"2006-01-02",
	}

	var lastErr error
	for _, layout := range layouts {
		parsed, err := time.ParseInLocation(layout, strings.TrimSpace(raw), time.UTC)
		if err == nil {
			return parsed.UTC(), nil
		}
		lastErr = err
	}

	return time.Time{}, fmt.Errorf("unrecognized expiration %q: %w", raw, lastErr)
}
