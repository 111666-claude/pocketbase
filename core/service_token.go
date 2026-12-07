package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pocketbase/pocketbase/tools/security"
	"github.com/pocketbase/pocketbase/tools/types"
)

// Revocable scoped service tokens.
//
// A service token is a long-lived (but expirable and revocable) opaque
// credential issued on behalf of a single auth record from a specific auth
// collection. Unlike the regular login JWTs, a service token carries an
// explicit server-side scope:
//
//   - the collections it is allowed to access,
//   - the actions (read and/or write) it is allowed to perform,
//   - an absolute expiration time,
//
// The plaintext token is generated once and only its SHA-256 hash is stored,
// so a database leak does not expose usable credentials. Every request
// resolves the token row from the database, which makes revocation and
// rotation overlap enforcement immediate.
//
// During authentication the token is exchanged for its owning auth record
// (set as [RequestEvent.Auth]); the scope is then enforced as an additional
// intersection gate on top of the collection's original API rules. Request
// parameters can never widen the scope because it is read exclusively from
// the persisted token row.
const (
	// ServiceTokensCollectionName is the name of the system base collection
	// that stores the service token records.
	ServiceTokensCollectionName = "_service_tokens"

	// ServiceTokenPrefix is the public prefix of every plaintext service token.
	// It keeps service tokens visually and programmatically distinguishable
	// from the PocketBase JWTs (which start with "eyJ").
	ServiceTokenPrefix = "pbst_"

	// ServiceTokenActionRead grants read access (list/view) to the scoped collections.
	ServiceTokenActionRead = "read"

	// ServiceTokenActionWrite grants write access (create/update/delete) to the scoped collections.
	ServiceTokenActionWrite = "write"

	// ServiceTokenContextKey is the [RequestEvent] store key under which the
	// authenticated service token record (*Record) is stored.
	//
	// It is also propagated to the internal batch sub-request events.
	ServiceTokenContextKey = "__pbServiceToken"
)

// Service token record field names.
const (
	ServiceTokenFieldName           = "name"
	ServiceTokenFieldAuthCollection = "authCollection"
	ServiceTokenFieldAuthRecord     = "authRecord"
	ServiceTokenFieldCollections    = "collections"
	ServiceTokenFieldActions        = "actions"
	ServiceTokenFieldTokenHash      = "tokenHash"
	ServiceTokenFieldTokenHint      = "tokenHint"
	ServiceTokenFieldExpiresAt      = "expiresAt"
	ServiceTokenFieldRevoked        = "revoked"
	ServiceTokenFieldRevokedAt      = "revokedAt"
	ServiceTokenFieldRotatedAt      = "rotatedAt"
	ServiceTokenFieldRotatedTo      = "rotatedTo"
	ServiceTokenFieldOverlapUntil   = "overlapUntil"
)

// DefaultServiceTokenDuration is used by rotation when no explicit
// duration is provided.
const DefaultServiceTokenDuration = 30 * 24 * time.Hour

// DefaultServiceTokenRotationOverlap is the brief window in which the old
// token remains usable after a rotation when the caller does not specify an
// explicit overlap.
const DefaultServiceTokenRotationOverlap = 60 * time.Second

// Service token errors.
var (
	ErrServiceTokenNotFound = errors.New("service token not found")
	ErrServiceTokenInvalid  = errors.New("invalid service token")
	ErrServiceTokenRevoked  = errors.New("service token has been revoked")
	ErrServiceTokenExpired  = errors.New("service token has expired")
	ErrServiceTokenRotated  = errors.New("service token has been rotated and its overlap window has ended")
)

// NewServiceTokensCollection returns the system collection definition that
// stores the revocable service tokens.
//
// All API rules are left nil, so the generic collection record endpoints
// require a superuser; the feature exposes its own management endpoints
// under /api/service-tokens.
func NewServiceTokensCollection() *Collection {
	col := NewBaseCollection(ServiceTokensCollectionName)
	col.System = true

	col.Fields.Add(&TextField{
		Name:     ServiceTokenFieldName,
		System:   true,
		Required: true,
		Max:      100,
	})
	col.Fields.Add(&TextField{
		Name:     ServiceTokenFieldAuthCollection,
		System:   true,
		Required: true,
		Max:      255,
	})
	col.Fields.Add(&TextField{
		Name:     ServiceTokenFieldAuthRecord,
		System:   true,
		Required: true,
		Max:      255,
	})
	col.Fields.Add(&JSONField{
		Name:     ServiceTokenFieldCollections,
		System:   true,
		Required: true,
		MaxSize:  64 << 10,
	})
	col.Fields.Add(&JSONField{
		Name:     ServiceTokenFieldActions,
		System:   true,
		Required: true,
		MaxSize:  1 << 10,
	})
	col.Fields.Add(&TextField{
		Name:     ServiceTokenFieldTokenHash,
		System:   true,
		Hidden:   true,
		Required: true,
		Max:      64,
	})
	col.Fields.Add(&TextField{
		Name:   ServiceTokenFieldTokenHint,
		System: true,
		Max:    32,
	})
	col.Fields.Add(&DateField{
		Name:     ServiceTokenFieldExpiresAt,
		System:   true,
		Required: true,
	})
	col.Fields.Add(&BoolField{
		Name:   ServiceTokenFieldRevoked,
		System: true,
	})
	col.Fields.Add(&DateField{
		Name:   ServiceTokenFieldRevokedAt,
		System: true,
	})
	col.Fields.Add(&DateField{
		Name:   ServiceTokenFieldRotatedAt,
		System: true,
	})
	col.Fields.Add(&TextField{
		Name:   ServiceTokenFieldRotatedTo,
		System: true,
		Max:    255,
	})
	col.Fields.Add(&DateField{
		Name:   ServiceTokenFieldOverlapUntil,
		System: true,
	})
	col.Fields.Add(&AutodateField{
		Name:     "created",
		System:   true,
		OnCreate: true,
	})
	col.Fields.Add(&AutodateField{
		Name:     "updated",
		System:   true,
		OnCreate: true,
		OnUpdate: true,
	})

	col.AddIndex("idx_service_tokens_token_hash", true, ServiceTokenFieldTokenHash, "")
	col.AddIndex("idx_service_tokens_owner", false, ServiceTokenFieldAuthCollection+","+ServiceTokenFieldAuthRecord, "")

	return col
}

// ServiceTokenHash returns the SHA-256 hex hash of a plaintext service token.
func ServiceTokenHash(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// GenerateServiceTokenSecret generates a new plaintext service token together
// with its stored hash and a non-secret display hint.
//
// The plaintext value is returned only once (to the caller creating the token)
// and must never be persisted or logged.
func GenerateServiceTokenSecret() (rawToken string, tokenHash string, hint string) {
	secret := security.RandomString(40)
	rawToken = ServiceTokenPrefix + secret
	tokenHash = ServiceTokenHash(rawToken)
	hint = ServiceTokenPrefix + secret[:8]
	return
}

// ServiceTokenParams defines the parameters for creating a service token.
type ServiceTokenParams struct {
	// Name is a human readable label for the token.
	Name string

	// AuthCollection is the name or id of the auth collection the token acts for.
	// It must be a regular (non-superusers) auth collection.
	AuthCollection string

	// AuthRecordID is the id of the owning auth record within AuthCollection.
	// Requests authenticated with the token are executed as this record and
	// therefore remain subject to the collection's original record rules.
	AuthRecordID string

	// Collections is the explicit allowlist of target collection names or ids.
	// The values are canonicalized to collection ids when persisted.
	Collections []string

	// Actions is the explicit allowlist of actions; supported values are
	// ServiceTokenActionRead and ServiceTokenActionWrite.
	Actions []string

	// ExpiresAt is the absolute token expiration time (required and must be in the future).
	ExpiresAt time.Time
}

// ServiceTokenIssued is the result of creating or rotating a service token.
type ServiceTokenIssued struct {
	// Token is the persisted service token record (its hidden hash is not
	// exported by Record.PublicExport).
	Token *Record

	// Raw is the plaintext token credential. It is available only in this result
	// and is not stored anywhere else.
	Raw string
}

// ServiceTokenRotateParams defines the optional rotation parameters.
type ServiceTokenRotateParams struct {
	// Name optionally overrides the label of the new token.
	Name string

	// Duration of the new token. If <= 0, DefaultServiceTokenDuration is used.
	Duration time.Duration

	// Overlap is the period after the rotation during which the old token
	// remains valid. Zero means the old token is cut over immediately; a
	// positive value grants a brief overlap window.
	Overlap time.Duration
}

// CreateServiceToken validates the params, generates the credential and
// persists a new service token record.
func CreateServiceToken(app App, params ServiceTokenParams) (*ServiceTokenIssued, error) {
	tokenCol, authCol, owner, collectionIDs, actions, expiresAt, err := normalizeServiceTokenParams(app, params)
	if err != nil {
		return nil, err
	}

	raw, hash, hint := GenerateServiceTokenSecret()

	token := NewRecord(tokenCol)
	token.Set(ServiceTokenFieldName, strings.TrimSpace(params.Name))
	token.Set(ServiceTokenFieldAuthCollection, authCol.Name)
	token.Set(ServiceTokenFieldAuthRecord, owner.Id)
	token.Set(ServiceTokenFieldCollections, collectionIDs)
	token.Set(ServiceTokenFieldActions, actions)
	token.Set(ServiceTokenFieldTokenHash, hash)
	token.Set(ServiceTokenFieldTokenHint, hint)
	token.Set(ServiceTokenFieldExpiresAt, expiresAt.UTC())
	token.Set(ServiceTokenFieldRevoked, false)

	if err := app.Save(token); err != nil {
		return nil, fmt.Errorf("failed to save service token: %w", err)
	}

	return &ServiceTokenIssued{Token: token, Raw: raw}, nil
}

// RotateServiceToken creates a new token with the same owner and scope as the
// existing one and marks the old token as rotated.
//
// The old token stays valid until the earlier of its own expiration and the
// rotation overlap window (now + params.Overlap). Revocation of the old token
// remains immediate and independent of the overlap.
func RotateServiceToken(app App, id string, params ServiceTokenRotateParams) (*ServiceTokenIssued, *Record, error) {
	old, err := FindServiceTokenRecord(app, id)
	if err != nil {
		return nil, nil, err
	}

	duration := params.Duration
	if duration <= 0 {
		duration = DefaultServiceTokenDuration
	}
	overlap := params.Overlap
	if overlap < 0 {
		overlap = DefaultServiceTokenRotationOverlap
	}

	name := strings.TrimSpace(params.Name)
	if name == "" {
		name = old.GetString(ServiceTokenFieldName)
	}

	newParams := ServiceTokenParams{
		Name:           name,
		AuthCollection: old.GetString(ServiceTokenFieldAuthCollection),
		AuthRecordID:   old.GetString(ServiceTokenFieldAuthRecord),
		Collections:    old.ServiceTokenCollections(),
		Actions:        old.ServiceTokenActions(),
		ExpiresAt:      time.Now().UTC().Add(duration),
	}

	var issued *ServiceTokenIssued

	err = app.RunInTransaction(func(txApp App) error {
		var createErr error
		issued, createErr = CreateServiceToken(txApp, newParams)
		if createErr != nil {
			return createErr
		}

		now := time.Now().UTC()
		old.Set(ServiceTokenFieldRotatedAt, now)
		old.Set(ServiceTokenFieldRotatedTo, issued.Token.Id)
		old.Set(ServiceTokenFieldOverlapUntil, now.Add(overlap))

		if saveErr := txApp.Save(old); saveErr != nil {
			return fmt.Errorf("failed to update rotated service token: %w", saveErr)
		}

		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	return issued, old, nil
}

// RevokeServiceToken marks the token with the given id as revoked.
//
// The change is committed immediately and every subsequent request presenting
// the token is rejected because authentication re-reads the row per request.
func RevokeServiceToken(app App, id string) (*Record, error) {
	token, err := FindServiceTokenRecord(app, id)
	if err != nil {
		return nil, err
	}

	if !token.GetBool(ServiceTokenFieldRevoked) {
		token.Set(ServiceTokenFieldRevoked, true)
		token.Set(ServiceTokenFieldRevokedAt, time.Now().UTC())

		if err := app.Save(token); err != nil {
			return nil, fmt.Errorf("failed to revoke service token: %w", err)
		}
	}

	return token, nil
}

// FindServiceTokenRecord finds a service token record by its id.
func FindServiceTokenRecord(app App, id string) (*Record, error) {
	token, err := app.FindRecordById(ServiceTokensCollectionName, id)
	if err != nil || token == nil {
		return nil, fmt.Errorf("%w: %s", ErrServiceTokenNotFound, id)
	}

	return token, nil
}

// FindServiceTokenByRawToken resolves a plaintext token to its persisted row
// by comparing the SHA-256 hash.
//
// It returns [ErrServiceTokenInvalid] for tokens without the service prefix
// and [ErrServiceTokenNotFound] when no row matches the hash. The caller is
// responsible for validating the token state with [ValidateServiceToken].
func FindServiceTokenByRawToken(app App, rawToken string) (*Record, error) {
	if rawToken == "" || !strings.HasPrefix(rawToken, ServiceTokenPrefix) {
		return nil, ErrServiceTokenInvalid
	}

	token, err := app.FindFirstRecordByData(
		ServiceTokensCollectionName,
		ServiceTokenFieldTokenHash,
		ServiceTokenHash(rawToken),
	)
	if err != nil || token == nil {
		return nil, ErrServiceTokenNotFound
	}

	return token, nil
}

// ValidateServiceToken checks the current state of a persisted service token.
//
// It returns nil only when the token is not revoked, has not reached its
// expiration and (if rotated) its rotation overlap window has not ended.
func ValidateServiceToken(token *Record, now time.Time) error {
	if token.GetBool(ServiceTokenFieldRevoked) {
		return ErrServiceTokenRevoked
	}

	expiresAt := token.GetDateTime(ServiceTokenFieldExpiresAt).Time()
	if !expiresAt.IsZero() && !now.Before(expiresAt) {
		return ErrServiceTokenExpired
	}

	if rotatedAt := token.GetDateTime(ServiceTokenFieldRotatedAt).Time(); !rotatedAt.IsZero() {
		overlapUntil := token.GetDateTime(ServiceTokenFieldOverlapUntil).Time()
		if overlapUntil.IsZero() || !now.Before(overlapUntil) {
			return ErrServiceTokenRotated
		}
	}

	return nil
}

// ServiceTokenActions returns the persisted action allowlist of the token.
func (token *Record) ServiceTokenActions() []string {
	return serviceTokenStringSlice(token, ServiceTokenFieldActions)
}

// ServiceTokenCollections returns the persisted collection allowlist of the token
// (canonical collection ids, but name entries are also tolerated).
func (token *Record) ServiceTokenCollections() []string {
	return serviceTokenStringSlice(token, ServiceTokenFieldCollections)
}

// ServiceTokenAllowsAction reports whether the token scope includes action.
func (token *Record) ServiceTokenAllowsAction(action string) bool {
	return slices.Contains(token.ServiceTokenActions(), action)
}

// ServiceTokenAllowsCollection reports whether the token scope includes the
// given collection, matching by both canonical id and name.
func (token *Record) ServiceTokenAllowsCollection(collection *Collection) bool {
	if collection == nil {
		return false
	}

	for _, allowed := range token.ServiceTokenCollections() {
		if allowed == collection.Id || strings.EqualFold(allowed, collection.Name) {
			return true
		}
	}

	return false
}

// ServiceTokenOwner resolves the auth record the token acts on behalf of.
func ServiceTokenOwner(app App, token *Record) (*Record, *Collection, error) {
	authCollectionName := token.GetString(ServiceTokenFieldAuthCollection)
	ownerID := token.GetString(ServiceTokenFieldAuthRecord)

	authCol, err := app.FindCachedCollectionByNameOrId(authCollectionName)
	if err != nil || authCol == nil {
		return nil, nil, fmt.Errorf("auth collection %q is not available: %w", authCollectionName, err)
	}

	if !authCol.IsAuth() {
		return nil, nil, fmt.Errorf("collection %q is not an auth collection", authCol.Name)
	}

	if authCol.Name == CollectionNameSuperusers {
		return nil, nil, errors.New("service tokens cannot be bound to the superusers collection")
	}

	owner, err := app.FindRecordById(authCol, ownerID)
	if err != nil || owner == nil {
		return nil, nil, fmt.Errorf("token owner %q in %q is not available: %w", ownerID, authCol.Name, err)
	}

	return owner, authCol, nil
}

// ServiceTokenAuditMeta builds the structured metadata attached to the
// request activity log for service-token authenticated requests.
//
// extra may carry additional key/value pairs (eg. a rejection reason).
func ServiceTokenAuditMeta(token *Record, owner *Record, extra map[string]any) map[string]any {
	meta := map[string]any{
		"credential":       "serviceToken",
		"serviceTokenId":   "",
		"serviceTokenName": "",
		"serviceTokenHint": "",
		"authCollection":   "",
		"authRecordId":     "",
		"scopeCollections": []string{},
		"scopeActions":     []string{},
	}

	if token != nil {
		meta["serviceTokenId"] = token.Id
		meta["serviceTokenName"] = token.GetString(ServiceTokenFieldName)
		meta["serviceTokenHint"] = token.GetString(ServiceTokenFieldTokenHint)
		meta["scopeCollections"] = token.ServiceTokenCollections()
		meta["scopeActions"] = token.ServiceTokenActions()

		if owner != nil {
			meta["authCollection"] = owner.Collection().Name
			meta["authRecordId"] = owner.Id
		} else {
			meta["authCollection"] = token.GetString(ServiceTokenFieldAuthCollection)
			meta["authRecordId"] = token.GetString(ServiceTokenFieldAuthRecord)
		}
	}

	for k, v := range extra {
		meta[k] = v
	}

	return meta
}

// -------------------------------------------------------------------

func normalizeServiceTokenParams(
	app App,
	params ServiceTokenParams,
) (
	tokenCol *Collection,
	authCol *Collection,
	owner *Record,
	collectionIDs []string,
	actions []string,
	expiresAt time.Time,
	err error,
) {
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("name is required")
	}
	if len(name) > 100 {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("name must be at most 100 characters")
	}

	if strings.TrimSpace(params.AuthCollection) == "" {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("authCollection is required")
	}
	if strings.TrimSpace(params.AuthRecordID) == "" {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("authRecord is required")
	}

	if params.ExpiresAt.IsZero() {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("expiresAt is required")
	}
	if !params.ExpiresAt.After(time.Now().UTC()) {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("expiresAt must be in the future")
	}
	expiresAt = params.ExpiresAt.UTC()

	tokenCol, err = app.FindCachedCollectionByNameOrId(ServiceTokensCollectionName)
	if err != nil || tokenCol == nil {
		return nil, nil, nil, nil, nil, time.Time{}, fmt.Errorf("service tokens collection %q is missing (run migrations): %w", ServiceTokensCollectionName, err)
	}

	authCol, err = app.FindCachedCollectionByNameOrId(params.AuthCollection)
	if err != nil || authCol == nil {
		return nil, nil, nil, nil, nil, time.Time{}, fmt.Errorf("auth collection %q not found: %w", params.AuthCollection, err)
	}
	if !authCol.IsAuth() {
		return nil, nil, nil, nil, nil, time.Time{}, fmt.Errorf("collection %q is not an auth collection", authCol.Name)
	}
	if authCol.Name == CollectionNameSuperusers {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("service tokens cannot be issued for the _superusers collection")
	}

	owner, err = app.FindRecordById(authCol, strings.TrimSpace(params.AuthRecordID))
	if err != nil || owner == nil {
		return nil, nil, nil, nil, nil, time.Time{}, fmt.Errorf("auth record %q not found in %q: %w", params.AuthRecordID, authCol.Name, err)
	}

	// normalize and validate actions
	for _, rawAction := range params.Actions {
		action := strings.ToLower(strings.TrimSpace(rawAction))
		if action != ServiceTokenActionRead && action != ServiceTokenActionWrite {
			return nil, nil, nil, nil, nil, time.Time{}, fmt.Errorf("unsupported action %q (expected %q or %q)", rawAction, ServiceTokenActionRead, ServiceTokenActionWrite)
		}
		if !slices.Contains(actions, action) {
			actions = append(actions, action)
		}
	}
	if len(actions) == 0 {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("at least one action (read and/or write) is required")
	}

	// resolve and canonicalize the allowed collections
	seenCollections := map[string]struct{}{}
	for _, rawCollection := range params.Collections {
		identifier := strings.TrimSpace(rawCollection)
		if identifier == "" {
			continue
		}

		col, findErr := app.FindCachedCollectionByNameOrId(identifier)
		if findErr != nil || col == nil {
			return nil, nil, nil, nil, nil, time.Time{}, fmt.Errorf("allowed collection %q not found: %w", identifier, findErr)
		}

		if _, ok := seenCollections[col.Id]; ok {
			continue
		}
		seenCollections[col.Id] = struct{}{}
		collectionIDs = append(collectionIDs, col.Id)
	}
	if len(collectionIDs) == 0 {
		return nil, nil, nil, nil, nil, time.Time{}, errors.New("at least one allowed collection is required")
	}

	return tokenCol, authCol, owner, collectionIDs, actions, expiresAt, nil
}

// serviceTokenStringSlice reads a JSON string-array field from a token record,
// tolerating both freshly set Go slices and JSON values loaded from the DB.
func serviceTokenStringSlice(token *Record, key string) []string {
	var result []string

	if raw := token.GetRaw(key); raw != nil {
		switch v := raw.(type) {
		case []string:
			result = append(result, v...)
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && s != "" {
					result = append(result, s)
				}
			}
		case types.JSONRaw:
			if len(v) > 0 {
				_ = json.Unmarshal(v, &result)
			}
		default:
			if err := token.UnmarshalJSONField(key, &result); err != nil {
				result = token.GetStringSlice(key)
			}
		}
	}

	return slices.DeleteFunc(result, func(s string) bool { return strings.TrimSpace(s) == "" })
}
