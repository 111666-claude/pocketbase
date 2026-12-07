package apis_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
	"github.com/spf13/cast"
)

// serviceTokenScenario is the end-to-end verification of the revocable,
// scoped service token feature:
//
//   - two content collections ("articles" and "comments") plus a dedicated auth
//     collection ("automations") with row-level record rules,
//   - tokens with explicit collection/action/expiry scopes,
//   - read and write requests that must satisfy BOTH the token scope and the
//     original record rules (scope intersection),
//   - request-parameter based scope escalation attempts rejected,
//   - token expiry,
//   - rotation with a brief old-token overlap,
//   - immediate revocation and replay rejection,
//   - persisted state and request audit logs (including the token identity).
func TestServiceTokenScopedAccess(t *testing.T) {
	t.Parallel()

	c := newServiceTokenClient(t)

	// ------------------------------------------------------------------
	// Setup: auth collection + owner/other users + two content collections
	// ------------------------------------------------------------------
	authCol := core.NewAuthCollection("automations")
	authCol.ListRule = ptr("@request.auth.id != ''")
	authCol.ViewRule = ptr("@request.auth.id != ''")
	authCol.CreateRule = ptr("")
	authCol.UpdateRule = ptr("id = @request.auth.id")
	authCol.DeleteRule = ptr("id = @request.auth.id")
	if err := c.app.Save(authCol); err != nil {
		t.Fatalf("save automations collection: %v", err)
	}

	bot := core.NewRecord(authCol)
	bot.SetEmail("bot@example.com")
	bot.SetPassword("bot-password-123")
	bot.Set("name", "Automation Bot")
	if err := c.app.Save(bot); err != nil {
		t.Fatalf("save bot user: %v", err)
	}

	other := core.NewRecord(authCol)
	other.SetEmail("other@example.com")
	other.SetPassword("other-password-123")
	if err := c.app.Save(other); err != nil {
		t.Fatalf("save other user: %v", err)
	}

	articles := core.NewBaseCollection("articles")
	articles.Fields.Add(&core.TextField{Name: "title", Required: true, Max: 200})
	articles.Fields.Add(&core.TextField{Name: "owner", Required: true, Max: 255})
	// the original record rules still apply to service-token requests:
	// the token acts as the bot user and can only see/modify its own rows.
	articles.ListRule = ptr("owner = @request.auth.id")
	articles.ViewRule = ptr("owner = @request.auth.id")
	articles.CreateRule = ptr("@request.auth.id != ''")
	articles.UpdateRule = ptr("owner = @request.auth.id")
	articles.DeleteRule = ptr("owner = @request.auth.id")
	if err := c.app.Save(articles); err != nil {
		t.Fatalf("save articles collection: %v", err)
	}

	comments := core.NewBaseCollection("comments")
	comments.Fields.Add(&core.TextField{Name: "body", Required: true, Max: 500})
	comments.Fields.Add(&core.TextField{Name: "owner", Required: true, Max: 255})
	comments.ListRule = ptr("@request.auth.id != ''")
	comments.ViewRule = ptr("@request.auth.id != ''")
	comments.CreateRule = ptr("@request.auth.id != ''")
	comments.UpdateRule = ptr("owner = @request.auth.id")
	comments.DeleteRule = ptr("owner = @request.auth.id")
	if err := c.app.Save(comments); err != nil {
		t.Fatalf("save comments collection: %v", err)
	}

	articleBot := c.createRecord(t, articles, map[string]any{"title": "bot article", "owner": bot.Id})
	articleOther := c.createRecord(t, articles, map[string]any{"title": "other article", "owner": other.Id})
	commentBot := c.createRecord(t, comments, map[string]any{"body": "bot comment", "owner": bot.Id})
	c.createRecord(t, comments, map[string]any{"body": "other comment", "owner": other.Id})

	// superuser JWT used for the token management API
	su, err := c.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		t.Fatalf("find seeded superuser: %v", err)
	}
	suJWT, err := su.NewAuthToken()
	if err != nil {
		t.Fatalf("mint superuser token: %v", err)
	}
	suHeaders := map[string]string{"Authorization": "Bearer " + suJWT}

	articlesID := articles.Id
	commentsID := comments.Id

	// ------------------------------------------------------------------
	// 1. Management endpoint authentication
	// ------------------------------------------------------------------
	t.Run("management requires superuser", func(t *testing.T) {
		code, _, body := c.do(http.MethodPost, "/api/service-tokens", nil, map[string]any{
			"name": "x", "authCollection": "automations", "authRecord": bot.Id,
			"collections": []string{"articles"}, "actions": []string{"read"},
			"durationSeconds": 3600,
		})
		if code != http.StatusUnauthorized {
			t.Fatalf("anonymous create: expected 401, got %d body=%s", code, body)
		}

		botJWT, err := bot.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		code, _, body = c.do(http.MethodPost, "/api/service-tokens",
			map[string]string{"Authorization": "Bearer " + botJWT}, map[string]any{
				"name": "x", "authCollection": "automations", "authRecord": bot.Id,
				"collections": []string{"articles"}, "actions": []string{"read"},
				"durationSeconds": 3600,
			})
		if code != http.StatusForbidden {
			t.Fatalf("regular user create: expected 403, got %d body=%s", code, body)
		}

		// an unknown service-token-shaped credential is rejected as invalid
		code, _, body = c.do(http.MethodGet, "/api/collections/articles/records",
			map[string]string{"Authorization": "Bearer pbst_does_not_exist_00000000000000000000000000"}, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("unknown pbst token: expected 401, got %d body=%s", code, body)
		}
	})

	// ------------------------------------------------------------------
	// 2. Create the main scoped token: articles + read/write
	// ------------------------------------------------------------------
	var artTokenRaw, artTokenID string
	t.Run("create articles read-write token", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
			"name":            "articles-rw",
			"authCollection":  "automations",
			"authRecord":      bot.Id,
			"collections":     []string{"articles"},
			"actions":         []string{"read", "write"},
			"durationSeconds": 3600,
		})
		if code != http.StatusOK {
			t.Fatalf("create token: expected 200, got %d body=%s", code, body)
		}

		artTokenRaw = cast.ToString(parsed["token"])
		artTokenID = cast.ToString(parsed["id"])
		if !strings.HasPrefix(artTokenRaw, core.ServiceTokenPrefix) {
			t.Fatalf("raw token must use %q prefix, got %q", core.ServiceTokenPrefix, artTokenRaw)
		}
		if artTokenID == "" {
			t.Fatal("response missing token id")
		}

		cols := cast.ToStringSlice(parsed["collections"])
		if len(cols) != 1 || cols[0] != articlesID {
			t.Fatalf("scope collections must be canonical article id %q, got %#v", articlesID, parsed["collections"])
		}
		actions := cast.ToStringSlice(parsed["actions"])
		if len(actions) != 2 || !contains(actions, "read") || !contains(actions, "write") {
			t.Fatalf("unexpected actions: %#v", actions)
		}
		if _, ok := parsed["tokenHash"]; ok {
			t.Fatal("tokenHash must not be exported in the response")
		}

		// the hash is persisted (and the raw secret is not)
		row, err := c.app.FindRecordById(core.ServiceTokensCollectionName, artTokenID)
		if err != nil {
			t.Fatalf("find persisted token: %v", err)
		}
		if row.GetString(core.ServiceTokenFieldTokenHash) != core.ServiceTokenHash(artTokenRaw) {
			t.Fatal("persisted hash does not match sha256(raw token)")
		}
	})
	artHeaders := map[string]string{"Authorization": "Bearer " + artTokenRaw}

	// ------------------------------------------------------------------
	// 3. Read requests: scope AND original record rules intersect
	// ------------------------------------------------------------------
	t.Run("read articles is scoped and rule-filtered", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodGet, "/api/collections/articles/records", artHeaders, nil)
		if code != http.StatusOK {
			t.Fatalf("list articles: expected 200, got %d body=%s", code, body)
		}
		if cast.ToInt(parsed["totalItems"]) != 1 {
			t.Fatalf("expected only the bot-owned article (rule intersection), got body=%s", body)
		}
		items := cast.ToSlice(parsed["items"])
		if len(items) != 1 {
			t.Fatalf("expected 1 item, got %d", len(items))
		}
		first := cast.ToStringMap(items[0])
		if cast.ToString(first["id"]) != articleBot {
			t.Fatalf("unexpected visible article: %v", first["id"])
		}

		// direct view of the other user's article is blocked by the ViewRule
		code, _, body = c.do(http.MethodGet, "/api/collections/articles/records/"+articleOther, artHeaders, nil)
		if code != http.StatusNotFound {
			t.Fatalf("other-owner article view: expected 404 via record rule, got %d body=%s", code, body)
		}

		// own article view works
		code, parsed, body = c.do(http.MethodGet, "/api/collections/articles/records/"+articleBot, artHeaders, nil)
		if code != http.StatusOK || cast.ToString(parsed["id"]) != articleBot {
			t.Fatalf("own article view: expected 200, got %d body=%s", code, body)
		}
	})

	// ------------------------------------------------------------------
	// 4. Write requests through the scoped token, with persisted state
	// ------------------------------------------------------------------
	var createdArticleID string
	t.Run("write articles creates updates and deletes", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodPost, "/api/collections/articles/records", artHeaders,
			map[string]any{"title": "created via service token", "owner": bot.Id})
		if code != http.StatusOK {
			t.Fatalf("create article: expected 200, got %d body=%s", code, body)
		}
		createdArticleID = cast.ToString(parsed["id"])
		if createdArticleID == "" {
			t.Fatalf("create response missing id: %s", body)
		}

		row, err := c.app.FindRecordById("articles", createdArticleID)
		if err != nil {
			t.Fatalf("created article not persisted: %v", err)
		}
		if row.GetString("title") != "created via service token" || row.GetString("owner") != bot.Id {
			t.Fatalf("persisted article data wrong: title=%q owner=%q", row.GetString("title"), row.GetString("owner"))
		}

		code, parsed, body = c.do(http.MethodPatch, "/api/collections/articles/records/"+articleBot, artHeaders,
			map[string]any{"title": "bot article updated"})
		if code != http.StatusOK {
			t.Fatalf("update article: expected 200, got %d body=%s", code, body)
		}
		updated, err := c.app.FindRecordById("articles", articleBot)
		if err != nil {
			t.Fatal(err)
		}
		if updated.GetString("title") != "bot article updated" {
			t.Fatalf("title not updated in DB: %q", updated.GetString("title"))
		}

		// delete the token-created row (delete rule allows the owner)
		code, _, body = c.do(http.MethodDelete, "/api/collections/articles/records/"+createdArticleID, artHeaders, nil)
		if code != http.StatusNoContent {
			t.Fatalf("delete article: expected 204, got %d body=%s", code, body)
		}
		if _, err := c.app.FindRecordById("articles", createdArticleID); err == nil {
			t.Fatal("deleted article still exists in DB")
		}
	})

	// ------------------------------------------------------------------
	// 5. Two collections: scope isolation and no parameter widening
	// ------------------------------------------------------------------
	t.Run("scope isolates the second collection and cannot be widened by params", func(t *testing.T) {
		// articles token cannot read or write comments
		code, _, body := c.do(http.MethodGet, "/api/collections/comments/records", artHeaders, nil)
		if code != http.StatusForbidden || !strings.Contains(body, "scope") {
			t.Fatalf("articles token list comments: expected 403 scope error, got %d body=%s", code, body)
		}

		code, _, body = c.do(http.MethodPost, "/api/collections/comments/records", artHeaders,
			map[string]any{"body": "nope", "owner": bot.Id})
		if code != http.StatusForbidden {
			t.Fatalf("articles token create comment: expected 403, got %d body=%s", code, body)
		}

		code, _, body = c.do(http.MethodGet, "/api/collections/comments/records/"+commentBot, artHeaders, nil)
		if code != http.StatusForbidden {
			t.Fatalf("articles token view comment: expected 403, got %d body=%s", code, body)
		}

		// request parameters/headers cannot expand the scope
		escalationAttempts := []struct {
			method  string
			path    string
			headers map[string]string
			body    any
		}{
			{http.MethodGet, "/api/collections/comments/records?collection=articles", artHeaders, nil},
			{http.MethodGet, "/api/collections/comments/records?scope=read,write&actions=write", artHeaders, nil},
			{http.MethodGet, "/api/collections/comments/records", mergeHeaders(artHeaders, map[string]string{
				"X-Service-Token-Collections": "comments",
				"X-Scope-Actions":             "read,write",
			}), nil},
			{http.MethodPost, "/api/collections/comments/records", mergeHeaders(artHeaders, map[string]string{
				"X-Service-Token-Scope": `{"collections":["comments"],"actions":["read","write"]}`,
			}), map[string]any{"body": "escalation", "owner": bot.Id}},
		}
		for i, attempt := range escalationAttempts {
			code, _, body := c.do(attempt.method, attempt.path, attempt.headers, attempt.body)
			if code != http.StatusForbidden {
				t.Fatalf("escalation attempt %d: expected 403, got %d body=%s", i, code, body)
			}
		}

		// a read-only comments token works for comments but not for writes/articles
		code, parsed, body := c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
			"name":            "comments-readonly",
			"authCollection":  "automations",
			"authRecord":      bot.Id,
			"collections":     []string{commentsID, "comments"}, // id + name mix must both resolve
			"actions":         []string{"read"},
			"durationSeconds": 3600,
		})
		if code != http.StatusOK {
			t.Fatalf("create comments read token: %d body=%s", code, body)
		}
		commentsRaw := cast.ToString(parsed["token"])
		commentsHeaders := map[string]string{"Authorization": "Bearer " + commentsRaw}

		code, parsed, body = c.do(http.MethodGet, "/api/collections/comments/records", commentsHeaders, nil)
		if code != http.StatusOK || cast.ToInt(parsed["totalItems"]) != 2 {
			t.Fatalf("comments read: expected 200 totalItems=2 (rules allow authenticated), got %d body=%s", code, body)
		}

		code, _, body = c.do(http.MethodGet, "/api/collections/comments/records/"+commentBot, commentsHeaders, nil)
		if code != http.StatusOK {
			t.Fatalf("comment view with read token: expected 200, got %d body=%s", code, body)
		}

		for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
			var path string
			var body any
			switch method {
			case http.MethodPost:
				path = "/api/collections/comments/records"
				body = map[string]any{"body": "write attempt", "owner": bot.Id}
			case http.MethodPatch:
				path = "/api/collections/comments/records/" + commentBot
				body = map[string]any{"body": "patched"}
			case http.MethodDelete:
				path = "/api/collections/comments/records/" + commentBot
			}
			code, _, respBody := c.do(method, path, commentsHeaders, body)
			if code != http.StatusForbidden || !strings.Contains(respBody, "action") {
				t.Fatalf("read-only token %s comments: expected 403 action scope, got %d body=%s", method, code, respBody)
			}
		}

		code, _, body = c.do(http.MethodGet, "/api/collections/articles/records", commentsHeaders, nil)
		if code != http.StatusForbidden {
			t.Fatalf("comments token on articles: expected 403, got %d body=%s", code, body)
		}

		// service tokens are confined to the record CRUD surface
		code, _, body = c.do(http.MethodGet, "/api/collections", artHeaders, nil)
		if code != http.StatusForbidden {
			t.Fatalf("service token listing collections: expected 403 route guard, got %d body=%s", code, body)
		}
		code, _, body = c.do(http.MethodGet, "/api/service-tokens", artHeaders, nil)
		if code != http.StatusForbidden {
			t.Fatalf("service token listing tokens: expected 403, got %d body=%s", code, body)
		}
		code, _, body = c.do(http.MethodPost, "/api/collections/automations/auth-with-password", artHeaders,
			map[string]any{"identity": "bot@example.com", "password": "bot-password-123"})
		if code != http.StatusForbidden {
			t.Fatalf("service token hitting auth endpoint: expected 403 route guard, got %d body=%s", code, body)
		}

		// batch requests propagate the scope per internal sub-request.
		// Both sub-requests are writes: the articles one is in scope, the
		// comments one is denied by the scope gate; the whole batch (and its
		// transaction) must fail and roll back the in-scope create.
		beforeCount, err := c.app.CountRecords("articles")
		if err != nil {
			t.Fatal(err)
		}
		code, _, body = c.do(http.MethodPost, "/api/batch", artHeaders, map[string]any{
			"requests": []map[string]any{
				{"method": "POST", "url": "/api/collections/articles/records",
					"body": map[string]any{"title": "batch article (should rollback)", "owner": bot.Id}},
				{"method": "POST", "url": "/api/collections/comments/records",
					"body": map[string]any{"body": "batch comment (out of scope)", "owner": bot.Id}},
			},
		})
		if code < 400 || !strings.Contains(body, "scope") {
			t.Fatalf("mixed-scope batch: expected failure mentioning scope, got %d body=%s", code, body)
		}
		afterCount, err := c.app.CountRecords("articles")
		if err != nil {
			t.Fatal(err)
		}
		if afterCount != beforeCount {
			t.Fatalf("batch transaction must roll back the allowed sub-write: before=%d after=%d", beforeCount, afterCount)
		}
	})

	// ------------------------------------------------------------------
	// 6. Ordinary user login JWT behavior is unchanged
	// ------------------------------------------------------------------
	t.Run("regular login tokens keep original behavior", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodPost, "/api/collections/automations/auth-with-password", nil,
			map[string]any{"identity": "bot@example.com", "password": "bot-password-123"})
		if code != http.StatusOK {
			t.Fatalf("password login: expected 200, got %d body=%s", code, body)
		}
		loginJWT := cast.ToString(parsed["token"])
		if !strings.HasPrefix(loginJWT, "eyJ") {
			t.Fatalf("login token must be a JWT, got prefix %q", loginJWT[:min(3, len(loginJWT))])
		}

		code, parsed, body = c.do(http.MethodGet, "/api/collections/articles/records",
			map[string]string{"Authorization": "Bearer " + loginJWT}, nil)
		if code != http.StatusOK || cast.ToInt(parsed["totalItems"]) != 1 {
			t.Fatalf("login JWT articles list: expected 200 with 1 own article, got %d body=%s", code, body)
		}

		// the login JWT is not treated as a service token (no pbst prefix path)
		code, _, body = c.do(http.MethodGet, "/api/service-tokens",
			map[string]string{"Authorization": "Bearer " + loginJWT}, nil)
		if code != http.StatusForbidden {
			t.Fatalf("regular user JWT on token management: expected 403, got %d body=%s", code, body)
		}
	})

	// ------------------------------------------------------------------
	// 7. Expiration
	// ------------------------------------------------------------------
	var expiredTokenID string
	t.Run("expired token is rejected", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
			"name":            "articles-expiring",
			"authCollection":  "automations",
			"authRecord":      bot.Id,
			"collections":     []string{"articles"},
			"actions":         []string{"read"},
			"durationSeconds": 1,
		})
		if code != http.StatusOK {
			t.Fatalf("create expiring token: %d body=%s", code, body)
		}
		raw := cast.ToString(parsed["token"])
		expiredTokenID = cast.ToString(parsed["id"])
		headers := map[string]string{"Authorization": "Bearer " + raw}

		code, _, body = c.do(http.MethodGet, "/api/collections/articles/records", headers, nil)
		if code != http.StatusOK {
			t.Fatalf("token within validity window: expected 200, got %d body=%s", code, body)
		}

		time.Sleep(1150 * time.Millisecond)

		code, _, body = c.do(http.MethodGet, "/api/collections/articles/records", headers, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("expired token replay: expected 401, got %d body=%s", code, body)
		}

		row, err := c.app.FindRecordById(core.ServiceTokensCollectionName, expiredTokenID)
		if err != nil {
			t.Fatal(err)
		}
		if row.GetBool(core.ServiceTokenFieldRevoked) {
			t.Fatal("expired token must not be marked revoked")
		}
		if !row.GetDateTime(core.ServiceTokenFieldExpiresAt).Time().Before(time.Now().UTC()) {
			t.Fatal("stored expiration should be in the past")
		}
	})

	// ------------------------------------------------------------------
	// 8. Rotation with a brief old-token overlap
	// ------------------------------------------------------------------
	var rotOldRaw, rotNewRaw, rotOldID, rotNewID string
	t.Run("rotation keeps old token during overlap then cuts it", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
			"name":            "articles-rotating",
			"authCollection":  "automations",
			"authRecord":      bot.Id,
			"collections":     []string{"articles"},
			"actions":         []string{"read", "write"},
			"durationSeconds": 300,
		})
		if code != http.StatusOK {
			t.Fatalf("create rotation source token: %d body=%s", code, body)
		}
		rotOldRaw = cast.ToString(parsed["token"])
		rotOldID = cast.ToString(parsed["id"])
		oldHeaders := map[string]string{"Authorization": "Bearer " + rotOldRaw}

		code, parsed, body = c.do(http.MethodPost, "/api/service-tokens/"+rotOldID+"/rotate", suHeaders,
			map[string]any{"durationSeconds": 300, "overlapSeconds": 2})
		if code != http.StatusOK {
			t.Fatalf("rotate: expected 200, got %d body=%s", code, body)
		}
		rotNewRaw = cast.ToString(parsed["token"])
		rotNewID = cast.ToString(parsed["id"])
		if rotNewRaw == rotOldRaw || rotNewID == rotOldID {
			t.Fatal("rotation must issue a distinct token")
		}
		newHeaders := map[string]string{"Authorization": "Bearer " + rotNewRaw}

		// rotation linkage and overlap window persisted on the old row
		oldRow, err := c.app.FindRecordById(core.ServiceTokensCollectionName, rotOldID)
		if err != nil {
			t.Fatal(err)
		}
		if oldRow.GetString(core.ServiceTokenFieldRotatedTo) != rotNewID {
			t.Fatalf("old token rotatedTo must point at new id %s, got %q", rotNewID, oldRow.GetString(core.ServiceTokenFieldRotatedTo))
		}
		if oldRow.GetDateTime(core.ServiceTokenFieldRotatedAt).IsZero() {
			t.Fatal("rotatedAt must be set")
		}
		overlapUntil := oldRow.GetDateTime(core.ServiceTokenFieldOverlapUntil).Time()
		if overlapUntil.Before(time.Now().UTC()) {
			t.Fatal("overlap window should start in the future")
		}

		// brief overlap: both old and new work immediately
		if code, _, b := c.do(http.MethodGet, "/api/collections/articles/records", oldHeaders, nil); code != http.StatusOK {
			t.Fatalf("old token during overlap: expected 200, got %d body=%s", code, b)
		}
		if code, _, b := c.do(http.MethodGet, "/api/collections/articles/records", newHeaders, nil); code != http.StatusOK {
			t.Fatalf("new token after rotation: expected 200, got %d body=%s", code, b)
		}

		// after the overlap window the old token is rejected; the new one keeps working
		time.Sleep(2300 * time.Millisecond)

		if code, _, b := c.do(http.MethodGet, "/api/collections/articles/records", oldHeaders, nil); code != http.StatusUnauthorized {
			t.Fatalf("old token after overlap: expected 401, got %d body=%s", code, b)
		}
		if code, _, b := c.do(http.MethodGet, "/api/collections/articles/records", newHeaders, nil); code != http.StatusOK {
			t.Fatalf("new token after overlap expiry of old: expected 200, got %d body=%s", code, b)
		}
	})

	// ------------------------------------------------------------------
	// 9. Immediate revocation and replay
	// ------------------------------------------------------------------
	var revRaw, revID string
	t.Run("revocation takes effect immediately and replay is rejected", func(t *testing.T) {
		code, parsed, body := c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
			"name":            "comments-to-revoke",
			"authCollection":  "automations",
			"authRecord":      bot.Id,
			"collections":     []string{"comments"},
			"actions":         []string{"read"},
			"durationSeconds": 3600,
		})
		if code != http.StatusOK {
			t.Fatalf("create revocation token: %d body=%s", code, body)
		}
		revRaw = cast.ToString(parsed["token"])
		revID = cast.ToString(parsed["id"])
		revHeaders := map[string]string{"Authorization": "Bearer " + revRaw}

		// the exact request that will be replayed after revocation
		path := "/api/collections/comments/records"
		if code, _, b := c.do(http.MethodGet, path, revHeaders, nil); code != http.StatusOK {
			t.Fatalf("pre-revocation request: expected 200, got %d body=%s", code, b)
		}

		code, parsed, body = c.do(http.MethodPost, "/api/service-tokens/"+revID+"/revoke", suHeaders, nil)
		if code != http.StatusOK {
			t.Fatalf("revoke: expected 200, got %d body=%s", code, body)
		}
		if !cast.ToBool(parsed["revoked"]) || cast.ToString(parsed["revokedAt"]) == "" {
			t.Fatalf("revoke response must show revoked=true and revokedAt: %s", body)
		}

		// immediate replay with the same credential and request
		code, _, body = c.do(http.MethodGet, path, revHeaders, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("replay after revocation: expected 401, got %d body=%s", code, body)
		}

		row, err := c.app.FindRecordById(core.ServiceTokensCollectionName, revID)
		if err != nil {
			t.Fatal(err)
		}
		if !row.GetBool(core.ServiceTokenFieldRevoked) {
			t.Fatal("token row must be persisted as revoked")
		}
		if row.GetString(core.ServiceTokenFieldRevokedAt) == "" {
			t.Fatal("revokedAt must be persisted")
		}

		// hard deletion invalidates the credential immediately (hash lookup miss)
		code, parsed, body = c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
			"name":            "comments-to-delete",
			"authCollection":  "automations",
			"authRecord":      bot.Id,
			"collections":     []string{"comments"},
			"actions":         []string{"read"},
			"durationSeconds": 3600,
		})
		if code != http.StatusOK {
			t.Fatalf("create delete-target token: %d body=%s", code, body)
		}
		delRaw := cast.ToString(parsed["token"])
		delID := cast.ToString(parsed["id"])
		delHeaders := map[string]string{"Authorization": "Bearer " + delRaw}

		if code, _, b := c.do(http.MethodGet, "/api/collections/comments/records", delHeaders, nil); code != http.StatusOK {
			t.Fatalf("delete-target pre-delete request: expected 200, got %d body=%s", code, b)
		}
		if code, _, b := c.do(http.MethodDelete, "/api/service-tokens/"+delID, suHeaders, nil); code != http.StatusNoContent {
			t.Fatalf("delete token: expected 204, got %d body=%s", code, b)
		}
		if code, _, b := c.do(http.MethodGet, "/api/collections/comments/records", delHeaders, nil); code != http.StatusUnauthorized {
			t.Fatalf("replay after hard delete: expected 401, got %d body=%s", code, b)
		}

		// the already-expired token row can also be removed by an admin
		if code, _, b := c.do(http.MethodDelete, "/api/service-tokens/"+expiredTokenID, suHeaders, nil); code != http.StatusNoContent {
			t.Fatalf("delete expired token row: expected 204, got %d body=%s", code, b)
		}
	})

	// ------------------------------------------------------------------
	// 10. Audit information in the request logs
	// ------------------------------------------------------------------
	t.Run("request logs record token identity and outcomes", func(t *testing.T) {
		logs := waitForServiceTokenLogs(t, c.app, 12*time.Second)

		var sawArtSuccess, sawRevokedReplay, sawRotationOldReject bool
		for _, log := range logs {
			meta, _ := log.Data["meta"].(map[string]any)
			if meta == nil {
				continue
			}
			tokenID := cast.ToString(meta["serviceTokenId"])
			if tokenID == "" {
				continue
			}

			status := cast.ToInt(log.Data["status"])
			method := cast.ToString(log.Data["method"])
			url := cast.ToString(log.Data["url"])

			if tokenID == artTokenID && status == http.StatusOK && method == "GET" &&
				strings.Contains(url, "/api/collections/articles/records") &&
				cast.ToString(meta["serviceTokenName"]) == "articles-rw" &&
				cast.ToString(meta["authCollection"]) == "automations" &&
				cast.ToString(meta["authRecordId"]) == bot.Id {
				sawArtSuccess = true
			}

			if tokenID == revID && status == http.StatusUnauthorized &&
				strings.Contains(cast.ToString(meta["rejectReason"]), "revoked") {
				sawRevokedReplay = true
			}

			if tokenID == rotOldID && status == http.StatusUnauthorized &&
				strings.Contains(cast.ToString(meta["rejectReason"]), "rotated") {
				sawRotationOldReject = true
			}
		}

		if !sawArtSuccess {
			t.Errorf("audit log missing successful articles request for token %s (name articles-rw, auth=%s/%s)", artTokenID, "automations", bot.Id)
		}
		if !sawRevokedReplay {
			t.Errorf("audit log missing 401 revoked replay for token %s", revID)
		}
		if !sawRotationOldReject {
			t.Errorf("audit log missing overlap-expired rejection for rotated old token %s", rotOldID)
		}
	})

	// keep references used only for documentation/future assertions
	_ = artHeaders
	_ = rotNewID
	_ = rotNewRaw
}

// TestServiceTokenOnSeededUsersCollection verifies the feature against the
// pre-existing fixture "users" auth collection (a common verification setup),
// proving that a token can be bound to a specified auth collection and that
// the collection's original owner record rules still apply.
func TestServiceTokenOnSeededUsersCollection(t *testing.T) {
	t.Parallel()

	c := newServiceTokenClient(t)

	owner, err := c.app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatalf("find seeded users/test@example.com: %v", err)
	}
	other, err := c.app.FindAuthRecordByEmail("users", "test2@example.com")
	if err != nil {
		t.Fatalf("find seeded users/test2@example.com: %v", err)
	}

	su, err := c.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		t.Fatalf("find seeded superuser: %v", err)
	}
	suJWT, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	suHeaders := map[string]string{"Authorization": "Bearer " + suJWT}

	code, parsed, body := c.do(http.MethodPost, "/api/service-tokens", suHeaders, map[string]any{
		"name":            "seeded-users-read",
		"authCollection":  "users",
		"authRecord":      owner.Id,
		"collections":     []string{"users"},
		"actions":         []string{"read"},
		"durationSeconds": 300,
	})
	if code != http.StatusOK {
		t.Fatalf("create token bound to seeded users collection: %d body=%s", code, body)
	}
	raw := cast.ToString(parsed["token"])
	tokenHeaders := map[string]string{"Authorization": "Bearer " + raw}

	// The fixture "users" collection has a nil ListRule (list is superuser-only)
	// but an owner ViewRule. The token scope allows read on "users", yet the
	// original collection rules still apply: listing stays forbidden.
	code, _, body = c.do(http.MethodGet, "/api/collections/users/records", tokenHeaders, nil)
	if code != http.StatusForbidden || !strings.Contains(body, "superuser") {
		t.Fatalf("nil users ListRule must still block the scoped token list: expected 403 superuser-only, got %d body=%s", code, body)
	}

	// the owner ViewRule ("id = @request.auth.id") intersects the read scope:
	// the token owner can view its own record ...
	code, viewed, body := c.do(http.MethodGet, "/api/collections/users/records/"+owner.Id, tokenHeaders, nil)
	if code != http.StatusOK || cast.ToString(viewed["id"]) != owner.Id {
		t.Fatalf("token owner viewing own users record: expected 200, got %d body=%s", code, body)
	}

	// ... but not another seeded user.
	code, _, body = c.do(http.MethodGet, "/api/collections/users/records/"+other.Id, tokenHeaders, nil)
	if code != http.StatusNotFound {
		t.Fatalf("view of another user: expected 404 via record rule, got %d body=%s", code, body)
	}

	// a read-only scope blocks writes even on the bound auth collection
	code, _, body = c.do(http.MethodPatch, "/api/collections/users/records/"+owner.Id, tokenHeaders,
		map[string]any{"name": "must-not-change"})
	if code != http.StatusForbidden {
		t.Fatalf("read-only token PATCH users: expected 403 scope, got %d body=%s", code, body)
	}
}

// -------------------------------------------------------------------
// test client helpers
// -------------------------------------------------------------------

type serviceTokenClient struct {
	t   *testing.T
	app *tests.TestApp
	mux http.Handler
}

func newServiceTokenClient(t *testing.T) *serviceTokenClient {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatalf("NewTestApp: %v", err)
	}
	t.Cleanup(app.Cleanup)

	// the test harness disables request logs by default; re-enable so the
	// audit-trail assertions can read the _logs table.
	app.Settings().Logs.MaxDays = 7

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}

	return &serviceTokenClient{t: t, app: app, mux: mux}
}

func (c *serviceTokenClient) do(method, path string, headers map[string]string, body any) (int, map[string]any, string) {
	c.t.Helper()

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	rec := httptest.NewRecorder()
	c.mux.ServeHTTP(rec, req)

	rawBody := rec.Body.Bytes()
	parsed := map[string]any{}
	if len(rawBody) > 0 {
		_ = json.Unmarshal(rawBody, &parsed)
	}

	return rec.Code, parsed, string(rawBody)
}

func (c *serviceTokenClient) createRecord(t *testing.T, collection *core.Collection, data map[string]any) string {
	t.Helper()
	record := core.NewRecord(collection)
	record.Load(data)
	if err := c.app.Save(record); err != nil {
		t.Fatalf("create record in %s: %v", collection.Name, err)
	}
	return record.Id
}

func waitForServiceTokenLogs(t *testing.T, app *tests.TestApp, timeout time.Duration) []*core.Log {
	t.Helper()

	deadline := time.Now().Add(timeout)
	var logs []*core.Log

	for time.Now().Before(deadline) {
		logs = nil
		err := app.LogQuery().
			OrderBy("created DESC").
			Limit(1000).
			All(&logs)
		if err != nil {
			t.Fatalf("query logs: %v", err)
		}

		var matched int
		for _, log := range logs {
			if meta, ok := log.Data["meta"].(map[string]any); ok {
				if cast.ToString(meta["serviceTokenId"]) != "" {
					matched++
				}
			}
		}
		if matched >= 5 {
			return logs
		}

		time.Sleep(300 * time.Millisecond)
	}

	return logs
}

func ptr[T any](v T) *T { return &v }

func contains[T comparable](slice []T, want T) bool {
	for _, v := range slice {
		if v == want {
			return true
		}
	}
	return false
}

func mergeHeaders(base, extra map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return merged
}
