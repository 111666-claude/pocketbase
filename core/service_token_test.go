package core_test

import (
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
)

func TestServiceTokenGenerationAndHash(t *testing.T) {
	t.Parallel()

	raw1, hash1, hint1 := core.GenerateServiceTokenSecret()
	raw2, hash2, _ := core.GenerateServiceTokenSecret()

	if !strings.HasPrefix(raw1, core.ServiceTokenPrefix) {
		t.Fatalf("raw token must have %q prefix, got %q", core.ServiceTokenPrefix, raw1)
	}
	if raw1 == raw2 {
		t.Fatal("generated raw tokens must be unique")
	}
	if hash1 == hash2 {
		t.Fatal("generated hashes must be unique")
	}
	if hash1 != core.ServiceTokenHash(raw1) {
		t.Fatal("ServiceTokenHash must be the sha256 hex of the raw token")
	}
	if len(hash1) != 64 {
		t.Fatalf("sha256 hex hash must be 64 chars, got %d", len(hash1))
	}
	if !strings.HasPrefix(hint1, core.ServiceTokenPrefix) || len(hint1) != len(core.ServiceTokenPrefix)+8 {
		t.Fatalf("unexpected hint %q", hint1)
	}
	if strings.Contains(raw1, hash1) {
		t.Fatal("the stored hash must not reveal the raw token")
	}
}

func TestValidateServiceToken(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	col := core.NewServiceTokensCollection()

	newToken := func() *core.Record {
		token := core.NewRecord(col)
		token.Set(core.ServiceTokenFieldExpiresAt, now.Add(time.Hour))
		return token
	}

	t.Run("valid", func(t *testing.T) {
		if err := core.ValidateServiceToken(newToken(), now); err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
	})

	t.Run("revoked", func(t *testing.T) {
		token := newToken()
		token.Set(core.ServiceTokenFieldRevoked, true)
		if err := core.ValidateServiceToken(token, now); err != core.ErrServiceTokenRevoked {
			t.Fatalf("expected ErrServiceTokenRevoked, got %v", err)
		}
	})

	t.Run("expired", func(t *testing.T) {
		token := core.NewRecord(col)
		token.Set(core.ServiceTokenFieldExpiresAt, now.Add(-time.Second))
		if err := core.ValidateServiceToken(token, now); err != core.ErrServiceTokenExpired {
			t.Fatalf("expected ErrServiceTokenExpired, got %v", err)
		}
	})

	t.Run("rotated within overlap", func(t *testing.T) {
		token := newToken()
		token.Set(core.ServiceTokenFieldRotatedAt, now.Add(-time.Second))
		token.Set(core.ServiceTokenFieldOverlapUntil, now.Add(time.Minute))
		if err := core.ValidateServiceToken(token, now); err != nil {
			t.Fatalf("old token inside overlap must be valid, got %v", err)
		}
	})

	t.Run("rotated after overlap", func(t *testing.T) {
		token := newToken()
		token.Set(core.ServiceTokenFieldRotatedAt, now.Add(-2*time.Minute))
		token.Set(core.ServiceTokenFieldOverlapUntil, now.Add(-time.Minute))
		if err := core.ValidateServiceToken(token, now); err != core.ErrServiceTokenRotated {
			t.Fatalf("expected ErrServiceTokenRotated, got %v", err)
		}
	})
}

func TestServiceTokenScopeMatching(t *testing.T) {
	t.Parallel()

	col := core.NewServiceTokensCollection()
	token := core.NewRecord(col)
	token.Set(core.ServiceTokenFieldActions, []string{core.ServiceTokenActionRead})
	token.Set(core.ServiceTokenFieldCollections, []string{"col_articles_id"})

	if !token.ServiceTokenAllowsAction(core.ServiceTokenActionRead) {
		t.Fatal("read action should be allowed")
	}
	if token.ServiceTokenAllowsAction(core.ServiceTokenActionWrite) {
		t.Fatal("write action should not be allowed")
	}

	articles := core.NewBaseCollection("articles")
	articles.Id = "col_articles_id"
	if !token.ServiceTokenAllowsCollection(articles) {
		t.Fatal("collection matched by canonical id should be allowed")
	}

	articlesByIdentifier := core.NewBaseCollection("articles")
	articlesByIdentifier.Id = "other_id"
	if token.ServiceTokenAllowsCollection(articlesByIdentifier) {
		// the stored entry is an id; a different id with the same name must
		// not match unless the name is also in the allowlist
		t.Fatal("collection with non-allowed id must not match")
	}

	token.Set(core.ServiceTokenFieldCollections, []string{"comments"})
	comments := core.NewBaseCollection("comments")
	comments.Id = "col_comments_id"
	if !token.ServiceTokenAllowsCollection(comments) {
		t.Fatal("collection matched by stored name should be allowed")
	}
}

func TestServiceTokenCollectionRegisteredByMigration(t *testing.T) {
	t.Parallel()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	col, err := app.FindCollectionByNameOrId(core.ServiceTokensCollectionName)
	if err != nil || col == nil {
		t.Fatalf("service tokens collection should be created by migration: %v", err)
	}
	if !col.System {
		t.Fatal("service tokens collection must be marked as system")
	}

	hashField := col.Fields.GetByName(core.ServiceTokenFieldTokenHash)
	if hashField == nil {
		t.Fatalf("tokenHash field missing")
	}
	if !hashField.GetHidden() {
		t.Fatal("tokenHash field must be hidden")
	}
}

func TestServiceTokenLifecycle(t *testing.T) {
	t.Parallel()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	authCol := core.NewAuthCollection("svc_core_agents")
	if err := app.Save(authCol); err != nil {
		t.Fatalf("save auth collection: %v", err)
	}

	owner := core.NewRecord(authCol)
	owner.SetEmail("svc-owner@example.com")
	owner.SetPassword("svc-password-123")
	if err := app.Save(owner); err != nil {
		t.Fatalf("save owner: %v", err)
	}

	docs := core.NewBaseCollection("svc_core_docs")
	docs.Fields.Add(&core.TextField{Name: "title"})
	if err := app.Save(docs); err != nil {
		t.Fatalf("save docs collection: %v", err)
	}

	params := core.ServiceTokenParams{
		Name:           "core-lifecycle",
		AuthCollection: authCol.Name,
		AuthRecordID:   owner.Id,
		Collections:    []string{docs.Name},
		Actions:        []string{core.ServiceTokenActionRead, core.ServiceTokenActionWrite},
		ExpiresAt:      time.Now().Add(time.Hour),
	}

	issued, err := core.CreateServiceToken(app, params)
	if err != nil {
		t.Fatalf("CreateServiceToken: %v", err)
	}
	if issued.Raw == "" || issued.Token == nil || issued.Token.Id == "" {
		t.Fatal("issued result must contain raw token and persisted record")
	}

	// raw token resolves to the same row
	resolved, err := core.FindServiceTokenByRawToken(app, issued.Raw)
	if err != nil {
		t.Fatalf("FindServiceTokenByRawToken: %v", err)
	}
	if resolved.Id != issued.Token.Id {
		t.Fatal("resolved token id mismatch")
	}
	if err := core.ValidateServiceToken(resolved, time.Now()); err != nil {
		t.Fatalf("fresh token must be valid: %v", err)
	}

	// owner resolves back to the auth record and collection
	resolvedOwner, resolvedCol, err := core.ServiceTokenOwner(app, resolved)
	if err != nil {
		t.Fatalf("ServiceTokenOwner: %v", err)
	}
	if resolvedOwner.Id != owner.Id || resolvedCol.Id != authCol.Id {
		t.Fatal("owner/collection resolution mismatch")
	}

	// invalid params are rejected
	badCases := map[string]core.ServiceTokenParams{
		"missing expiry": {
			Name: "bad", AuthCollection: authCol.Name, AuthRecordID: owner.Id,
			Collections: []string{docs.Name}, Actions: []string{"read"},
		},
		"past expiry": {
			Name: "bad", AuthCollection: authCol.Name, AuthRecordID: owner.Id,
			Collections: []string{docs.Name}, Actions: []string{"read"},
			ExpiresAt: time.Now().Add(-time.Hour),
		},
		"unknown auth collection": {
			Name: "bad", AuthCollection: "does_not_exist", AuthRecordID: owner.Id,
			Collections: []string{docs.Name}, Actions: []string{"read"},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		"non-auth collection as auth": {
			Name: "bad", AuthCollection: docs.Name, AuthRecordID: owner.Id,
			Collections: []string{docs.Name}, Actions: []string{"read"},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		"superusers forbidden": {
			Name: "bad", AuthCollection: core.CollectionNameSuperusers, AuthRecordID: "whatever",
			Collections: []string{docs.Name}, Actions: []string{"read"},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		"unknown allowed collection": {
			Name: "bad", AuthCollection: authCol.Name, AuthRecordID: owner.Id,
			Collections: []string{"nope_nope"}, Actions: []string{"read"},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		"bad action": {
			Name: "bad", AuthCollection: authCol.Name, AuthRecordID: owner.Id,
			Collections: []string{docs.Name}, Actions: []string{"admin"},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		"empty actions": {
			Name: "bad", AuthCollection: authCol.Name, AuthRecordID: owner.Id,
			Collections: []string{docs.Name}, ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	for name, bad := range badCases {
		t.Run("reject_"+name, func(t *testing.T) {
			if _, err := core.CreateServiceToken(app, bad); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}

	// rotation with a short overlap
	rotated, oldRow, err := core.RotateServiceToken(app, issued.Token.Id, core.ServiceTokenRotateParams{
		Duration: time.Hour,
		Overlap:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RotateServiceToken: %v", err)
	}
	if rotated.Raw == issued.Raw {
		t.Fatal("rotated token must have a new raw secret")
	}
	if oldRow.GetString(core.ServiceTokenFieldRotatedTo) != rotated.Token.Id {
		t.Fatal("old row must point to the new token")
	}
	if err := core.ValidateServiceToken(oldRow, time.Now()); err != nil {
		t.Fatalf("old token within overlap should be valid: %v", err)
	}
	time.Sleep(350 * time.Millisecond)
	if err := core.ValidateServiceToken(oldRow, time.Now()); err != core.ErrServiceTokenRotated {
		t.Fatalf("old token after overlap should be ErrServiceTokenRotated, got %v", err)
	}

	// revocation is immediate at the core state level
	revoked, err := core.RevokeServiceToken(app, rotated.Token.Id)
	if err != nil {
		t.Fatalf("RevokeServiceToken: %v", err)
	}
	if err := core.ValidateServiceToken(revoked, time.Now()); err != core.ErrServiceTokenRevoked {
		t.Fatalf("revoked token must fail validation with ErrServiceTokenRevoked, got %v", err)
	}
}
