package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"
)

func TestGetUserDataUsesOwnerFromTokenWhenUsersMeForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/users/me" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		t.Errorf("unexpected path %s", r.URL.Path)
	}))
	defer srv.Close()

	p := notionProvider{APIPath: srv.URL}
	owner := map[string]interface{}{
		"type": "user",
		"user": map[string]interface{}{
			"id":         "notion-user-1",
			"name":       "Notion Test",
			"avatar_url": "http://example.com/avatar",
			"person": map[string]interface{}{
				"email": "notion@example.com",
			},
		},
	}
	tok := (&oauth2.Token{AccessToken: "notion_token"}).WithExtra(map[string]interface{}{
		"owner": owner,
	})

	data, err := p.GetUserData(context.Background(), tok)
	if err != nil {
		t.Fatalf("GetUserData: %v", err)
	}
	if data == nil || len(data.Emails) != 1 || data.Emails[0].Email != "notion@example.com" {
		t.Fatalf("emails: %#v", data)
	}
	if data.Metadata == nil || data.Metadata.Subject != "notion-user-1" || data.Metadata.Name != "Notion Test" {
		t.Fatalf("metadata: %#v", data.Metadata)
	}
}

func TestGetUserDataFallsBackWhenTokenOwnerIsIncomplete(t *testing.T) {
	person := map[string]interface{}{"email": "token@example.com"}
	owners := map[string]interface{}{
		"absent":           nil,
		"workspace":        map[string]interface{}{"type": "workspace", "workspace": true},
		"malformed":        "user",
		"user without id":  map[string]interface{}{"user": map[string]interface{}{"name": "Token", "person": person}},
		"name only":        map[string]interface{}{"user": map[string]interface{}{"name": "Token"}},
		"email only":       map[string]interface{}{"user": map[string]interface{}{"person": person}},
		"id without email": map[string]interface{}{"user": map[string]interface{}{"id": "token-user", "name": "Token"}},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"bot":{"owner":{"user":{"id":"me-user","name":"Me","person":{"email":"me@example.com"}}}}}`))
	}))
	defer srv.Close()

	for name, owner := range owners {
		t.Run(name, func(t *testing.T) {
			tok := (&oauth2.Token{AccessToken: "notion_token"}).WithExtra(map[string]interface{}{
				"owner": owner,
			})

			data, err := notionProvider{APIPath: srv.URL}.GetUserData(context.Background(), tok)
			if err != nil {
				t.Fatalf("GetUserData: %v", err)
			}
			if data.Metadata.Subject != "me-user" || data.Metadata.ProviderId != "me-user" {
				t.Fatalf("metadata: %#v", data.Metadata)
			}
		})
	}
}
