package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/shared"
	"github.com/supabase/auth/internal/models"
)

const listAPIVersion = "2026-12-15"

// listClients calls the list handler. version is sent as the API version
// header when not empty.
func (ts *OAuthClientTestSuite) listClients(target, version string) (*httptest.ResponseRecorder, error) {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if version != "" {
		req.Header.Set(shared.APIVersionHeaderName, version)
	}
	w := httptest.NewRecorder()
	err := ts.Server.OAuthServerClientList(w, req)
	return w, err
}

func (ts *OAuthClientTestSuite) decodeCursorList(w *httptest.ResponseRecorder) OAuthServerClientCursorListResponse {
	var resp OAuthServerClientCursorListResponse
	require.NoError(ts.T(), json.Unmarshal(w.Body.Bytes(), &resp))
	return resp
}

// createClientsWithTies creates n clients where groups of 3 share the same
// created_at, so page boundaries fall inside same-timestamp groups. It returns
// the ids of all created clients.
func (ts *OAuthClientTestSuite) createClientsWithTies(n int) map[string]bool {
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	ids := map[string]bool{}
	for i := 0; i < n; i++ {
		client, _ := ts.createTestOAuthClient()
		createdAt := base.Add(time.Duration(i/3) * time.Second)
		require.NoError(ts.T(), ts.DB.RawQuery(
			"UPDATE oauth_clients SET created_at = ? WHERE id = ?", createdAt, client.ID,
		).Exec())
		ids[client.ID.String()] = true
	}
	return ids
}

func (ts *OAuthClientTestSuite) requireBadRequest(err error) {
	var httpErr *apierrors.HTTPError
	require.Error(ts.T(), err)
	require.True(ts.T(), errors.As(err, &httpErr), "expected an HTTPError, got %v", err)
	assert.Equal(ts.T(), http.StatusBadRequest, httpErr.HTTPStatus)
}

func (ts *OAuthClientTestSuite) TestListCursorFirstPage() {
	ts.createClientsWithTies(5)

	w, err := ts.listClients("/admin/oauth/clients?limit=2", listAPIVersion)
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), http.StatusOK, w.Code)

	resp := ts.decodeCursorList(w)
	assert.Len(ts.T(), resp.Clients, 2)
	require.NotNil(ts.T(), resp.Pagination)
	assert.True(ts.T(), resp.Pagination.HasMore)
	assert.NotEmpty(ts.T(), resp.Pagination.NextCursor)
	assert.Empty(ts.T(), w.Header().Get("X-Total-Count"))
	assert.Equal(ts.T(), listAPIVersion, w.Header().Get(shared.APIVersionHeaderName))
	for _, c := range resp.Clients {
		assert.Empty(ts.T(), c.ClientSecret)
	}
}

func (ts *OAuthClientTestSuite) TestListCursorLinkHeader() {
	ts.createClientsWithTies(3)

	w, err := ts.listClients("/admin/oauth/clients?limit=2&page=3&per_page=1", listAPIVersion)
	require.NoError(ts.T(), err)
	resp := ts.decodeCursorList(w)
	require.True(ts.T(), resp.Pagination.HasMore)

	link := w.Header().Get("Link")
	assert.Contains(ts.T(), link, `rel="next"`)
	assert.NotContains(ts.T(), link, "page=")

	// the Link target carries the same cursor as the body
	start, end := len("<"), len(link)-len(`>; rel="next"`)
	u, err := url.Parse(link[start:end])
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), resp.Pagination.NextCursor, u.Query().Get("cursor"))
	assert.Equal(ts.T(), "2", u.Query().Get("limit"))
}

func (ts *OAuthClientTestSuite) TestListCursorWalksAllPages() {
	want := ts.createClientsWithTies(10)

	seen := map[string]bool{}
	var order []string
	target := "/admin/oauth/clients?limit=3"
	pages := 0
	for {
		pages++
		require.Less(ts.T(), pages, 20, "pagination did not terminate")

		w, err := ts.listClients(target, listAPIVersion)
		require.NoError(ts.T(), err)
		resp := ts.decodeCursorList(w)
		for _, c := range resp.Clients {
			assert.False(ts.T(), seen[c.ClientID], "duplicate client %s", c.ClientID)
			seen[c.ClientID] = true
			order = append(order, c.ClientID)
		}

		if !resp.Pagination.HasMore {
			assert.Empty(ts.T(), resp.Pagination.NextCursor)
			assert.Empty(ts.T(), w.Header().Get("Link"))
			assert.NotContains(ts.T(), w.Body.String(), "next_cursor")
			break
		}
		assert.Len(ts.T(), resp.Clients, 3)
		require.NotEmpty(ts.T(), resp.Pagination.NextCursor)
		target = "/admin/oauth/clients?limit=3&cursor=" + url.QueryEscape(resp.Pagination.NextCursor)
	}

	assert.Equal(ts.T(), 4, pages)
	assert.Equal(ts.T(), want, seen, "every client must be returned exactly once")

	// ordering matches (created_at desc, id desc)
	all, err := models.FindOAuthServerClientsKeyset(ts.DB, &models.KeysetPagination{Limit: 100})
	require.NoError(ts.T(), err)
	var expected []string
	for _, c := range all {
		expected = append(expected, c.ID.String())
	}
	assert.Equal(ts.T(), expected, order)
}

func (ts *OAuthClientTestSuite) TestListCursorExactMultipleOfLimit() {
	ts.createClientsWithTies(4)

	w, err := ts.listClients("/admin/oauth/clients?limit=4", listAPIVersion)
	require.NoError(ts.T(), err)
	resp := ts.decodeCursorList(w)
	assert.Len(ts.T(), resp.Clients, 4)
	assert.False(ts.T(), resp.Pagination.HasMore)
	assert.Empty(ts.T(), w.Header().Get("Link"))
}

func (ts *OAuthClientTestSuite) TestListCursorEmpty() {
	w, err := ts.listClients("/admin/oauth/clients", listAPIVersion)
	require.NoError(ts.T(), err)
	assert.JSONEq(ts.T(), `{"clients":[],"pagination":{"has_more":false}}`, w.Body.String())
}

func (ts *OAuthClientTestSuite) TestListCursorExcludesDeleted() {
	ids := ts.createClientsWithTies(4)

	var deleted string
	for id := range ids {
		deleted = id
		break
	}
	require.NoError(ts.T(), ts.DB.RawQuery(
		"UPDATE oauth_clients SET deleted_at = now() WHERE id = ?", deleted,
	).Exec())
	delete(ids, deleted)

	w, err := ts.listClients("/admin/oauth/clients?limit=2", listAPIVersion)
	require.NoError(ts.T(), err)
	resp := ts.decodeCursorList(w)

	got := map[string]bool{}
	for {
		for _, c := range resp.Clients {
			got[c.ClientID] = true
		}
		if !resp.Pagination.HasMore {
			break
		}
		w, err = ts.listClients("/admin/oauth/clients?limit=2&cursor="+url.QueryEscape(resp.Pagination.NextCursor), listAPIVersion)
		require.NoError(ts.T(), err)
		resp = ts.decodeCursorList(w)
	}
	assert.Equal(ts.T(), ids, got)
}

func (ts *OAuthClientTestSuite) TestListCursorLimits() {
	ts.createClientsWithTies(3)

	// limit above the max is capped, not rejected
	w, err := ts.listClients("/admin/oauth/clients?limit=100000", listAPIVersion)
	require.NoError(ts.T(), err)
	assert.Len(ts.T(), ts.decodeCursorList(w).Clients, 3)

	for _, q := range []string{"limit=0", "limit=abc", "limit=-1"} {
		_, err := ts.listClients("/admin/oauth/clients?"+q, listAPIVersion)
		ts.requireBadRequest(err)
	}

	// an empty limit means "not set" and uses the default
	w, err = ts.listClients("/admin/oauth/clients?limit=", listAPIVersion)
	require.NoError(ts.T(), err)
	assert.Len(ts.T(), ts.decodeCursorList(w).Clients, 3)
}

func (ts *OAuthClientTestSuite) TestListCursorInvalidCursor() {
	ts.createClientsWithTies(1)

	nilID := (&shared.Cursor{CreatedAt: time.Now()}).String()
	for _, cursor := range []string{"not*base64*", "bm90LWpzb24", nilID} {
		_, err := ts.listClients("/admin/oauth/clients?cursor="+url.QueryEscape(cursor), listAPIVersion)
		ts.requireBadRequest(err)
	}
}

func (ts *OAuthClientTestSuite) TestListLaterVersionUsesCursor() {
	ts.createClientsWithTies(3)

	w, err := ts.listClients("/admin/oauth/clients?limit=1", "2027-06-01")
	require.NoError(ts.T(), err)
	resp := ts.decodeCursorList(w)
	assert.Len(ts.T(), resp.Clients, 1)
	assert.True(ts.T(), resp.Pagination.HasMore)
	// the version that was actually applied is echoed back
	assert.Equal(ts.T(), listAPIVersion, w.Header().Get(shared.APIVersionHeaderName))
}

// Requests that do not resolve to the cursor API version keep getting the full,
// unpaginated list, regardless of any pagination parameters.
func (ts *OAuthClientTestSuite) TestListLegacyReturnsAllClients() {
	ids := ts.createClientsWithTies(7)

	for _, version := range []string{"", "2023-12-31", "2024-01-01", "2026-12-14", "not-a-date"} {
		w, err := ts.listClients("/admin/oauth/clients?limit=2&cursor=garbage&page=2&per_page=1", version)
		require.NoError(ts.T(), err, "version %q", version)
		require.Equal(ts.T(), http.StatusOK, w.Code)

		var raw map[string]json.RawMessage
		require.NoError(ts.T(), json.Unmarshal(w.Body.Bytes(), &raw))
		assert.Len(ts.T(), raw, 1, "legacy response only has the clients key (version %q)", version)
		assert.NotContains(ts.T(), raw, "pagination")

		var resp OAuthServerClientListResponse
		require.NoError(ts.T(), json.Unmarshal(w.Body.Bytes(), &resp))
		got := map[string]bool{}
		for _, c := range resp.Clients {
			got[c.ClientID] = true
		}
		assert.Equal(ts.T(), ids, got, "version %q", version)
		assert.Len(ts.T(), resp.Clients, 7)

		assert.Empty(ts.T(), w.Header().Get("Link"))
		assert.Empty(ts.T(), w.Header().Get("X-Total-Count"))
		assert.Empty(ts.T(), w.Header().Get(shared.APIVersionHeaderName))
	}
}

func (ts *OAuthClientTestSuite) TestListLegacyEmptyBodyUnchanged() {
	w, err := ts.listClients("/admin/oauth/clients", "")
	require.NoError(ts.T(), err)
	assert.JSONEq(ts.T(), `{}`, w.Body.String())
}

func (ts *OAuthClientTestSuite) TestFindOAuthServerClientsKeysetNilPagination() {
	ts.createClientsWithTies(2)
	clients, err := models.FindOAuthServerClientsKeyset(ts.DB.WithContext(context.Background()), nil)
	require.NoError(ts.T(), err)
	assert.Len(ts.T(), clients, 2)
}
