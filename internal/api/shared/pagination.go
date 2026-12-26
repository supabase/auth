package shared

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gofrs/uuid"
	"github.com/supabase/auth/internal/models"
)

// DefaultKeysetPerPage is the page size used in cursor mode when the client
// does not pass a `limit`. MaxKeysetPerPage caps the page size a client may
// request.
const (
	DefaultKeysetPerPage = 50
	MaxKeysetPerPage     = 1000
)

// Cursor is the wire form of a keyset position. It is serialized as an opaque
// base64url(json) token; clients must treat it as opaque and pass it back
// verbatim.
type Cursor struct {
	CreatedAt time.Time `json:"created_at"`
	ID        uuid.UUID `json:"id"`
}

// String encodes the cursor as an opaque base64url(json) token.
func (c *Cursor) String() string {
	// json.Marshal of this fixed struct cannot fail.
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeCursor parses an opaque cursor token back into a keyset position. A
// malformed token or one with an empty id is rejected so the caller can map it
// to a 400.
func DecodeCursor(raw string) (*models.KeysetCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid cursor encoding: %w", err)
	}

	var c models.KeysetCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("invalid cursor: %w", err)
	}

	if c.ID == uuid.Nil {
		return nil, fmt.Errorf("invalid cursor: missing id")
	}

	// A malformed timestamp is caught by Unmarshal, but a missing/zero
	// created_at unmarshals to the zero time and would otherwise be treated as
	// a valid (empty-matching) cursor. We never emit such a cursor, so reject.
	if c.CreatedAt.IsZero() {
		return nil, fmt.Errorf("invalid cursor: missing created_at")
	}

	return &c, nil
}

// ParseKeysetParams reads the keyset pagination inputs (`limit`, `cursor`) from
// the request. limit defaults to DefaultKeysetPerPage, is capped at MaxKeysetPerPage,
// and must be greater than 0. An absent cursor means the first page.
func ParseKeysetParams(r *http.Request) (*models.KeysetPagination, error) {
	params := r.URL.Query()

	p := &models.KeysetPagination{Limit: DefaultKeysetPerPage}

	if queryLimit := params.Get("limit"); queryLimit != "" {
		limit, err := strconv.ParseUint(queryLimit, 10, 64)
		if err != nil {
			return nil, err
		}
		if limit == 0 {
			return nil, fmt.Errorf("limit must be greater than 0")
		}
		p.Limit = limit
	}

	if p.Limit > MaxKeysetPerPage {
		p.Limit = MaxKeysetPerPage
	}

	if queryCursor := params.Get("cursor"); queryCursor != "" {
		after, err := DecodeCursor(queryCursor)
		if err != nil {
			return nil, err
		}
		p.After = after
	}

	return p, nil
}

// AddKeysetPaginationHeaders sets the Link: rel="next" header pointing at the
// next cursor page. It is a no-op when next is nil (no further pages). The
// offset params (`page`, `per_page`) are dropped so the follow-up request stays
// in cursor mode.
func AddKeysetPaginationHeaders(w http.ResponseWriter, r *http.Request, next *Cursor) {
	if next == nil {
		return
	}

	u, _ := url.ParseRequestURI(r.URL.String())
	query := u.Query()
	query.Del("page")
	query.Del("per_page")
	query.Set("cursor", next.String())
	u.RawQuery = query.Encode()

	w.Header().Add("Link", "<"+u.String()+">; rel=\"next\"")
}

// CursorPaginationResponse is the pagination block returned in cursor mode.
type CursorPaginationResponse struct {
	NextCursor string `json:"next_cursor,omitempty"`
	HasMore    bool   `json:"has_more"`
}
