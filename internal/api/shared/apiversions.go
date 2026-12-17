package shared

import (
	"time"
)

const APIVersionHeaderName = "X-Supabase-Api-Version"

type APIVersion = time.Time

var (
	APIVersionInitial  = time.Time{}
	APIVersion20240101 = time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)

	// APIVersion20261215 switches list endpoints that support it (currently
	// GET /admin/oauth/clients) to cursor-based pagination.
	APIVersion20261215 = time.Date(2026, time.December, 15, 0, 0, 0, 0, time.UTC)
)

// DetermineClosestAPIVersion returns the newest known API version that is not
// later than the given YYYY-MM-DD date. An empty date or one earlier than every
// known version resolves to APIVersionInitial.
func DetermineClosestAPIVersion(date string) (APIVersion, error) {
	if date == "" {
		return APIVersionInitial, nil
	}

	parsed, err := time.ParseInLocation("2006-01-02", date, time.UTC)
	if err != nil {
		return APIVersionInitial, err
	}

	if parsed.Compare(APIVersion20261215) >= 0 {
		return APIVersion20261215, nil
	}

	if parsed.Compare(APIVersion20240101) >= 0 {
		return APIVersion20240101, nil
	}

	return APIVersionInitial, nil
}

func FormatAPIVersion(apiVersion APIVersion) string {
	return apiVersion.Format("2006-01-02")
}
