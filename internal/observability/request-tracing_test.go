package observability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	semconv "go.opentelemetry.io/otel/semconv/v1.38.0"
)

type copyCtxKey struct{}

func TestRequestTracingMetricHTTPRoute(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { require.NoError(t, provider.Shutdown(context.Background())) }()

	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	defer otel.SetMeterProvider(previous)

	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	// mirrors the layout of the API router: some routes on the top-level
	// router and most inside a subrouter whose middleware copies the request
	router := chi.NewRouter()
	router.Use(RequestTracing())
	router.Get("/health", ok)
	router.Route("/", func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), copyCtxKey{}, "copy")))
			})
		})
		r.Post("/token", ok)
		r.Post("/signup", ok)
		r.Get("/admin/users/{user_id}", ok)
	})

	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/health", nil),
		httptest.NewRequest(http.MethodPost, "/token?grant_type=password", nil),
		httptest.NewRequest(http.MethodPost, "/signup", nil),
		httptest.NewRequest(http.MethodGet, "/admin/users/123", nil),
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
	}

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	var routes []string
	found := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "http.server.request.duration" {
				continue
			}
			found = true

			hist, isHist := m.Data.(metricdata.Histogram[float64])
			require.True(t, isHist)
			for _, dp := range hist.DataPoints {
				route, hasRoute := dp.Attributes.Value(semconv.HTTPRouteKey)
				require.True(t, hasRoute)
				require.Equal(t, attribute.STRING, route.Type())
				routes = append(routes, route.AsString())
			}
		}
	}
	require.True(t, found, "http.server.request.duration was not recorded")

	sort.Strings(routes)
	require.Equal(t, []string{"/admin/users/{user_id}", "/health", "/signup", "/token"}, routes)
}
