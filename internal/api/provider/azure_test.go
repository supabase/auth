package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/supabase/auth/internal/conf"
)

func TestIsAzureIssuer(t *testing.T) {
	positiveExamples := []string{
		"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
		"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0/",
		"https://login.microsoftonline.com/common/v2.0",
	}

	negativeExamples := []string{
		"http://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
		"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0?something=else",
		"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0/extra",
	}

	for _, example := range positiveExamples {
		if !IsAzureIssuer(example) {
			t.Errorf("Example %q should be treated as a valid Azure issuer", example)
		}
	}

	for _, example := range negativeExamples {
		if IsAzureIssuer(example) {
			t.Errorf("Example %q should be treated as not a valid Azure issuer", example)
		}
	}
}

func TestNewAzureProviderExpectedIssuer(t *testing.T) {
	config := func(url string) conf.OAuthProviderConfiguration {
		return conf.OAuthProviderConfiguration{
			Enabled:     true,
			ClientID:    []string{"client-id"},
			Secret:      "secret",
			RedirectURI: "https://project.supabase.co/auth/v1/callback",
			URL:         url,
		}
	}

	cases := []struct {
		name           string
		url            string
		expectedIssuer string
	}{
		{
			name:           "tenant-specific issuer is pinned",
			url:            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad",
			expectedIssuer: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
		},
		{
			name:           "tenant-specific issuer is pinned (trailing slash)",
			url:            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/",
			expectedIssuer: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
		},
		{
			name:           "CIAM tenant issuer is pinned",
			url:            "https://contoso.ciamlogin.com/9188040d-6c67-4c5b-b112-36a304b66dad",
			expectedIssuer: "https://contoso.ciamlogin.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
		},
		{
			name:           "common endpoint is not pinned",
			url:            "https://login.microsoftonline.com/common",
			expectedIssuer: "",
		},
		{
			name:           "organizations endpoint is not pinned",
			url:            "https://login.microsoftonline.com/organizations",
			expectedIssuer: "",
		},
		{
			name:           "non-Azure URL is not pinned",
			url:            "http://localhost:3000",
			expectedIssuer: "",
		},
		{
			name:           "empty URL defaults to multi-tenant (not pinned)",
			url:            "",
			expectedIssuer: "",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := NewAzureProvider(config(c.url), "", nil)
			if err != nil {
				t.Fatalf("NewAzureProvider returned error: %v", err)
			}

			azure, ok := p.(*azureProvider)
			if !ok {
				t.Fatalf("expected *azureProvider, got %T", p)
			}

			if azure.ExpectedIssuer != c.expectedIssuer {
				t.Errorf("ExpectedIssuer = %q, want %q", azure.ExpectedIssuer, c.expectedIssuer)
			}
		})
	}
}

func TestAzureProviderClientAssertion(t *testing.T) {
	var form url.Values
	var basicAuth bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _, basicAuth = r.BasicAuth()
		body, _ := io.ReadAll(r.Body)
		form, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer","expires_in":3600}`))
	}))
	defer server.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("first.jwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := NewAzureProvider(conf.OAuthProviderConfiguration{
		Enabled:             true,
		ClientID:            []string{"client-id"},
		RedirectURI:         "https://project.supabase.co/auth/v1/callback",
		URL:                 server.URL,
		ClientAssertionFile: tokenFile,
	}, "", nil)
	if err != nil {
		t.Fatalf("provider without a secret should be valid in assertion mode: %v", err)
	}

	if _, err := p.GetOAuthToken(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	if basicAuth {
		t.Error("client credentials must go in the body, not Basic auth")
	}
	if got := form.Get("client_assertion"); got != "first.jwt" {
		t.Errorf("client_assertion = %q", got)
	}
	if got := form.Get("client_assertion_type"); got != ClientAssertionTypeJWTBearer {
		t.Errorf("client_assertion_type = %q", got)
	}
	if form.Has("client_secret") {
		t.Error("client_secret must not be sent with an assertion")
	}
	if got := form.Get("client_id"); got != "client-id" {
		t.Errorf("client_id = %q", got)
	}

	if err := os.WriteFile(tokenFile, []byte("second.jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetOAuthToken(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	if got := form.Get("client_assertion"); got != "second.jwt" {
		t.Errorf("rotated client_assertion = %q", got)
	}
}

func TestAzureProviderClientAssertionIgnoresSecret(t *testing.T) {
	p, err := NewAzureProvider(conf.OAuthProviderConfiguration{
		Enabled:             true,
		ClientID:            []string{"client-id"},
		Secret:              "leftover-secret",
		RedirectURI:         "https://project.supabase.co/auth/v1/callback",
		ClientAssertionFile: filepath.Join(t.TempDir(), "missing"),
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if secret := p.(*azureProvider).ClientSecret; secret != "" {
		t.Errorf("secret %q must not be used in assertion mode", secret)
	}
	if _, err := p.GetOAuthToken(context.Background(), "code"); err == nil {
		t.Error("a missing assertion file must fail the exchange, not fall back to the secret")
	}
}

func TestAzureProviderRequiresSecretWithoutAssertion(t *testing.T) {
	_, err := NewAzureProvider(conf.OAuthProviderConfiguration{
		Enabled:     true,
		ClientID:    []string{"client-id"},
		RedirectURI: "https://project.supabase.co/auth/v1/callback",
	}, "", nil)
	if err == nil {
		t.Error("without an assertion file the secret is still required")
	}
}
