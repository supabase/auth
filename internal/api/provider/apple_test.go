package provider

import (
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func testAppleProvider(authURL string) AppleProvider {
	return AppleProvider{
		Config: &oauth2.Config{
			ClientID: "client-id",
			Endpoint: oauth2.Endpoint{AuthURL: authURL},
			Scopes:   []string{"email", "name"},
		},
	}
}

func TestAppleAuthCodeURLKeepsCallerOptions(t *testing.T) {
	p := testAppleProvider("https://appleid.apple.com/auth/authorize")

	authURL := p.AuthCodeURL("state-123", oauth2.SetAuthURLParam("nonce", "n-456"))

	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("could not parse auth url: %v", err)
	}
	if got := u.Query().Get("nonce"); got != "n-456" {
		t.Errorf("nonce = %q, want %q", got, "n-456")
	}
	if got := u.Query().Get("response_mode"); got != "form_post" {
		t.Errorf("response_mode = %q, want %q", got, "form_post")
	}
}

func TestAppleAuthCodeURLEncodesSpaces(t *testing.T) {
	p := testAppleProvider("https://appleid.apple.com/auth/authorize")

	authURL := p.AuthCodeURL("state-123")

	if strings.Contains(authURL, "+") {
		t.Errorf("auth url still has a plus sign: %s", authURL)
	}
	if !strings.Contains(authURL, "scope=email%20name") {
		t.Errorf("scope is not percent encoded: %s", authURL)
	}
}

func TestAppleAuthCodeURLWithBadEndpoint(t *testing.T) {
	p := testAppleProvider("://invalid-url")

	got := p.AuthCodeURL("state-123")

	if got == "" {
		t.Error("auth url is empty")
	}
}
