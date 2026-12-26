package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
)

type TokenOIDCTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration
}

func TestTokenOIDC(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)

	ts := &TokenOIDCTestSuite{
		API:    api,
		Config: config,
	}
	defer api.db.Close()

	suite.Run(t, ts)
}

func (ts *TokenOIDCTestSuite) SetupTest() {
	models.TruncateAll(ts.API.db)
}

func SetupTestOIDCProvider(ts *TokenOIDCTestSuite) *httptest.Server {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"issuer":"` + server.URL + `","authorization_endpoint":"` + server.URL + `/authorize","token_endpoint":"` + server.URL + `/token","jwks_uri":"` + server.URL + `/jwks"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return server
}

func (ts *TokenOIDCTestSuite) TestGetProvider() {
	server := SetupTestOIDCProvider(ts)
	defer server.Close()

	params := &IdTokenGrantParams{
		IdToken:     "test-id-token",
		AccessToken: "test-access-token",
		Nonce:       "test-nonce",
		Provider:    server.URL,
		ClientID:    "test-client-id",
		Issuer:      server.URL,
	}

	ts.Config.External.AllowedIdTokenIssuers = []string{server.URL}

	req := httptest.NewRequest(http.MethodPost, "http://localhost", nil)
	oidcProvider, skipNonceCheck, providerType, acceptableClientIds, emailOptional, err := params.getProvider(context.Background(), ts.API.db, ts.Config, req, ts.API.oidcCache)
	require.NoError(ts.T(), err)
	require.NotNil(ts.T(), oidcProvider)
	require.False(ts.T(), skipNonceCheck)
	require.False(ts.T(), emailOptional)
	require.Equal(ts.T(), params.Provider, providerType)
	require.NotEmpty(ts.T(), acceptableClientIds)
}

// createFakeIDToken creates a fake JWT token with a specific issuer claim for testing
// WARNING: This is for testing purposes only and creates an unsigned token
func createFakeIDToken(issuer string, sub string) string {
	header := map[string]interface{}{
		"alg": "RS256",
		"typ": "JWT",
	}

	payload := map[string]interface{}{
		"iss": issuer,
		"sub": sub,
		"aud": "test-client-id",
		"exp": 9999999999,
		"iat": 1234567890,
	}

	headerJSON, _ := json.Marshal(header)
	payloadJSON, _ := json.Marshal(payload)

	headerEncoded := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadEncoded := base64.RawURLEncoding.EncodeToString(payloadJSON)

	// Note: signature is fake, but the issuer detection only looks at the payload
	return headerEncoded + "." + payloadEncoded + ".fake-signature"
}

func (ts *TokenOIDCTestSuite) TestGetProviderAppleWithIncorrectIssuer() {
	incorrectIssuer := SetupTestOIDCProvider(ts)
	defer incorrectIssuer.Close()

	ts.Config.External.Apple.Enabled = true
	ts.Config.External.Apple.ClientID = []string{"com.example.app"}

	// Create a token with an invalid issuer
	nonAppleToken := createFakeIDToken(incorrectIssuer.URL, "user123")

	// provider="apple" but with an incorrect issuer in the token
	params := &IdTokenGrantParams{
		IdToken:  nonAppleToken,
		Provider: "apple",
		Issuer:   incorrectIssuer.URL,
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost", nil)
	_, _, _, _, _, err := params.getProvider(context.Background(), ts.API.db, ts.Config, req, ts.API.oidcCache)

	require.Error(ts.T(), err)
	require.Contains(ts.T(), err.Error(), "not an Apple ID token issuer")
}

// TestGetProviderAzureWithNonAzureTokenIssuer tests that Azure provider only
// accepts tokens from login.microsoftonline.com and sts.windows.net
func (ts *TokenOIDCTestSuite) TestGetProviderAzureWithNonAzureTokenIssuer() {
	ts.Config.External.Azure.Enabled = true
	ts.Config.External.Azure.ClientID = []string{"test-client-id"}

	// Create a token with an incorrect issuer
	nonAzureIssuer := "https://non-azure-issuer.example.com"
	nonAzureToken := createFakeIDToken(nonAzureIssuer, "user123")

	params := &IdTokenGrantParams{
		IdToken:  nonAzureToken,
		Provider: "azure",
		Issuer:   nonAzureIssuer,
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost", nil)
	_, _, _, _, _, err := params.getProvider(context.Background(), ts.API.db, ts.Config, req, ts.API.oidcCache)

	// This should fail - the token's issuer is not an accepted issuer
	require.Error(ts.T(), err)
	require.Contains(ts.T(), err.Error(), "not an Azure ID token issuer")
}

// TestGetProviderAppleWithInvalidIssuerInToken tests that Apple provider rejects
// tokens when the actual token issuer does not match the expected issuer
func (ts *TokenOIDCTestSuite) TestGetProviderAppleWithNonAppleIssuerInToken() {
	ts.Config.External.Apple.Enabled = true
	ts.Config.External.Apple.ClientID = []string{"com.example.app"}

	// Create a token with an incorrect issuer
	nonAppleIssuer := "https://non-apple-issuer.example.com"
	nonAppleToken := createFakeIDToken(nonAppleIssuer, "user123")

	params := &IdTokenGrantParams{
		IdToken:  nonAppleToken,
		Provider: "apple",
		Issuer:   "https://appleid.apple.com",
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost", nil)
	_, _, _, _, _, err := params.getProvider(context.Background(), ts.API.db, ts.Config, req, ts.API.oidcCache)

	// This should fail - the token's actual issuer is not appleid.apple.com
	require.Error(ts.T(), err)
	require.Contains(ts.T(), err.Error(), "not an Apple ID token issuer")
}

// createFakeIDTokenWithClaims creates an unsigned JWT with the given payload.
// WARNING: This is for testing purposes only.
func createFakeIDTokenWithClaims(payload map[string]interface{}) string {
	headerJSON, _ := json.Marshal(map[string]interface{}{"alg": "RS256", "typ": "JWT"})
	payloadJSON, _ := json.Marshal(payload)

	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON) + ".fake-signature"
}

// setupIDTokenProvider starts a fake OIDC server, configures it as the
// Keycloak provider, and returns its URL. Everything is undone when the
// current test or subtest finishes.
func (ts *TokenOIDCTestSuite) setupIDTokenProvider(emailOptional, autoconfirm bool) string {
	server := SetupTestOIDCProvider(ts)

	// The test server's tokens are unsigned, so skip the signature check.
	provider.OverrideVerifiers[server.URL+"/authorize"] = func(ctx context.Context, config *oidc.Config) *oidc.IDTokenVerifier {
		return oidc.NewVerifier(server.URL, &oidc.StaticKeySet{}, &oidc.Config{
			ClientID:                   "test-client-id",
			InsecureSkipSignatureCheck: true,
		})
	}

	originalKeycloak := ts.Config.External.Keycloak
	originalAutoconfirm := ts.Config.Mailer.Autoconfirm

	ts.Config.External.Keycloak = conf.OAuthProviderConfiguration{
		Enabled:       true,
		URL:           server.URL,
		ClientID:      []string{"test-client-id"},
		EmailOptional: emailOptional,
	}
	ts.Config.Mailer.Autoconfirm = autoconfirm

	ts.T().Cleanup(func() {
		delete(provider.OverrideVerifiers, server.URL+"/authorize")
		server.Close()
		ts.Config.External.Keycloak = originalKeycloak
		ts.Config.Mailer.Autoconfirm = originalAutoconfirm
	})

	return server.URL
}

// idTokenRequest builds a POST /token?grant_type=id_token request with an
// unsigned ID token for the given subject. An empty email leaves the email
// claims out of the token.
func (ts *TokenOIDCTestSuite) idTokenRequest(issuer, sub, email string) *http.Request {
	ts.T().Helper()
	claims := map[string]interface{}{
		"iss": issuer,
		"sub": sub,
		"aud": "test-client-id",
		"exp": 9999999999,
		"iat": 1234567890,
	}
	if email != "" {
		claims["email"] = email
		claims["email_verified"] = true
	}

	var body bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&body).Encode(map[string]interface{}{
		"provider": "keycloak",
		"id_token": createFakeIDTokenWithClaims(claims),
	}))

	req := httptest.NewRequest(http.MethodPost, "http://localhost/token?grant_type=id_token", &body)
	req.Header.Set("Content-Type", "application/json")
	return req
}

// requireErrorCode checks that the response body has the given error_code.
func (ts *TokenOIDCTestSuite) requireErrorCode(w *httptest.ResponseRecorder, want apierrors.ErrorCode) {
	ts.T().Helper()
	var resp struct {
		ErrorCode string `json:"error_code"`
	}
	require.NoError(ts.T(), json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(ts.T(), want, resp.ErrorCode)
}

func (ts *TokenOIDCTestSuite) TestIdTokenGrantEmailRequirement() {
	cases := []struct {
		desc          string
		sub           string
		email         string
		emailOptional bool
		autoconfirm   bool
		wantStatus    int
	}{
		{"no email, email_optional off, autoconfirm on", "no-email-autoconfirm", "", false, true, http.StatusUnprocessableEntity},
		{"no email, email_optional off, autoconfirm off", "no-email-no-autoconfirm", "", false, false, http.StatusUnprocessableEntity},
		{"no email, email_optional on", "no-email-optional", "", true, true, http.StatusOK},
		{"with email, email_optional off", "with-email", "idtoken-user@example.com", false, true, http.StatusOK},
	}

	for _, c := range cases {
		ts.Run(c.desc, func() {
			issuer := ts.setupIDTokenProvider(c.emailOptional, c.autoconfirm)

			usersBefore, err := ts.API.db.Count(&models.User{})
			require.NoError(ts.T(), err)

			w := httptest.NewRecorder()
			ts.API.handler.ServeHTTP(w, ts.idTokenRequest(issuer, c.sub, c.email))

			require.Equal(ts.T(), c.wantStatus, w.Code, w.Body.String())

			usersAfter, err := ts.API.db.Count(&models.User{})
			require.NoError(ts.T(), err)

			_, err = models.FindIdentityByIdAndProvider(ts.API.db, c.sub, "keycloak")
			if c.wantStatus == http.StatusOK {
				require.NoError(ts.T(), err)
				require.Equal(ts.T(), usersBefore+1, usersAfter, "expected one new user")
				return
			}

			ts.requireErrorCode(w, apierrors.ErrorCodeEmailAddressNotProvided)

			// The rejected request must not leave a user or identity behind.
			require.True(ts.T(), models.IsNotFoundError(err), "expected no identity, got %v", err)
			require.Equal(ts.T(), usersBefore, usersAfter, "expected no new user")
		})
	}
}

// TestIdTokenGrantReturningUserWithoutEmailIsRejected checks that a user who
// signed in with an email before is still rejected when a later ID token has
// no email and email_optional is off, the same as the OAuth callback. The
// rejected request must not change the existing user.
func (ts *TokenOIDCTestSuite) TestIdTokenGrantReturningUserWithoutEmailIsRejected() {
	issuer := ts.setupIDTokenProvider(false, true)

	const sub = "returning-user"
	const email = "returning@example.com"

	// First sign-in, with an email, creates the user.
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, ts.idTokenRequest(issuer, sub, email))
	require.Equal(ts.T(), http.StatusOK, w.Code, w.Body.String())

	identity, err := models.FindIdentityByIdAndProvider(ts.API.db, sub, "keycloak")
	require.NoError(ts.T(), err)
	usersBefore, err := ts.API.db.Count(&models.User{})
	require.NoError(ts.T(), err)

	// Second sign-in, same user, no email.
	w = httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, ts.idTokenRequest(issuer, sub, ""))
	require.Equal(ts.T(), http.StatusUnprocessableEntity, w.Code, w.Body.String())
	ts.requireErrorCode(w, apierrors.ErrorCodeEmailAddressNotProvided)

	usersAfter, err := ts.API.db.Count(&models.User{})
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), usersBefore, usersAfter, "expected no new user")

	user, err := models.FindUserByID(ts.API.db, identity.UserID)
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), email, user.GetEmail(), "existing user's email must not change")
}
