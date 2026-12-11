package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	jwt "github.com/golang-jwt/jwt/v5"
	jwk "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
	"github.com/supabase/auth/internal/tokens"
)

type AuthTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration
}

func TestAuth(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)

	ts := &AuthTestSuite{
		API:    api,
		Config: config,
	}
	defer api.db.Close()
	suite.Run(t, ts)
}

func (ts *AuthTestSuite) SetupTest() {
	models.TruncateAll(ts.API.db)

	// Create user
	u, err := models.NewUser("", "test@example.com", "password", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err, "Error creating test user model")
	require.NoError(ts.T(), ts.API.db.Create(u), "Error saving new test user")
}

func (ts *AuthTestSuite) TestExtractBearerToken() {
	userClaims := &AccessTokenClaims{
		Role: "authenticated",
	}
	userJwt, err := jwt.NewWithClaims(jwt.SigningMethodHS256, userClaims).SignedString([]byte(ts.Config.JWT.Secret))
	require.NoError(ts.T(), err)
	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
	req.Header.Set("Authorization", "Bearer "+userJwt)

	token, err := ts.API.extractBearerToken(req)
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), userJwt, token)
}

// TestExtractBearerTokenCaseInsensitive verifies that the Bearer scheme
// is matched case-insensitively per RFC 7235 §2.1.
func TestExtractBearerTokenCaseInsensitive(t *testing.T) {
	a := &API{}
	token := "eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opB1Qfp7QDnH0sWd2N_gy0lsVOKiQ28"

	cases := []struct {
		scheme string
	}{
		{"Bearer"},
		{"bearer"},
		{"BEARER"},
		{"bEaReR"},
		{"BeArEr"},
	}

	for _, c := range cases {
		t.Run(c.scheme, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
			req.Header.Set("Authorization", c.scheme+" "+token)

			got, err := a.extractBearerToken(req)
			require.NoError(t, err, "scheme %q should be accepted per RFC 7235 §2.1", c.scheme)
			require.Equal(t, token, got)
		})
	}
}

func (ts *AuthTestSuite) TestParseJWTClaims() {
	originalJWT := ts.Config.JWT
	defer func() { ts.Config.JWT = originalJWT }()

	cases := []struct {
		desc string
		key  map[string]interface{}
	}{
		{
			desc: "HMAC key",
			key: map[string]interface{}{
				"kty":     "oct",
				"k":       "S1LgKUjeqXDEolv9WPtjUpADVMHU_KYu8uRDrM-pDGg",
				"kid":     "ac50c3cc-9cf7-4fd6-a11f-fe066fd39118",
				"key_ops": []string{"sign", "verify"},
				"alg":     "HS256",
			},
		},
		{
			desc: "RSA key",
			key: map[string]interface{}{
				"kty":     "RSA",
				"n":       "2g0B_hMIx5ZPuTUtLRpRr0k314XniYm3AUFgR5FmTZIjrn7vLwsWij-2egGZeHa-y9ypAgB9Q-lQ3AlT7RMPiCIyLQI6TTC8k10NEnj8c0QZwENx1Qr8aBbuZbOP9Cz30EMWZSbzMbz7r8-3rp5wBRBtIPnLlbfZh_p0iBaJfB77-r_mvhOIFM4xS7ef3nkE96dnvbEN5a-HfjzDJIAt-LniUvzMWW2gQcmHiM4oeijE3PHesapLMt2JpsMhSRo8L7tysags9VMoyZ1GnpCdjtRwb_KpY9QTjV6lL8G5nsKFH7bhABYcpjDOvqkfT5nPXj6C7oCo6MPRirPWUTbq2w",
				"e":       "AQAB",
				"d":       "OOTj_DNjOxCRRLYHT5lqbt4f3_BkdZKlWYKBaKsbkmnrPYCJUDEIdJIjPrpkHPZ-2hp9TrRp-upJ2t_kMhujFdY2WWAXbkSlL5475vICjODcBzqR3RC8wzwYgBjWGtQQ5RpcIZCELBovYbRFLR7SA8BBeTU0VaBe9gf3l_qpbOT9QIl268uFdWndTjpehGLQRmAtR1snhvTha0b9nsBZsM_K-EfnoF7Q_lPsjwWDvIGpFXao8Ifaa_sFtQkHjHVBMW2Qgx3ZSrEva_brk7w0MNSYI7Nsmr56xFOpFRwZy0v8ZtgQZ4hXmUInRHIoQ2APeds9YmemojvJKVflt9pLIQ",
				"p":       "-o2hdQ5Z35cIS5APTVULj_BMoPJpgkuX-PSYC1SeBeff9K04kG5zrFMWJy_-27-ys4q754lpNwJdX2CjN1nb6qyn-uKP8B2oLayKs9ebkiOqvm3S2Xblvi_F8x6sOLba3lTYHK8G7U9aMB9U0mhAzzMFdw15XXusVFDvk-zxL28",
				"q":       "3sp-7HzZE_elKRmebjivcDhkXO2GrcN3EIqYbbXssHZFXJwVE9oc2CErGWa7QetOCr9C--ZuTmX0X3L--CoYr-hMB0dN8lcAhapr3aau-4i7vE3DWSUdcFSyi0BBDg8pWQWbxNyTXBuWeh1cnRBsLjCxAOVTF0y3_BnVR7mbBVU",
				"dp":      "DuYHGMfOrk3zz1J0pnuNIXT_iX6AqZ_HHKWmuN3CO8Wq-oimWWhH9pJGOfRPqk9-19BDFiSEniHE3ZwIeI0eV5kGsBNyzatlybl90e3bMVhvmb08EXRRevqqQaesQ_8Tiq7u3t3Fgqz6RuxGBfDvEaMOCyNA-T8WYzkg1eH8AX8",
				"dq":      "opOCK3CvuDJvA57-TdBvtaRxGJ78OLD6oceBlA29useTthDwEJyJj-4kVVTyMRhUyuLnLoro06zytvRjuxR9D2CkmmseJkn2x5OlQwnvhv4wgSj99H9xDBfCcntg_bFyqtO859tObVh0ZogmnTbuuoYtpEm0aLxDRmRTjxOSXEE",
				"qi":      "8skVE7BDASHXytKSWYbkxD0B3WpXic2rtnLgiMgasdSxul8XwcB-vjVSZprVrxkcmm6ZhszoxOlq8yylBmMvAnG_gEzTls_xapeuEXGYiGaTcpkCt1r-tBKcQkka2SayaWwAljsX4xSw-zKP2koUkEET_tIcbBOW1R4OWfRGqOI",
				"kid":     "0d24b26c-b3ec-4c02-acfd-d5a54d50b3a4",
				"key_ops": []string{"sign", "verify"},
				"alg":     "RS256",
			},
		},
		{
			desc: "ECDSA P-256 key",
			key: map[string]interface{}{
				"kty":     "EC",
				"x":       "5wsOh-DrNPpm9KkuydtgGs_cv3oNvtR9OdXywt12aS4",
				"y":       "0y01ZbuH_VQjMEd8fcYaLdiv25EVJ5GOrb79dJJsqrM",
				"crv":     "P-256",
				"d":       "EDP4ReMMpAUcf82EF3JYvkm8C5hVAh258Rj6f3HTx7c",
				"kid":     "10646a77-f470-44a8-8400-2f988d9c9c1a",
				"key_ops": []string{"sign", "verify"},
				"alg":     "ES256",
			},
		},
		{
			desc: "ECDSA P-384 key",
			key: map[string]interface{}{
				"kty":     "EC",
				"x":       "S5qOb5uzvj4lPn1zkJ4_bYQhL-8aCyShyplqUBLpWgvd3gpHFStrDDGM59-Na2ax",
				"y":       "Dx0pEPNztqZYrnVTaQr6-3qBU0rNrKH74TBFyrHaQs4wot65JcX4PrV0ju-aU4rn",
				"crv":     "P-384",
				"d":       "qBThb16BeoYIZu37X4nqANtrdu0Hv9nYvZ2XZJuOgpfyqP1Oq73GffZcWoDn5U8b",
				"kid":     "92d74b87-076e-4d23-a8fd-b1c86a9632a2",
				"key_ops": []string{"sign", "verify"},
				"alg":     "ES384",
			},
		},
		{
			desc: "ECDSA P-521 key",
			key: map[string]interface{}{
				"kty":     "EC",
				"x":       "AT2BsGMa6kk8F2L4TJDukVCo5mu27OcHVfVsjyuiM1ebs_31ca8H6fAyLl1Y1cc3a9_qCOjqf-6OWjeo_VsrCWU6",
				"y":       "ANls1l3Tx_JbR1tRN84_Swa2bKu55dFdkOgSFMFHZQKD2bnK2b_73fg1Fy6_bcqh7PFznBkkKWznH-kyDcPvJnHs",
				"crv":     "P-521",
				"d":       "ASLw9D88U-VKRyf0fncfBC8u-bvlb28ZiLawCGWWbn0iWjvUQt6uUO2HPN5oaaiAOFTSKBaX4isc1uWxVzbAAT4k",
				"kid":     "20bec8ad-72e8-4293-947f-faf10328e932",
				"key_ops": []string{"sign", "verify"},
				"alg":     "ES512",
			},
		},
		{
			desc: "Ed25519 key",
			key: map[string]interface{}{
				"crv":     "Ed25519",
				"d":       "jVpCLvOxatVkKe1MW9nFRn6Q8VVZPq5yziKU_Z0Yu-c",
				"x":       "YDkGdufJBQEPO6ylvd9IKfZlzvm9tOG5VCDpkJSSkiA",
				"kty":     "OKP",
				"kid":     "ec5e7a96-ea66-456c-826c-d8d6cb928c0f",
				"key_ops": []string{"sign", "verify"},
				"alg":     "EdDSA",
			},
		},
	}

	for _, c := range cases {
		ts.Run(c.desc, func() {
			bytes, err := json.Marshal(c.key)
			require.NoError(ts.T(), err)
			privKey, err := jwk.ParseKey(bytes)
			require.NoError(ts.T(), err)
			pubKey, err := privKey.PublicKey()
			require.NoError(ts.T(), err)
			ts.Config.JWT.Keys = conf.JwtKeysDecoder{privKey.KeyID(): conf.JwkInfo{
				PublicKey:  pubKey,
				PrivateKey: privKey,
			}}
			ts.Config.JWT.ValidMethods = nil
			require.NoError(ts.T(), ts.Config.ApplyDefaults())

			userClaims := &AccessTokenClaims{
				Role: "authenticated",
			}

			// get signing key and method from config
			jwk, err := conf.GetSigningJwk(&ts.Config.JWT)
			require.NoError(ts.T(), err)
			signingMethod := conf.GetSigningAlg(jwk)
			signingKey, err := ts.Config.JWT.SigningKey(context.Background())
			require.NoError(ts.T(), err)

			userJwtToken := jwt.NewWithClaims(signingMethod, userClaims)
			require.NoError(ts.T(), err)
			userJwtToken.Header["kid"] = jwk.KeyID()
			userJwt, err := userJwtToken.SignedString(signingKey)
			require.NoError(ts.T(), err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
			req.Header.Set("Authorization", "Bearer "+userJwt)
			ctx, err := ts.API.parseJWTClaims(userJwt, req)
			require.NoError(ts.T(), err)

			// check if token is stored in context
			token := getToken(ctx)
			require.Equal(ts.T(), userJwt, token.Raw)
		})
	}
}

func (ts *AuthTestSuite) TestMaybeLoadUserOrSession() {
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)

	s, err := models.NewSession(u.ID, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(s))

	require.NoError(ts.T(), ts.API.db.Load(s))

	cases := []struct {
		Desc            string
		UserJwtClaims   *AccessTokenClaims
		ExpectedError   error
		ExpectedUser    *models.User
		ExpectedSession *models.Session
	}{
		{
			Desc: "Missing Subject Claim",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: "",
				},
				Role: "authenticated",
			},
			ExpectedError: apierrors.NewForbiddenError(apierrors.ErrorCodeBadJWT, "invalid claim: missing sub claim"),
			ExpectedUser:  nil,
		},
		{
			Desc: "Valid Subject Claim",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: u.ID.String(),
				},
				Role: "authenticated",
			},
			ExpectedError: nil,
			ExpectedUser:  u,
		},
		{
			Desc: "Invalid Subject Claim",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: "invalid-subject-claim",
				},
				Role: "authenticated",
			},
			ExpectedError: apierrors.NewBadRequestError(apierrors.ErrorCodeBadJWT, "invalid claim: sub claim must be a UUID"),
			ExpectedUser:  nil,
		},
		{
			Desc: "Empty Session ID Claim",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: u.ID.String(),
				},
				Role:      "authenticated",
				SessionId: "",
			},
			ExpectedError: nil,
			ExpectedUser:  u,
		},
		{
			Desc: "Invalid Session ID Claim",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: u.ID.String(),
				},
				Role:      "authenticated",
				SessionId: uuid.Nil.String(),
			},
			ExpectedError: nil,
			ExpectedUser:  u,
		},
		{
			Desc: "Valid Session ID Claim",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: u.ID.String(),
				},
				Role:      "authenticated",
				SessionId: s.ID.String(),
			},
			ExpectedError:   nil,
			ExpectedUser:    u,
			ExpectedSession: s,
		},
		{
			Desc: "Session ID doesn't exist",
			UserJwtClaims: &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject: u.ID.String(),
				},
				Role:      "authenticated",
				SessionId: "73bf9ee0-9e8c-453b-b484-09cb93e2f341",
			},
			ExpectedError:   apierrors.NewForbiddenError(apierrors.ErrorCodeSessionNotFound, "Session from session_id claim in JWT does not exist").WithInternalError(models.SessionNotFoundError{}).WithInternalMessage("session id (73bf9ee0-9e8c-453b-b484-09cb93e2f341) doesn't exist"),
			ExpectedUser:    u,
			ExpectedSession: nil,
		},
	}

	for _, c := range cases {
		ts.Run(c.Desc, func() {
			userJwt, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c.UserJwtClaims).SignedString([]byte(ts.Config.JWT.Secret))
			require.NoError(ts.T(), err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
			req.Header.Set("Authorization", "Bearer "+userJwt)

			ctx, err := ts.API.parseJWTClaims(userJwt, req)
			require.NoError(ts.T(), err)
			ctx, err = ts.API.maybeLoadUserOrSession(ctx)
			if c.ExpectedError != nil {
				require.Equal(ts.T(), c.ExpectedError.Error(), err.Error())
			} else {
				require.Equal(ts.T(), c.ExpectedError, err)
			}
			require.Equal(ts.T(), c.ExpectedUser, getUser(ctx))
			require.Equal(ts.T(), c.ExpectedSession, getSession(ctx))
		})
	}
}

// TestRequireAuthenticationBannedUser verifies that a banned user holding a
// still-valid access token is rejected by requireAuthentication, while
// non-banned users and users whose ban has expired are allowed through.
func (ts *AuthTestSuite) TestRequireAuthenticationBannedUser() {
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)

	newAuthedRequest := func() *http.Request {
		claims := &AccessTokenClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject: u.ID.String(),
			},
			Role: "authenticated",
		}
		userJwt, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(ts.Config.JWT.Secret))
		require.NoError(ts.T(), err)

		req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
		req.Header.Set("Authorization", "Bearer "+userJwt)
		return req
	}

	ts.Run("Banned user is rejected", func() {
		require.NoError(ts.T(), u.Ban(ts.API.db, time.Hour))

		_, err := ts.API.requireAuthentication(httptest.NewRecorder(), newAuthedRequest())
		require.Error(ts.T(), err)
		require.Equal(ts.T(),
			apierrors.NewForbiddenError(apierrors.ErrorCodeUserBanned, "User is banned").Error(),
			err.Error())
	})

	ts.Run("Expired ban is allowed", func() {
		pastBan := time.Now().Add(-time.Hour)
		u.BannedUntil = &pastBan
		require.NoError(ts.T(), ts.API.db.UpdateOnly(u, "banned_until"))

		ctx, err := ts.API.requireAuthentication(httptest.NewRecorder(), newAuthedRequest())
		require.NoError(ts.T(), err)
		require.NotNil(ts.T(), getUser(ctx))
	})

	ts.Run("Non-banned user is allowed", func() {
		require.NoError(ts.T(), u.Ban(ts.API.db, 0))

		ctx, err := ts.API.requireAuthentication(httptest.NewRecorder(), newAuthedRequest())
		require.NoError(ts.T(), err)
		require.NotNil(ts.T(), getUser(ctx))
	})
}

func (ts *AuthTestSuite) TestRequireAuthenticationOAuthClientSession() {
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)

	client := &models.OAuthServerClient{
		ID:               uuid.Must(uuid.NewV4()),
		RegistrationType: "dynamic",
		ClientType:       models.OAuthServerClientTypePublic,
		RedirectURIs:     "https://example.com/callback",
		GrantTypes:       "authorization_code,refresh_token",
	}
	require.NoError(ts.T(), models.CreateOAuthServerClient(ts.API.db, client))

	newSession := func(oauthClientID *uuid.UUID) *models.Session {
		s, err := models.NewSession(u.ID, nil)
		require.NoError(ts.T(), err)
		s.OAuthClientID = oauthClientID
		require.NoError(ts.T(), ts.API.db.Create(s))
		return s
	}

	newAuthedRequest := func(s *models.Session) *http.Request {
		claims := &AccessTokenClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject: u.ID.String(),
			},
			Role:      "authenticated",
			SessionId: s.ID.String(),
		}
		userJwt, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(ts.Config.JWT.Secret))
		require.NoError(ts.T(), err)

		req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
		req.Header.Set("Authorization", "Bearer "+userJwt)
		return req
	}

	oauthSession := newSession(&client.ID)
	regularSession := newSession(nil)

	ts.Run("OAuth client token is rejected", func() {
		_, err := ts.API.requireAuthentication(httptest.NewRecorder(), newAuthedRequest(oauthSession))
		require.Error(ts.T(), err)
		httpErr, ok := err.(*HTTPError)
		require.True(ts.T(), ok)
		require.Equal(ts.T(), http.StatusForbidden, httpErr.HTTPStatus)
		require.Equal(ts.T(), apierrors.ErrorCodeNoAuthorization, httpErr.ErrorCode)
	})

	ts.Run("OAuth client token is allowed on OAuth client endpoints", func() {
		ctx, err := ts.API.requireAuthenticationAllowOAuthClient(httptest.NewRecorder(), newAuthedRequest(oauthSession))
		require.NoError(ts.T(), err)
		require.Equal(ts.T(), oauthSession.ID, getSession(ctx).ID)
	})

	ts.Run("Regular session token is allowed", func() {
		ctx, err := ts.API.requireAuthentication(httptest.NewRecorder(), newAuthedRequest(regularSession))
		require.NoError(ts.T(), err)
		require.Equal(ts.T(), regularSession.ID, getSession(ctx).ID)

		ctx, err = ts.API.requireAuthenticationAllowOAuthClient(httptest.NewRecorder(), newAuthedRequest(regularSession))
		require.NoError(ts.T(), err)
		require.Equal(ts.T(), regularSession.ID, getSession(ctx).ID)
	})
}

// TestOAuthClientTokenRouteAccess checks the router wiring: access tokens issued
// to OAuth clients must only be accepted on endpoints intended for OAuth clients.
func TestOAuthClientTokenRouteAccess(t *testing.T) {
	api, config, err := setupAPIForTestWithCallback(func(config *conf.GlobalConfiguration, _ *storage.Connection) {
		if config != nil {
			config.OAuthServer.Enabled = true
		}
	})
	require.NoError(t, err)
	defer api.db.Close()

	require.NoError(t, models.TruncateAll(api.db))

	u, err := models.NewUser("", "oauth-route@example.com", "password", config.JWT.Aud, nil)
	require.NoError(t, err)
	require.NoError(t, api.db.Create(u))

	client := &models.OAuthServerClient{
		ID:               uuid.Must(uuid.NewV4()),
		RegistrationType: "dynamic",
		ClientType:       models.OAuthServerClientTypePublic,
		RedirectURIs:     "https://example.com/callback",
		GrantTypes:       "authorization_code,refresh_token",
	}
	require.NoError(t, models.CreateOAuthServerClient(api.db, client))

	newToken := func(oauthClientID *uuid.UUID, role string) string {
		s, err := models.NewSession(u.ID, nil)
		require.NoError(t, err)
		s.OAuthClientID = oauthClientID
		require.NoError(t, api.db.Create(s))

		claims := &AccessTokenClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   u.ID.String(),
				Audience:  jwt.ClaimStrings{config.JWT.Aud},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			Role:      role,
			SessionId: s.ID.String(),
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(config.JWT.Secret))
		require.NoError(t, err)
		return token
	}

	oauthToken := newToken(&client.ID, "authenticated")
	oauthAdminToken := newToken(&client.ID, "service_role")
	regularToken := newToken(nil, "authenticated")
	regularAdminToken := newToken(nil, "service_role")

	do := func(method, path, token, body string) *httptest.ResponseRecorder {
		var reqBody io.Reader
		if body != "" {
			reqBody = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "http://localhost"+path, reqBody)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		api.handler.ServeHTTP(w, req)
		return w
	}
	get := func(path, token string) *httptest.ResponseRecorder {
		return do(http.MethodGet, path, token, "")
	}

	t.Run("OAuth client token rejected", func(t *testing.T) {
		for _, c := range []struct{ method, path, token, body string }{
			{http.MethodPut, "/user", oauthToken, `{"data":{"foo":"bar"}}`},
			{http.MethodGet, "/user/oauth/grants", oauthToken, ""},
			{http.MethodDelete, "/user/oauth/grants?client_id=" + client.ID.String(), oauthToken, ""},
			{http.MethodGet, "/user/identities/authorize?provider=google", oauthToken, ""},
			{http.MethodPost, "/logout", oauthToken, ""},
			{http.MethodGet, "/reauthenticate", oauthToken, ""},
			{http.MethodPost, "/factors", oauthToken, `{"factor_type":"totp"}`},
			{http.MethodGet, "/admin/users", oauthAdminToken, ""},
		} {
			w := do(c.method, c.path, c.token, c.body)
			require.Equal(t, http.StatusForbidden, w.Code, "%s %s: %s", c.method, c.path, w.Body.String())
			require.Contains(t, w.Body.String(), "OAuth client access tokens are not allowed", "%s %s", c.method, c.path)
		}
	})

	// GET /user is allowed for OAuth client tokens only temporarily, to avoid
	// breaking existing projects. Expect this to become a 403 once /user is
	// closed to OAuth client tokens entirely.
	t.Run("OAuth client token allowed on read-only endpoints", func(t *testing.T) {
		for _, path := range []string{"/oauth/userinfo", "/user"} {
			w := get(path, oauthToken)
			require.Equal(t, http.StatusOK, w.Code, "%s: %s", path, w.Body.String())
		}
	})

	t.Run("OAuth client token cannot modify the user", func(t *testing.T) {
		w := do(http.MethodPut, "/user", oauthToken, `{"data":{"foo":"bar"}}`)
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

		reloaded, err := models.FindUserByID(api.db, u.ID)
		require.NoError(t, err)
		require.NotContains(t, reloaded.UserMetaData, "foo")
	})

	t.Run("Regular token allowed", func(t *testing.T) {
		for _, c := range []struct{ path, token string }{
			{"/user", regularToken},
			{"/oauth/userinfo", regularToken},
			{"/admin/users", regularAdminToken},
		} {
			w := get(c.path, c.token)
			require.Equal(t, http.StatusOK, w.Code, "%s: %s", c.path, w.Body.String())
		}
	})
}

// TestOAuthClientTokenWithoutSession checks that tokens naming an OAuth client
// must reference a session, while first-party tokens without one are accepted.
func TestOAuthClientTokenWithoutSession(t *testing.T) {
	// ID tokens need an asymmetric signing key; HS256 is kept for the other tokens.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privKey, err := jwk.FromRaw(ecKey)
	require.NoError(t, err)
	require.NoError(t, privKey.Set(jwk.KeyIDKey, uuid.Must(uuid.NewV4()).String()))
	require.NoError(t, privKey.Set(jwk.AlgorithmKey, "ES256"))
	require.NoError(t, privKey.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign, jwk.KeyOpVerify}))
	pubKey, err := privKey.PublicKey()
	require.NoError(t, err)

	api, config, err := setupAPIForTestWithCallback(func(config *conf.GlobalConfiguration, _ *storage.Connection) {
		if config != nil {
			config.OAuthServer.Enabled = true
			config.JWT.Keys = conf.JwtKeysDecoder{privKey.KeyID(): conf.JwkInfo{
				PublicKey:  pubKey,
				PrivateKey: privKey,
			}}
			config.JWT.ValidMethods = nil
			require.NoError(t, config.ApplyDefaults())
			config.JWT.ValidMethods = append(config.JWT.ValidMethods, jwt.SigningMethodHS256.Name)
		}
	})
	require.NoError(t, err)
	defer api.db.Close()

	require.NoError(t, models.TruncateAll(api.db))

	newUser := func(email string) *models.User {
		u, err := models.NewUser("", email, "password", config.JWT.Aud, nil)
		require.NoError(t, err)
		require.NoError(t, api.db.Create(u))
		return u
	}

	client := &models.OAuthServerClient{
		ID:               uuid.Must(uuid.NewV4()),
		RegistrationType: "dynamic",
		ClientType:       models.OAuthServerClientTypePublic,
		RedirectURIs:     "https://example.com/callback",
		GrantTypes:       "authorization_code,refresh_token",
	}
	require.NoError(t, models.CreateOAuthServerClient(api.db, client))

	sign := func(claims jwt.Claims) string {
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(config.JWT.Secret))
		require.NoError(t, err)
		return token
	}

	do := func(method, path, token, body string) *httptest.ResponseRecorder {
		var reqBody io.Reader
		if body != "" {
			reqBody = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "http://localhost"+path, reqBody)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		api.handler.ServeHTTP(w, req)
		return w
	}

	t.Run("OAuth client token without session rejected", func(t *testing.T) {
		u := newUser("oauth-no-session@example.com")

		idToken, err := api.tokenService.GenerateIDToken(context.Background(), tokens.GenerateIDTokenParams{
			User:     u,
			ClientID: client.ID,
			Scopes:   []string{"openid"},
		})
		require.NoError(t, err)

		sessionlessOAuthToken := sign(&AccessTokenClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   u.ID.String(),
				Audience:  jwt.ClaimStrings{config.JWT.Aud},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			Role:     "authenticated",
			ClientID: client.ID.String(),
		})

		before, err := models.FindUserByID(api.db, u.ID)
		require.NoError(t, err)

		for name, token := range map[string]string{"ID token": idToken, "sessionless OAuth token": sessionlessOAuthToken} {
			for _, c := range []struct{ method, path, body string }{
				{http.MethodPut, "/user", `{"password":"new-password"}`},
				{http.MethodGet, "/user", ""},
				{http.MethodGet, "/oauth/userinfo", ""},
				{http.MethodGet, "/user/oauth/grants", ""},
				{http.MethodPost, "/factors", `{"factor_type":"totp"}`},
				{http.MethodPost, "/logout", ""},
			} {
				w := do(c.method, c.path, token, c.body)
				require.Equal(t, http.StatusForbidden, w.Code, "%s %s %s: %s", name, c.method, c.path, w.Body.String())
				require.Contains(t, w.Body.String(), "OAuth client tokens must reference a session", "%s %s %s", name, c.method, c.path)
			}
		}

		after, err := models.FindUserByID(api.db, u.ID)
		require.NoError(t, err)
		require.Equal(t, before.EncryptedPassword, after.EncryptedPassword)
	})

	t.Run("First-party token without session allowed", func(t *testing.T) {
		// Separate user: logout without a session signs out all sessions.
		u := newUser("first-party-no-session@example.com")

		token := sign(&AccessTokenClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   u.ID.String(),
				Audience:  jwt.ClaimStrings{config.JWT.Aud},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			Role: "authenticated",
		})

		w := do(http.MethodGet, "/user", token, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		w = do(http.MethodPost, "/logout", token, "")
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	})
}
