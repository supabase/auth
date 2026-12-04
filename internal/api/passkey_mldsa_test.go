package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/models"
)

// TestRegistrationOptionsPreferMLDSA tests that the ML-DSA parameter sets are offered ahead
// of the classical algorithms, which remain available as a fallback.
func (ts *PasskeyTestSuite) TestRegistrationOptionsPreferMLDSA() {
	token := ts.generateToken(ts.TestUser, &ts.TestSession.ID)
	w := ts.makeRequest(http.MethodPost, "http://localhost/passkeys/registration/options", nil, withBearerToken(token))
	ts.Require().Equal(http.StatusOK, w.Code)

	var resp PasskeyRegistrationOptionsResponse
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&resp))
	ts.Require().NotNil(resp.Options)

	algs := make([]webauthncose.COSEAlgorithmIdentifier, len(resp.Options.Parameters))
	for i, param := range resp.Options.Parameters {
		ts.Equal(protocol.PublicKeyCredentialType, param.Type)
		algs[i] = param.Algorithm
	}

	// pubKeyCredParams is ordered from most to least preferred.
	ts.Require().Greater(len(algs), 3)
	ts.Equal([]webauthncose.COSEAlgorithmIdentifier{
		webauthncose.AlgMLDSA44,
		webauthncose.AlgMLDSA65,
		webauthncose.AlgMLDSA87,
	}, algs[:3])

	classical := algs[3:]
	ts.Contains(classical, webauthncose.AlgES256)
	ts.Contains(classical, webauthncose.AlgRS256)
	ts.Contains(classical, webauthncose.AlgEdDSA)
}

// TestRegisterClassicalAuthenticatorWhenMLDSAOffered tests that an authenticator without ML-DSA
// support falls back to a classical algorithm.
func (ts *PasskeyTestSuite) TestRegisterClassicalAuthenticatorWhenMLDSAOffered() {
	authenticator := &virtualAuthenticator{
		rpID:       ts.Config.WebAuthn.RPID,
		origin:     ts.Config.WebAuthn.RPOrigins[0],
		algorithms: []webauthncose.COSEAlgorithmIdentifier{webauthncose.AlgES256},
	}
	passkey := ts.registerPasskeyWith(authenticator)

	key := ts.parseStoredPasskeyPublicKey(passkey.ID)
	ec2Key, ok := key.(webauthncose.EC2PublicKeyData)
	ts.Require().True(ok, "expected an EC2 public key, got %T", key)
	ts.Equal(int64(webauthncose.AlgES256), ec2Key.Algorithm)
}

// TestRegisterAndAuthenticateWithMLDSA tests the full registration and discoverable authentication
// flows with a credential of each ML-DSA parameter set.
func (ts *PasskeyTestSuite) TestRegisterAndAuthenticateWithMLDSA() {
	cases := []struct {
		name string
		alg  webauthncose.COSEAlgorithmIdentifier
	}{
		{name: "ML-DSA-44", alg: webauthncose.AlgMLDSA44},
		{name: "ML-DSA-65", alg: webauthncose.AlgMLDSA65},
		{name: "ML-DSA-87", alg: webauthncose.AlgMLDSA87},
	}

	for _, tc := range cases {
		ts.Run(tc.name, func() {
			// The authenticator also implements ES256, so an ML-DSA credential is only
			// created if the server prefers ML-DSA over the classical algorithms.
			authenticator := &virtualAuthenticator{
				rpID:       ts.Config.WebAuthn.RPID,
				origin:     ts.Config.WebAuthn.RPOrigins[0],
				algorithms: []webauthncose.COSEAlgorithmIdentifier{webauthncose.AlgES256, tc.alg},
			}
			passkey := ts.registerPasskeyWith(authenticator)

			// The stored credential holds an ML-DSA public key of the expected parameter set
			key := ts.parseStoredPasskeyPublicKey(passkey.ID)
			akpKey, ok := key.(webauthncose.AKPPublicKeyData)
			ts.Require().True(ok, "expected an AKP public key, got %T", key)
			ts.Equal(int64(webauthncose.AKP), akpKey.KeyType)
			ts.Equal(int64(tc.alg), akpKey.Algorithm)

			// An assertion with a tampered signature is rejected
			optionsResp := ts.passkeyAuthenticationOptions()
			assertionResp, err := authenticator.getAssertion(optionsResp.Options)
			require.NoError(ts.T(), err)

			var assertion protocol.CredentialAssertionResponse
			require.NoError(ts.T(), json.Unmarshal(assertionResp.JSON, &assertion))
			assertion.AssertionResponse.Signature[0] ^= 0xff
			tampered, err := json.Marshal(assertion)
			require.NoError(ts.T(), err)

			w := ts.makeRequest(http.MethodPost, "http://localhost/passkeys/authentication/verify", map[string]any{
				"challenge_id": optionsResp.ChallengeID,
				"credential":   json.RawMessage(tampered),
			})
			ts.Require().Equal(http.StatusBadRequest, w.Code)
			var errResp map[string]any
			require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&errResp))
			ts.Equal("webauthn_verification_failed", errResp["error_code"])

			// A valid assertion signs the user in
			optionsResp = ts.passkeyAuthenticationOptions()
			assertionResp, err = authenticator.getAssertion(optionsResp.Options)
			require.NoError(ts.T(), err)

			w = ts.makeRequest(http.MethodPost, "http://localhost/passkeys/authentication/verify", map[string]any{
				"challenge_id": optionsResp.ChallengeID,
				"credential":   json.RawMessage(assertionResp.JSON),
			})
			ts.Require().Equal(http.StatusOK, w.Code)

			var tokenResp AccessTokenResponse
			require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&tokenResp))
			ts.NotEmpty(tokenResp.Token)
			ts.NotEmpty(tokenResp.RefreshToken)
			ts.Require().NotNil(tokenResp.User)
			ts.Equal(ts.TestUser.ID, tokenResp.User.ID)
		})
	}
}

// passkeyAuthenticationOptions is a test helper that requests discoverable authentication options.
func (ts *PasskeyTestSuite) passkeyAuthenticationOptions() *PasskeyAuthenticationOptionsResponse {
	w := ts.makeRequest(http.MethodPost, "http://localhost/passkeys/authentication/options", nil)
	ts.Require().Equal(http.StatusOK, w.Code)

	var optionsResp PasskeyAuthenticationOptionsResponse
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&optionsResp))

	return &optionsResp
}

// parseStoredPasskeyPublicKey is a test helper that loads a passkey and parses its COSE public key.
func (ts *PasskeyTestSuite) parseStoredPasskeyPublicKey(id string) any {
	passkeyID, err := uuid.FromString(id)
	require.NoError(ts.T(), err)

	cred, err := models.FindWebAuthnCredentialByID(ts.API.db, passkeyID)
	require.NoError(ts.T(), err)

	key, err := webauthncose.ParsePublicKey(cred.PublicKey)
	require.NoError(ts.T(), err)

	return key
}
