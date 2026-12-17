package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// virtualAuthenticator simulates a WebAuthn authenticator for testing.
// It generates real key pairs and constructs valid attestation and
// assertion responses that pass go-webauthn library verification.
type virtualAuthenticator struct {
	rpID   string
	origin string
	// algorithms lists the COSE algorithms the authenticator implements.
	algorithms []webauthncose.COSEAlgorithmIdentifier
	// stored credentials from createCredential calls, keyed by base64url credential ID
	credentials map[string]*storedCredential
}

// storedCredential holds the private key and metadata for a created credential.
type storedCredential struct {
	credentialID []byte
	key          virtualKey
	userHandle   []byte // the user's WebAuthnID (UUID bytes)
}

// virtualKey is a credential key pair held by the virtual authenticator.
type virtualKey interface {
	// cosePublicKey returns the public key in COSE_Key format (CBOR).
	cosePublicKey() ([]byte, error)
	// sign signs the message the way the key's COSE algorithm specifies.
	sign(message []byte) ([]byte, error)
}

// newVirtualKey generates a key pair for the given COSE algorithm.
func newVirtualKey(alg webauthncose.COSEAlgorithmIdentifier) (virtualKey, error) {
	switch alg {
	case webauthncose.AlgES256:
		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &es256Key{privKey: privKey}, nil
	case webauthncose.AlgMLDSA44:
		return newMLDSAKey(alg, mldsa.MLDSA44())
	case webauthncose.AlgMLDSA65:
		return newMLDSAKey(alg, mldsa.MLDSA65())
	case webauthncose.AlgMLDSA87:
		return newMLDSAKey(alg, mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("virtual authenticator does not implement COSE algorithm %d", alg)
	}
}

// es256Key is an ECDSA P-256 credential key.
type es256Key struct {
	privKey *ecdsa.PrivateKey
}

func (k *es256Key) cosePublicKey() ([]byte, error) {
	ecdhKey, err := k.privKey.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	// Bytes() returns the uncompressed point: 0x04 || x (32 bytes) || y (32 bytes)
	uncompressed := ecdhKey.Bytes()
	x := uncompressed[1:33]
	y := uncompressed[33:65]

	// COSE_Key with integer keys:
	//   1 (kty): 2 (EC2)
	//   3 (alg): -7 (ES256)
	//  -1 (crv): 1 (P-256)
	//  -2 (x):   x coordinate
	//  -3 (y):   y coordinate
	return cbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: x,
		-3: y,
	})
}

func (k *es256Key) sign(message []byte) ([]byte, error) {
	hash := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, k.privKey, hash[:])
}

// mldsaKey is an ML-DSA (FIPS 204) credential key.
type mldsaKey struct {
	alg     webauthncose.COSEAlgorithmIdentifier
	privKey *mldsa.PrivateKey
}

func newMLDSAKey(alg webauthncose.COSEAlgorithmIdentifier, params mldsa.Parameters) (*mldsaKey, error) {
	privKey, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	return &mldsaKey{alg: alg, privKey: privKey}, nil
}

func (k *mldsaKey) cosePublicKey() ([]byte, error) {
	// COSE_Key with integer keys (RFC 9964):
	//   1 (kty): 7 (AKP)
	//   3 (alg): -48 (ML-DSA-44), -49 (ML-DSA-65) or -50 (ML-DSA-87)
	//  -1 (pub): public key, encoded per FIPS 204
	return cbor.Marshal(map[int]any{
		1:  7,
		3:  int(k.alg),
		-1: k.privKey.PublicKey().Bytes(),
	})
}

func (k *mldsaKey) sign(message []byte) ([]byte, error) {
	// Pure ML-DSA with an empty context: the message is signed as is, with no pre-hash.
	return k.privKey.Sign(nil, message, &mldsa.Options{})
}

// virtualCredentialResponse is the result of creating a credential with the virtual authenticator.
type virtualCredentialResponse struct {
	// JSON is the raw JSON of the CredentialCreationResponse, ready to be sent as credential.
	JSON json.RawMessage
}

// virtualAssertionResponse is the result of getting an assertion with the virtual authenticator.
type virtualAssertionResponse struct {
	// JSON is the raw JSON of the CredentialAssertionResponse, ready to be sent as credential.
	JSON json.RawMessage
}

// selectAlgorithm returns the first algorithm in the relying party's
// pubKeyCredParams, which is ordered by preference, that the authenticator implements.
func (va *virtualAuthenticator) selectAlgorithm(params []protocol.CredentialParameter) (webauthncose.COSEAlgorithmIdentifier, error) {
	implemented := va.algorithms
	if len(implemented) == 0 {
		implemented = []webauthncose.COSEAlgorithmIdentifier{webauthncose.AlgES256}
	}

	for _, param := range params {
		if param.Type == protocol.PublicKeyCredentialType && slices.Contains(implemented, param.Algorithm) {
			return param.Algorithm, nil
		}
	}

	return 0, fmt.Errorf("no algorithm in pubKeyCredParams is implemented by the authenticator")
}

// createCredential builds a valid WebAuthn CredentialCreationResponse for the given
// registration options. It generates a fresh key pair for the most preferred algorithm
// the authenticator implements and uses "none" attestation.
func (va *virtualAuthenticator) createCredential(options *protocol.PublicKeyCredentialCreationOptions) (*virtualCredentialResponse, error) {
	challenge := options.Challenge

	alg, err := va.selectAlgorithm(options.Parameters)
	if err != nil {
		return nil, err
	}

	key, err := newVirtualKey(alg)
	if err != nil {
		return nil, err
	}

	credentialID := make([]byte, 32)
	if _, err := rand.Read(credentialID); err != nil {
		return nil, err
	}

	clientDataJSON, err := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    va.origin,
	})
	if err != nil {
		return nil, err
	}

	authData, err := va.buildAuthData(credentialID, key)
	if err != nil {
		return nil, err
	}

	attestationObject, err := va.buildAttestationObject(authData)
	if err != nil {
		return nil, err
	}

	resp := protocol.CredentialCreationResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{
			Credential: protocol.Credential{
				ID:   base64.RawURLEncoding.EncodeToString(credentialID),
				Type: "public-key",
			},
			RawID: credentialID,
		},
		AttestationResponse: protocol.AuthenticatorAttestationResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{
				ClientDataJSON: clientDataJSON,
			},
			AttestationObject: attestationObject,
			Transports:        []string{"internal"},
		},
	}

	respJSON, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}

	// Store the credential for later assertion
	if va.credentials == nil {
		va.credentials = make(map[string]*storedCredential)
	}
	// Extract user handle from options.
	// After JSON round-tripping, User.ID may be a string (base64url encoded)
	// or URLEncodedBase64/[]byte if used directly from the library.
	var userHandle []byte
	switch v := options.User.ID.(type) {
	case protocol.URLEncodedBase64:
		userHandle = []byte(v)
	case []byte:
		userHandle = v
	case string:
		decoded, decErr := base64.RawURLEncoding.DecodeString(v)
		if decErr == nil {
			userHandle = decoded
		}
	}
	va.credentials[base64.RawURLEncoding.EncodeToString(credentialID)] = &storedCredential{
		credentialID: credentialID,
		key:          key,
		userHandle:   userHandle,
	}

	return &virtualCredentialResponse{JSON: respJSON}, nil
}

// getAssertion builds a valid WebAuthn CredentialAssertionResponse for the given
// authentication options. It picks the first stored credential (discoverable flow) and signs
// the authenticator data + client data hash.
func (va *virtualAuthenticator) getAssertion(options *protocol.PublicKeyCredentialRequestOptions) (*virtualAssertionResponse, error) {
	if len(va.credentials) == 0 {
		return nil, fmt.Errorf("no stored credentials")
	}

	// Pick the first stored credential (discoverable: authenticator chooses)
	var cred *storedCredential
	for _, c := range va.credentials {
		cred = c
		break
	}

	challenge := options.Challenge

	clientDataJSON, err := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    va.origin,
	})
	if err != nil {
		return nil, err
	}

	// Build authenticator data for assertion (no attested credential data)
	rpIDHash := sha256.Sum256([]byte(va.rpID))
	// flags: UP (bit 0) | UV (bit 2) = 0x05
	flags := byte(0x05)
	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags)
	authData = append(authData, 0, 0, 0, 1) // signCount = 1

	// Sign: authData || SHA-256(clientDataJSON)
	clientDataHash := sha256.Sum256(clientDataJSON)
	signData := slices.Concat(authData, clientDataHash[:])
	sig, err := cred.key.sign(signData)
	if err != nil {
		return nil, err
	}

	credIDBase64 := base64.RawURLEncoding.EncodeToString(cred.credentialID)
	resp := protocol.CredentialAssertionResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{
			Credential: protocol.Credential{
				ID:   credIDBase64,
				Type: "public-key",
			},
			RawID: cred.credentialID,
		},
		AssertionResponse: protocol.AuthenticatorAssertionResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{
				ClientDataJSON: clientDataJSON,
			},
			AuthenticatorData: authData,
			Signature:         sig,
			UserHandle:        cred.userHandle,
		},
	}

	respJSON, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}

	return &virtualAssertionResponse{JSON: respJSON}, nil
}

// buildAuthData constructs the raw authenticator data bytes.
// Layout: rpIdHash (32) || flags (1) || signCount (4) || attestedCredentialData
func (va *virtualAuthenticator) buildAuthData(credentialID []byte, key virtualKey) ([]byte, error) {
	rpIDHash := sha256.Sum256([]byte(va.rpID))

	// flags: UP (bit 0) | AT (bit 6) = 0x41
	flags := byte(0x41)

	coseKey, err := key.cosePublicKey()
	if err != nil {
		return nil, err
	}

	// attestedCredentialData: aaguid (16) || credIdLen (2) || credId || coseKey
	aaguid := make([]byte, 16) // all zeros
	credIDLen := make([]byte, 2)
	binary.BigEndian.PutUint16(credIDLen, uint16(len(credentialID))) //#nosec G115 — we control the length and ensure it's within bounds

	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags)
	authData = append(authData, 0, 0, 0, 0) // signCount = 0
	authData = append(authData, aaguid...)
	authData = append(authData, credIDLen...)
	authData = append(authData, credentialID...)
	authData = append(authData, coseKey...)

	return authData, nil
}

// buildAttestationObject builds a CBOR-encoded attestation object with "none" format.
func (va *virtualAuthenticator) buildAttestationObject(authData []byte) ([]byte, error) {
	attObj := map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	}
	return cbor.Marshal(attObj)
}
