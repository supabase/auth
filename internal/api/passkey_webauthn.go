package api

import (
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/sirupsen/logrus"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
)

// logCrossOriginWebAuthnCeremony logs a verified WebAuthn ceremony that was called from an
// iframe on a different origin from the top page.
//
// TODO(fm): remove once go-webauthn is upgraded to v0.18, which rejects these ceremonies.
func logCrossOriginWebAuthnCeremony(log logrus.FieldLogger, ceremony string, clientData protocol.CollectedClientData) {
	// go-webauthn v0.18 also rejects a topOrigin that is sent without crossOrigin.
	if !clientData.CrossOrigin && clientData.TopOrigin == "" {
		return
	}

	log.WithFields(logrus.Fields{
		"webauthn_ceremony":     ceremony,
		"webauthn_origin":       clientData.Origin,
		"webauthn_top_origin":   clientData.TopOrigin,
		"webauthn_cross_origin": clientData.CrossOrigin,
	}).Warn("WebAuthn ceremony from a cross-origin iframe was accepted, a future release will reject it")
}

// requirePasskeyManagementAAL enforces an AAL2 session for passkey credential
// management (registration and deletion) when the user has a verified MFA
// factor.
//
// When the user has no verified factor the check is skipped: their maximum
// assurance level is AAL1, so requiring AAL2 could never be satisfied. The
// check fails closed, treating a missing session as not meeting AAL2.
func requirePasskeyManagementAAL(user *models.User, session *models.Session) error {
	if user.HasMFAEnabled() && (session == nil || !session.IsAAL2()) {
		return apierrors.NewForbiddenError(apierrors.ErrorCodeInsufficientAAL, "AAL2 session is required to manage passkeys when MFA is enabled")
	}
	return nil
}

// getPasskeyWebAuthn creates a *webauthn.WebAuthn instance from the shared server-side WebAuthn configuration.
func (a *API) getPasskeyWebAuthn() (*webauthn.WebAuthn, error) {
	rpConfig := a.config.WebAuthn

	return webauthn.New(&webauthn.Config{
		RPDisplayName:         rpConfig.RPDisplayName,
		RPID:                  rpConfig.RPID,
		RPOrigins:             rpConfig.RPOrigins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// required to support discoverable credentials
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
		// No extensions are requested, so any extension output a client returns is unsolicited.
		// NOTE(fm): this was the library's previous default.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
}

// passkeyCredentialParameters returns the public key algorithms offered when
// registering a passkey, most preferred first.
func passkeyCredentialParameters() []protocol.CredentialParameter {
	classical := webauthn.CredentialParametersDefault()

	params := make([]protocol.CredentialParameter, 0, 3+len(classical))
	for _, alg := range []webauthncose.COSEAlgorithmIdentifier{
		webauthncose.AlgMLDSA44,
		webauthncose.AlgMLDSA65,
		webauthncose.AlgMLDSA87,
	} {
		params = append(params, protocol.CredentialParameter{
			Type:      protocol.PublicKeyCredentialType,
			Algorithm: alg,
		})
	}

	return append(params, classical...)
}

// TODO(fm): webAuthnUser is a thin adapter that wraps a *models.User and returns passkey
// credentials (from the webauthn_credentials table) instead of MFA factor
// credentials. This is necessary because the existing User.WebAuthnCredentials()
// method returns MFA WebAuthn factor credentials until they are consolidated.
type webAuthnUser struct {
	user        *models.User
	credentials []webauthn.Credential
}

func newWebAuthnUser(user *models.User, passkeyCredentials []*models.WebAuthnCredential) *webAuthnUser {
	credentials := make([]webauthn.Credential, len(passkeyCredentials))

	for i, pc := range passkeyCredentials {
		credentials[i] = pc.ToWebAuthnCredential()
	}

	return &webAuthnUser{
		user:        user,
		credentials: credentials,
	}
}

func (u *webAuthnUser) WebAuthnID() []byte {
	return u.user.WebAuthnID()
}

func (u *webAuthnUser) WebAuthnName() string {
	if email := u.user.GetEmail(); email != "" {
		return email
	}

	return u.user.GetPhone()
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	if meta := u.user.UserMetaData; meta != nil {
		if name, ok := meta["name"].(string); ok && name != "" {
			return name
		}
	}

	return u.WebAuthnName()
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}
