package v0hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/hooks/hookshttp"
	"github.com/supabase/auth/internal/hooks/hookspgfunc"
	"github.com/supabase/auth/internal/observability"
	"github.com/supabase/auth/internal/storage"
)

type Manager struct {
	config *conf.GlobalConfiguration
	http   *hookshttp.Dispatcher
	pgfunc *hookspgfunc.Dispatcher
}

func NewManager(
	config *conf.GlobalConfiguration,
	httpDr *hookshttp.Dispatcher,
	pgfuncDr *hookspgfunc.Dispatcher,
) *Manager {
	return &Manager{
		config: config,
		http:   httpDr,
		pgfunc: pgfuncDr,
	}
}

func (o *Manager) Enabled(name Name) bool {
	if cfg, ok := configByName(&o.config.Hook, name); ok {
		return cfg.Enabled
	}
	return false
}

func configByName(
	cfg *conf.HookConfiguration,
	name Name,
) (*conf.ExtensibilityPointConfiguration, bool) {
	switch name {
	case SendSMS:
		return &cfg.SendSMS, true
	case SendEmail:
		return &cfg.SendEmail, true
	case CustomizeAccessToken:
		return &cfg.CustomAccessToken, true
	case MFAVerification:
		return &cfg.MFAVerificationAttempt, true
	case PasswordVerification:
		return &cfg.PasswordVerificationAttempt, true
	case BeforeUserCreated:
		return &cfg.BeforeUserCreated, true
	case AfterUserCreated:
		return &cfg.AfterUserCreated, true
	default:
		return nil, false
	}
}

func (o *Manager) InvokeHook(
	conn *storage.Connection,
	r *http.Request,
	input, output any,
) error {
	return o.invokeHook(conn, r, input, output)
}

// invokeHook invokes the hook code. conn can be nil, in which case a new
// transaction is opened. If calling invokeHook within a transaction, always
// pass the current transaction, as pool-exhaustion deadlocks are very easy to
// trigger.
func (o *Manager) invokeHook(
	conn *storage.Connection,
	r *http.Request,
	input, output any,
) error {
	switch input.(type) {
	default:
		return apierrors.NewInternalServerError(
			"Unknown hook type %T.", input)

	case *SendSMSInput:
		if _, ok := output.(*SendSMSOutput); !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.SendSMSOutput")
		}
		return o.dispatch(
			r.Context(), SendSMS, &o.config.Hook.SendSMS, conn, input, output)

	case *SendEmailInput:
		if _, ok := output.(*SendEmailOutput); !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.SendEmailOutput")
		}
		return o.dispatch(
			r.Context(), SendEmail, &o.config.Hook.SendEmail, conn, input, output)

	case *MFAVerificationAttemptInput:
		if _, ok := output.(*MFAVerificationAttemptOutput); !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.MFAVerificationAttemptOutput")
		}
		return o.dispatch(
			r.Context(), MFAVerification, &o.config.Hook.MFAVerificationAttempt, conn, input, output)

	case *PasswordVerificationAttemptInput:
		if _, ok := output.(*PasswordVerificationAttemptOutput); !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.PasswordVerificationAttemptOutput")
		}
		return o.dispatch(
			r.Context(), PasswordVerification, &o.config.Hook.PasswordVerificationAttempt, conn, input, output)

	case *CustomAccessTokenInput:
		out, ok := output.(*CustomAccessTokenOutput)
		if !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.CustomAccessTokenOutput")
		}
		return o.dispatchChain(
			r.Context(), &o.config.Hook.CustomAccessToken, conn, input, out)

	case *BeforeUserCreatedInput:
		if _, ok := output.(*BeforeUserCreatedOutput); !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.BeforeUserCreatedOutput")
		}
		return o.dispatch(
			r.Context(), BeforeUserCreated, &o.config.Hook.BeforeUserCreated, conn, input, output)

	case *AfterUserCreatedInput:
		_, ok := output.(*AfterUserCreatedOutput)
		if !ok {
			return apierrors.NewInternalServerError(
				"output should be *hooks.AfterUserCreatedOutput")
		}
		return o.dispatch(
			r.Context(), AfterUserCreated, &o.config.Hook.AfterUserCreated, conn, input, output)
	}
}

// dispatchChain runs each hook of a custom access token chain in order. Each
// hook receives the input with its claims replaced by the claims the previous
// hook returned. The first hook that fails stops the chain and its error is
// returned. With a single URI it behaves exactly like dispatch.
func (o *Manager) dispatchChain(
	ctx context.Context,
	hookConfig *conf.ExtensibilityPointConfiguration,
	conn *storage.Connection,
	input any,
	output *CustomAccessTokenOutput,
) error {
	points, err := hookConfig.Points()
	if err != nil {
		return apierrors.NewInternalServerError(
			"Invalid hook configuration.").WithInternalError(err)
	}
	if len(points) == 1 {
		return o.dispatch(ctx, CustomizeAccessToken, &points[0], conn, input, output)
	}

	// Later hooks get the original input as a JSON object so that every
	// field other than the claims is passed on unchanged.
	data, err := json.Marshal(input)
	if err != nil {
		return apierrors.NewInternalServerError(
			"Error marshaling JSON input.").WithInternalError(err)
	}
	var next map[string]any
	if err := json.Unmarshal(data, &next); err != nil {
		return apierrors.NewInternalServerError(
			"Error unmarshaling JSON input.").WithInternalError(err)
	}

	for i := range points {
		var hookInput any = input
		if i > 0 {
			next["claims"] = output.Claims
			hookInput = next
			// A hook that returns null must not pass the previous
			// claims through, as with a single hook.
			output.Claims = nil
		}
		if err := o.dispatch(ctx, CustomizeAccessToken, &points[i], conn, hookInput, output); err != nil {
			return err
		}
	}
	return nil
}

func (o *Manager) dispatch(
	ctx context.Context,
	name Name,
	hookConfig *conf.ExtensibilityPointConfiguration,
	conn *storage.Connection,
	input, output any,
) error {
	logEntry := observability.GetLogEntryFromContext(ctx)
	hookStart := time.Now()

	var err error
	switch {
	case strings.HasPrefix(hookConfig.URI, "http:") ||
		strings.HasPrefix(hookConfig.URI, "https:"):
		err = o.http.Dispatch(ctx, hookConfig, input, output)

	case strings.HasPrefix(hookConfig.URI, "pg-functions:"):
		err = o.pgfunc.Dispatch(ctx, hookConfig, conn, input, output)

	default:
		return fmt.Errorf(
			"unsupported protocol: %q only postgres hooks and HTTPS functions"+
				" are supported at the moment", hookConfig.URI)
	}

	duration := time.Since(hookStart)

	if err != nil {
		logEntry.Entry.WithFields(logrus.Fields{
			"action":    "run_hook",
			"hook":      hookConfig.URI,
			"hook_name": name,
			"success":   false,
			"duration":  duration.Microseconds(),
		}).WithError(err).Warn("Hook errored out")

		e := new(apierrors.HTTPError)
		if errors.As(err, &e) {
			return e
		}
		return apierrors.NewInternalServerError(
			"Error running hook: %s", name).WithInternalError(err)
	}

	logEntry.Entry.WithFields(logrus.Fields{
		"action":    "run_hook",
		"hook":      hookConfig.URI,
		"hook_name": name,
		"success":   true,
		"duration":  duration.Microseconds(),
	}).WithError(err).Info("Hook ran successfully")

	return nil
}
