package hookspgfunc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/hooks/hookserrors"
	"github.com/supabase/auth/internal/observability"
	"github.com/supabase/auth/internal/storage"
)

const (
	defaultTimeout = time.Second * 2
)

type Dispatcher struct {
	db            *storage.Connection
	hookTimeoutMS int
}

type Option interface {
	apply(*Dispatcher)
}

type optionFunc func(*Dispatcher)

func (f optionFunc) apply(o *Dispatcher) { f(o) }

func WithTimeout(d time.Duration) Option {
	return optionFunc(func(o *Dispatcher) {
		o.hookTimeoutMS = int(d / 1000000)
	})
}

func New(db *storage.Connection, opts ...Option) *Dispatcher {
	dr := &Dispatcher{
		db:            db,
		hookTimeoutMS: int(defaultTimeout / 1000000),
	}
	for _, o := range opts {
		o.apply(dr)
	}
	return dr
}

func (o *Dispatcher) Dispatch(
	ctx context.Context,
	cfg *conf.ExtensibilityPointConfiguration,
	tx *storage.Connection,
	req, res any,
) error {
	data, err := o.runPostgresHook(ctx, *cfg, tx, req)
	if err != nil {
		return err
	}
	if data != nil {
		if err := json.Unmarshal(data, res); err != nil {
			e := new(apierrors.HTTPError)
			if errors.As(err, &e) {
				return e
			}
			return apierrors.NewInternalServerError(
				"Error unmarshaling JSON output.").WithInternalError(err)
		}
	}
	return nil
}

func (o *Dispatcher) runPostgresHook(
	ctx context.Context,
	hookConfig conf.ExtensibilityPointConfiguration,
	tx *storage.Connection,
	input any,
) ([]byte, error) {
	// `set local` only takes effect inside a transaction block. Reuse the
	// caller's transaction when there is one (opening a second one can exhaust
	// the pool), otherwise open one: callers may pass a connection that is not
	// in a transaction (tx.TX == nil), and Transaction handles both cases.
	conn := tx
	if conn == nil {
		conn = o.db.WithContext(ctx)
	}
	inCallerTx := conn.TX != nil

	request, err := json.Marshal(input)
	if err != nil {
		return nil, apierrors.NewInternalServerError(
			"Error marshaling JSON input.").WithInternalError(err)
	}

	var response []byte
	invokeHookFunc := func(tx *storage.Connection) error {
		// We rely on Postgres timeouts to ensure the function doesn't overrun
		q1 := fmt.Sprintf("set local statement_timeout TO '%d';", o.hookTimeoutMS)
		if terr := tx.RawQuery(q1).Exec(); terr != nil {
			return terr
		}

		q2 := fmt.Sprintf("select %s(?);", hookConfig.HookName)
		// Client-side timing: without a TX this includes pool wait, unlike statement_timeout.
		start := time.Now()
		if terr := tx.RawQuery(q2, request).First(&response); terr != nil {
			return terr
		}
		o.warnIfOverTimeout(ctx, tx, hookConfig, time.Since(start))

		// commit ends `set local`, so only reset it in the caller's transaction
		if !inCallerTx {
			return nil
		}
		const q3 = "set local statement_timeout TO default;"
		if terr := tx.RawQuery(q3).Exec(); terr != nil {
			return terr
		}
		return nil
	}
	if err := conn.Transaction(invokeHookFunc); err != nil {
		return nil, err
	}
	if err := hookserrors.Check(response); err != nil {
		return nil, err
	}
	return response, nil
}

// warnIfOverTimeout logs hook runs that succeeded only because statement_timeout
// was not enforced (non-transactional connections). See PR #2853.
//
// TODO: remove once hook timeouts are enforced on all connections (PR #2853).
func (o *Dispatcher) warnIfOverTimeout(
	ctx context.Context,
	tx *storage.Connection,
	hookConfig conf.ExtensibilityPointConfiguration,
	duration time.Duration,
) {
	// Transactional runs already enforce statement_timeout.
	if tx.TX != nil {
		return
	}
	timeout := time.Duration(o.hookTimeoutMS) * time.Millisecond
	if duration <= timeout {
		return
	}
	observability.GetLogEntryFromContext(ctx).Entry.WithFields(logrus.Fields{
		"component":   "auth_hook",
		"hook":        hookConfig.URI,
		"duration_ms": duration.Milliseconds(),
		"timeout_ms":  o.hookTimeoutMS,
	}).Warnf("Postgres hook exceeded its %s timeout; in a future release this hook run will fail (see https://github.com/orgs/supabase/discussions/55352)", timeout)
}
