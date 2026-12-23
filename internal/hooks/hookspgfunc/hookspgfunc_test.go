package hookspgfunc

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/e2e"
	"github.com/supabase/auth/internal/storage"
)

type M = map[string]any

func TestDispatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	globalCfg := e2e.Must(e2e.Config())
	db := e2e.Must(e2e.Conn(globalCfg))

	type testCase struct {
		ctx     context.Context
		desc    string
		tx      *storage.Connection
		dr      *Dispatcher
		cfg     conf.ExtensibilityPointConfiguration
		sql     string
		req     any
		exp     any
		err     error
		errStr  string
		errCode string
		// apiCode is the expected error code of an *apierrors.HTTPError
		// that wraps the Postgres error.
		apiCode apierrors.ErrorCode
	}

	cases := []testCase{

		{
			desc: "pass - returns json",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_return_input`,
				HookName: `"auth"."v0pgfunc_test_return_input"`,
			},
			req: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			exp: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			sql: `
				create or replace function v0pgfunc_test_return_input(input jsonb)
				returns json as $$
				begin
					return input;
				end; $$ language plpgsql;`,
		},

		{
			desc: "pass - returns json with conn for tx",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_return_input`,
				HookName: `"auth"."v0pgfunc_test_return_input"`,
			},
			tx:  db,
			req: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			exp: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			sql: `
				create or replace function v0pgfunc_test_return_input(input jsonb)
				returns json as $$
				begin
					return input;
				end; $$ language plpgsql;`,
		},

		{
			desc: "pass - small sleep of 50ms within timeout (100ms)",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_sleep_timeout`,
				HookName: `"auth"."v0pgfunc_test_sleep_timeout"`,
			},
			dr: New(
				db,
				WithTimeout(time.Millisecond*100),
			),
			req: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			exp: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			sql: `
				create or replace function v0pgfunc_test_sleep_timeout(input jsonb)
				returns json as $$
				begin
					PERFORM pg_sleep(0.05);
					return input;
				end; $$ language plpgsql;`,
		},

		{
			desc: "fail - small sleep of 50ms within timeout (40ms)",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_sleep_timeout`,
				HookName: `"auth"."v0pgfunc_test_sleep_timeout"`,
			},
			dr: New(
				db,
				WithTimeout(time.Millisecond*40),
			),
			req: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			exp: M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}},
			sql: `
				create or replace function v0pgfunc_test_sleep_timeout(input jsonb)
				returns json as $$
				begin
					PERFORM pg_sleep(0.05);
					return input;
				end; $$ language plpgsql;`,
			errStr:  `Failed to run hook within maximum time of 40 milliseconds`,
			errCode: pgerrcode.QueryCanceled,
			apiCode: apierrors.ErrorCodeHookTimeout,
		},

		{
			desc: "fail - func does not exist",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_NOT_EXIST`,
				HookName: `"auth"."v0pgfunc_test_NOT_EXIST"`,
			},
			req:     M{"user": M{"ID": uuid.Must(uuid.NewV4())}},
			errStr:  "auth.v0pgfunc_test_NOT_EXIST(unknown) does not exist",
			errCode: pgerrcode.UndefinedFunction,
		},

		{
			desc: "fail - func does not exist with tx",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_NOT_EXIST`,
				HookName: `"auth"."v0pgfunc_test_NOT_EXIST"`,
			},
			tx:      db,
			req:     M{"user": M{"ID": uuid.Must(uuid.NewV4())}},
			errStr:  "auth.v0pgfunc_test_NOT_EXIST(unknown) does not exist",
			errCode: pgerrcode.UndefinedFunction,
		},

		{
			desc: "fail - timeout is invalid",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_return_input`,
				HookName: `"auth"."v0pgfunc_test_return_input"`,
			},
			dr: New(
				db,
				WithTimeout(-time.Millisecond),
			),
			req:     M{"user": M{"ID": uuid.Must(uuid.NewV4())}},
			errStr:  "ERROR: -1 ms is outside the valid range for parameter",
			errCode: pgerrcode.InvalidParameterValue,
		},

		{
			desc: "fail - func is malformed",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_malformed`,
				HookName: `"auth". malform!#(%!*&!())`,
			},
			dr: New(
				db,
				WithTimeout(time.Millisecond*100),
			),
			req:     M{"user": M{"ID": uuid.Must(uuid.NewV4())}},
			errStr:  "syntax error",
			errCode: pgerrcode.SyntaxError,
		},

		{
			desc:   "fail - unable to marshal",
			req:    make(chan int),
			errStr: "500: Error marshaling JSON input.",
		},

		{
			desc: "fail - unable to unmarshal",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_return_input`,
				HookName: `"auth"."v0pgfunc_test_return_input"`,
			},
			req: 12345,
			sql: `
				create or replace function v0pgfunc_test_return_input(input jsonb)
				returns json as $$
				begin
					return input;
				end; $$ language plpgsql;`,
			errStr: "500: Error unmarshaling JSON output.",
		},

		{
			desc: "fail - returned error",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_return_input`,
				HookName: `"auth"."v0pgfunc_test_return_input"`,
			},
			req: M{"error": M{"message": "failed"}},
			sql: `
				create or replace function v0pgfunc_test_return_input(input jsonb)
				returns json as $$
				begin
					return input;
				end; $$ language plpgsql;`,
			errStr: "500: failed",
		},

		{
			desc: "fail - returned error with status",
			cfg: conf.ExtensibilityPointConfiguration{
				URI:      `pg-functions://postgres/auth/v0pgfunc_test_return_input`,
				HookName: `"auth"."v0pgfunc_test_return_input"`,
			},
			req: M{"error": M{"message": "failed", "http_code": 403}},
			sql: `
				create or replace function v0pgfunc_test_return_input(input jsonb)
				returns json as $$
				begin
					return input;
				end; $$ language plpgsql;`,
			errStr: "403: failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			testCtx := tc.ctx
			if testCtx == nil {
				testCtx = ctx
			}

			dr := tc.dr
			if dr == nil {
				dr = New(
					db,
					WithTimeout(time.Second*2),
				)
			}

			sql := tc.sql
			if sql != "" {
				err := db.RawQuery(sql).Exec()
				require.NoError(t, err)
			}

			tx := tc.tx
			cfg := tc.cfg
			res := M{}
			err := dr.Dispatch(testCtx, &cfg, tx, tc.req, &res)
			if tc.err != nil {
				require.Error(t, err)
				require.Equal(t, tc.err, err)
				return
			}
			if tc.errStr != "" || tc.errCode != "" {
				require.Error(t, err)
				if tc.errStr != "" {
					require.Contains(t, err.Error(), tc.errStr)
				}
				if tc.apiCode != "" {
					var httpErr *apierrors.HTTPError
					require.True(t, errors.As(err, &httpErr),
						"expected an *apierrors.HTTPError, got %T: %v", err, err)
					require.Equal(t, http.StatusUnprocessableEntity, httpErr.HTTPStatus)
					require.Equal(t, string(tc.apiCode), httpErr.ErrorCode)
					err = httpErr.InternalError
				}
				if tc.errCode != "" {
					var pgErr *pgconn.PgError
					require.True(t, errors.As(err, &pgErr),
						"expected a *pgconn.PgError, got %T: %v", err, err)
					require.Equal(t, tc.errCode, pgErr.Code)
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.exp, res)
		})
	}
}

func TestDispatchWarnsWhenHookExceedsTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	globalCfg := e2e.Must(e2e.Config())
	db := e2e.Must(e2e.Conn(globalCfg))

	t.Run("slow hook on non-transactional conn logs warning", func(t *testing.T) {
		hook := logrustest.NewGlobal()
		defer hook.Reset()

		err := db.RawQuery(`
			create or replace function v0pgfunc_test_slow_warn(input jsonb)
			returns json as $$
			begin
				PERFORM pg_sleep(0.2);
				return input;
			end; $$ language plpgsql;`).Exec()
		require.NoError(t, err)

		dr := New(db, WithTimeout(time.Millisecond*50))
		cfg := conf.ExtensibilityPointConfiguration{
			URI:      `pg-functions://postgres/auth/v0pgfunc_test_slow_warn`,
			HookName: `"auth"."v0pgfunc_test_slow_warn"`,
		}
		req := M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}}
		res := M{}

		// db has TX == nil, so `set local statement_timeout` is not enforced
		err = dr.Dispatch(ctx, &cfg, db, req, &res)
		require.NoError(t, err)
		require.Equal(t, req, res)

		var warnings []*logrus.Entry
		for _, e := range hook.AllEntries() {
			if e.Level == logrus.WarnLevel {
				warnings = append(warnings, e)
			}
		}
		require.Len(t, warnings, 1)
		w := warnings[0]
		require.Equal(t,
			"Postgres hook exceeded its 50ms timeout; in a future release this hook run will fail (see https://github.com/orgs/supabase/discussions/55352)",
			w.Message)
		require.Equal(t, `pg-functions://postgres/auth/v0pgfunc_test_slow_warn`, w.Data["hook"])
		require.Equal(t, 50, w.Data["timeout_ms"])
		require.GreaterOrEqual(t, w.Data["duration_ms"], int64(200))
	})

	t.Run("fast hook logs no warning", func(t *testing.T) {
		hook := logrustest.NewGlobal()
		defer hook.Reset()

		err := db.RawQuery(`
			create or replace function v0pgfunc_test_fast_no_warn(input jsonb)
			returns json as $$
			begin
				return input;
			end; $$ language plpgsql;`).Exec()
		require.NoError(t, err)

		dr := New(db, WithTimeout(time.Second*2))
		cfg := conf.ExtensibilityPointConfiguration{
			URI:      `pg-functions://postgres/auth/v0pgfunc_test_fast_no_warn`,
			HookName: `"auth"."v0pgfunc_test_fast_no_warn"`,
		}
		req := M{"user": M{"ID": "16e3c032-a7ea-4388-b880-756c0d02202c"}}
		res := M{}

		err = dr.Dispatch(ctx, &cfg, db, req, &res)
		require.NoError(t, err)
		require.Equal(t, req, res)

		for _, e := range hook.AllEntries() {
			require.NotEqual(t, logrus.WarnLevel, e.Level, "unexpected warning: %s", e.Message)
		}
	})
	t.Run("transactional conn logs no warning", func(t *testing.T) {
		hook := logrustest.NewGlobal()
		defer hook.Reset()

		dr := New(db, WithTimeout(time.Millisecond*50))
		cfg := conf.ExtensibilityPointConfiguration{
			URI:      `pg-functions://postgres/auth/v0pgfunc_test_tx_no_warn`,
			HookName: `"auth"."v0pgfunc_test_tx_no_warn"`,
		}

		err := db.Transaction(func(tx *storage.Connection) error {
			dr.warnIfOverTimeout(ctx, tx, cfg, time.Second*10)
			return nil
		})
		require.NoError(t, err)
		require.Empty(t, hook.AllEntries())

		// same duration on a non-transactional conn does warn
		dr.warnIfOverTimeout(ctx, db, cfg, time.Second*10)
		require.Len(t, hook.AllEntries(), 1)
		require.Equal(t, logrus.WarnLevel, hook.LastEntry().Level)
	})
}
