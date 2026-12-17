package cmd

import (
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServeAppliesLogLevel(t *testing.T) {
	// serve() configures global state once per process and exits on failure, so
	// run it in a child process.
	if os.Getenv("TEST_RUN_SERVE") == "1" {
		serve(context.Background())
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestServeAppliesLogLevel$") // #nosec G204 G702 -- re-executes this test binary
	cmd.Env = append(os.Environ(),
		"TEST_RUN_SERVE=1",
		"GOTRUE_JWT_SECRET=testsecret",
		"GOTRUE_SITE_URL=http://localhost:3000",
		"API_EXTERNAL_URL=http://localhost:9999",
		"GOTRUE_DB_DRIVER=postgres",
		"DATABASE_URL=invalid://", // stops serve() before it listens
		"GOTRUE_LOG_FILE=",
		"GOTRUE_LOG_LEVEL=debug",
	)

	out, err := cmd.CombinedOutput()

	require.Error(t, err)
	require.Contains(t, string(out), "error opening database")
	require.Contains(t, string(out), "Set log level to: debug")
}
