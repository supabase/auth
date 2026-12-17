package observability

import (
	"sync"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
)

func TestConfigureLoggingInvalidLevel(t *testing.T) {
	level := logrus.GetLevel()
	loggingOnce = sync.Once{}
	defer func() {
		logrus.SetLevel(level)
		loggingOnce = sync.Once{}
	}()
	logrus.SetLevel(logrus.InfoLevel)

	err := ConfigureLogging(&conf.LoggingConfig{Level: "wran"})

	require.ErrorContains(t, err, "not a valid logrus Level")
	require.Equal(t, logrus.InfoLevel, logrus.GetLevel())
}
