package wazevoapi

import (
	"testing"

	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

func TestExitCode_withinByte(t *testing.T) {
	require.True(t, exitCodeMax < ExitCodeMask) //nolint
}
