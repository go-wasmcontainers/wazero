package amd64

import (
	"testing"

	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

// The listing of a landing pad has a name: without it, printing a function
// that holds one panics. This file sorts before the golden-output tests, so
// that the loss is reported by an assertion rather than by their crash.
func TestInstruction_String_endbr64(t *testing.T) {
	var got string
	err := require.CapturePanic(func() { got = (&instruction{}).asEndbr64().String() })
	require.NoError(t, err)
	require.Equal(t, "endbr64", got)
}
