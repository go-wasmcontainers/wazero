package wazero

import (
	"testing"

	"github.com/go-wasmcontainers/wazero/api"
	"github.com/go-wasmcontainers/wazero/experimental"
	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

// This file sorts first so that its assertions report a wrong choice of engine
// before another test crashes on it.
func TestResolveEngineKind(t *testing.T) {
	threads := api.CoreFeaturesV2 | experimental.CoreFeaturesThreads
	all := func(api.CoreFeatures) bool { return true }
	none := func(api.CoreFeatures) bool { return false }
	// noThreads is an arm64 CPU without the Large System Extensions.
	noThreads := func(f api.CoreFeatures) bool { return !f.IsEnabled(experimental.CoreFeaturesThreads) }

	for _, tc := range []struct {
		name     string
		kind     engineKind
		features api.CoreFeatures
		supports func(api.CoreFeatures) bool
		expected engineKind
	}{
		{"auto, supported", engineKindAuto, threads, all, engineKindCompiler},
		{"auto, unsupported", engineKindAuto, threads, none, engineKindInterpreter},
		{"auto, no threads atomics", engineKindAuto, threads, noThreads, engineKindInterpreter},
		{"compiler, supported", engineKindCompiler, threads, all, engineKindCompiler},
		{"compiler, unsupported platform", engineKindCompiler, threads, none, engineKindCompiler},
		{"compiler, no threads atomics", engineKindCompiler, threads, noThreads, engineKindInterpreter},
		{"compiler, threads not enabled", engineKindCompiler, api.CoreFeaturesV2, noThreads, engineKindCompiler},
		{"interpreter", engineKindInterpreter, threads, all, engineKindInterpreter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, resolveEngineKind(tc.kind, tc.features, tc.supports))
		})
	}
}
