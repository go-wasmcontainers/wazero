package platform

import (
	"runtime"
	"testing"

	"github.com/go-wasmcontainers/wazero/api"
	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

func TestCompilerSupportsOS(t *testing.T) {
	// What the answer is depends on the CPU: linux gives it for this one.
	want := compilerSupportsOS("linux", api.CoreFeaturesV2)

	for _, goos := range []string{"android", "darwin", "freebsd", "openbsd", "netbsd", "windows"} {
		require.Equal(t, want, compilerSupportsOS(goos, api.CoreFeaturesV2), goos)
	}
	// These ones only on amd64.
	for _, goos := range []string{"dragonfly", "solaris", "illumos"} {
		require.Equal(t, want && runtime.GOARCH == "amd64", compilerSupportsOS(goos, api.CoreFeaturesV2), goos)
	}
	for _, goos := range []string{"aix", "js", "plan9", "wasip1"} {
		require.False(t, compilerSupportsOS(goos, api.CoreFeaturesV2), goos)
	}
}
