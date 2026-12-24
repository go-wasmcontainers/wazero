package platform

import (
	"testing"

	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/internal/testing/require"
)

func TestCompilerSupportsOS(t *testing.T) {
	// What the answer is depends on the CPU: linux gives it for this one.
	want := compilerSupportsOS("linux", api.CoreFeaturesV2)

	for _, goos := range []string{"android", "darwin", "freebsd", "openbsd", "netbsd", "windows"} {
		require.Equal(t, want, compilerSupportsOS(goos, api.CoreFeaturesV2), goos)
	}
	for _, goos := range []string{"aix", "js", "plan9", "wasip1"} {
		require.False(t, compilerSupportsOS(goos, api.CoreFeaturesV2), goos)
	}
}
