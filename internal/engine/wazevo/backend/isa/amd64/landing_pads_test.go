package amd64

import (
	"testing"

	"github.com/tetratelabs/wazero/internal/engine/wazevo/wazevoapi"
	"github.com/tetratelabs/wazero/internal/testing/require"
)

// The golden outputs of this package include the landing pads.
func init() { wazevoapi.LandingPadsEnabled = true }

func TestMachine_linkLandingPad(t *testing.T) {
	defer func(v bool) { wazevoapi.LandingPadsEnabled = v }(wazevoapi.LandingPadsEnabled)

	for _, enabled := range []bool{false, true} {
		wazevoapi.LandingPadsEnabled = enabled
		_, _, m := newSetupWithMockContext()
		root := m.allocateNop()
		cur := m.linkLandingPad(root)
		require.Equal(t, enabled, cur != root)
		if enabled {
			require.Equal(t, endbr64, cur.kind)
			require.Equal(t, cur, root.next)
		}
	}
}
