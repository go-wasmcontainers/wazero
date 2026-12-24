package amd64

import (
	"context"
	"testing"

	"github.com/go-wasmcontainers/wazero/internal/engine/wazevo/wazevoapi"
	"github.com/go-wasmcontainers/wazero/internal/testing/require"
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

// Jump table targets get a pad only where the target needs one.
func TestMachine_Encode_jumpTableLandingPads(t *testing.T) {
	defer func(v bool) { wazevoapi.LandingPadsEnabled = v }(wazevoapi.LandingPadsEnabled)

	for _, enabled := range []bool{false, true} {
		wazevoapi.LandingPadsEnabled = enabled
		_, _, m := newSetupWithMockContext()
		nop := m.allocateNop()
		pos := m.labelPositionPool.GetOrAllocate(1)
		pos.begin, pos.end = nop, nop
		m.jmpTableTargets = [][]uint32{{1}}
		m.jmpTableTargetsNext = 1

		require.NoError(t, m.Encode(context.Background()))
		require.Equal(t, enabled, nop.next != nil)
	}
}

func TestInstruction_String_endbr64(t *testing.T) {
	require.Equal(t, "endbr64", (&instruction{}).asEndbr64().String())
}
