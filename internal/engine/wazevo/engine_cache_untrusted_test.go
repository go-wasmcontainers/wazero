package wazevo

import (
	"bytes"
	"io"
	"testing"

	"github.com/tetratelabs/wazero/internal/filecache"
	"github.com/tetratelabs/wazero/internal/platform"
	"github.com/tetratelabs/wazero/internal/testing/require"
	"github.com/tetratelabs/wazero/internal/u32"
	"github.com/tetratelabs/wazero/internal/u64"
)

func cacheHeader(functions uint32) []byte {
	return concat(magic, []byte{byte(len(testVersion))}, []byte(testVersion), u32.LeBytes(functions))
}

// TestDeserializeCompiledModule_sourceMapWithoutExecutable checks that a source
// map with no code to point into is an error: its offsets are relative to the
// address of the code segment, which such an entry does not have.
//
// It runs before the cases which would die of that panic.
func TestDeserializeCompiledModule_sourceMapWithoutExecutable(t *testing.T) {
	in := concat(cacheHeader(0), u64.LeBytes(0), []byte{1}, u64.LeBytes(0))
	var err error
	captured := require.CapturePanic(func() {
		_, _, err = deserializeCompiledModule(testVersion, io.NopCloser(bytes.NewReader(in)))
	})
	require.NoError(t, captured)
	require.EqualError(t, err, "compilationcache: source map without executable")
}

// TestDeserializeCompiledModule_untrusted checks that what an entry declares
// does not size an allocation by itself.
func TestDeserializeCompiledModule_untrusted(t *testing.T) {
	tests := []struct {
		name   string
		in     []byte
		expErr string
	}{
		{
			name:   "function count",
			in:     cacheHeader(1<<32 - 1),
			expErr: "compilationcache: error reading func[0] executable offset: EOF",
		},
		{
			name:   "executable size",
			in:     concat(cacheHeader(0), u64.LeBytes(filecache.MaxEntrySize+1)),
			expErr: "compilationcache: executable too large (len=1073741825)",
		},
		{
			name:   "source map without executable",
			in:     concat(cacheHeader(0), u64.LeBytes(0), []byte{1}, u64.LeBytes(1), u64.LeBytes(0), u64.LeBytes(0)),
			expErr: "compilationcache: source map without executable",
		},
		{
			name:   "try_table count",
			in:     concat(cacheHeader(0), u64.LeBytes(0), []byte{0}, u32.LeBytes(1<<32-1)),
			expErr: "compilationcache: error reading try_table[0] header: EOF",
		},
		{
			name:   "catch clause count",
			in:     concat(cacheHeader(0), u64.LeBytes(0), []byte{0}, u32.LeBytes(1), u32.LeBytes(0), []byte{0}, u32.LeBytes(1<<32-1)),
			expErr: "compilationcache: error reading catch clause[0][0]: EOF",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := deserializeCompiledModule(testVersion, io.NopCloser(bytes.NewReader(tc.in)))
			require.EqualError(t, err, tc.expErr)
		})
	}
}

// FuzzDeserializeCompiledModule checks that no entry makes the decoder panic.
func FuzzDeserializeCompiledModule(f *testing.F) {
	f.Add(cacheHeader(0))
	f.Add(concat(cacheHeader(1), u64.LeBytes(0), u64.LeBytes(4), []byte{1, 2, 3, 4}, crcf([]byte{1, 2, 3, 4}),
		[]byte{1}, u64.LeBytes(1), u64.LeBytes(2), u64.LeBytes(3), u32.LeBytes(0)))
	f.Add(concat(cacheHeader(0), u64.LeBytes(0), []byte{0}, u32.LeBytes(1), u32.LeBytes(2), []byte{1},
		u32.LeBytes(1), []byte{3}, u32.LeBytes(4)))

	f.Fuzz(func(t *testing.T, in []byte) {
		cm, stale, err := deserializeCompiledModule(testVersion, io.NopCloser(bytes.NewReader(in)))
		if err == nil && !stale && cm.executable != nil {
			require.NoError(t, platform.MunmapCodeSegment(cm.executable))
		}
	})
}
