package platform

import (
	"syscall"
	"testing"

	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

// The compiler on OpenBSD must work under W^X as the kernel enforces it for an
// ordinary binary: no wxallowed mount, no PT_OPENBSD_WXNEEDED.
func TestCompiler_openbsdWxorX(t *testing.T) {
	require.True(t, CompilerSupported())

	b, err := syscall.Mmap(-1, 0, 4096,
		syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC,
		syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err == nil {
		require.NoError(t, syscall.Munmap(b))
		t.Fatal("a writable and executable mapping succeeded: this test proves nothing here")
	}

	// The compiler's way, writable then executable, is allowed.
	code, err := MmapCodeSegment(4096)
	require.NoError(t, err)
	code[0] = 0xc3
	require.NoError(t, MprotectCodeSegment(code))
	require.NoError(t, MunmapCodeSegment(code))
}
