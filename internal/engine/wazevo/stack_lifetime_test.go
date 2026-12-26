package wazevo

import (
	"runtime"
	"testing"
	"unsafe"

	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

// A snapshot and a try handler keep their own stack, which callEngine adopts
// and may later replace by growing. None of those steps may unmap a stack that
// something can still restore. On OpenBSD a violation is a segmentation fault.
func TestCallEngine_stackOutlivesSwap(t *testing.T) {
	c := &callEngine{}
	c.init()

	// Fake a Go call in the middle of the stack.
	sp := c.stackTop - 128
	c.execCtx.stackPointerBeforeGoCall = *(**uint64)(unsafe.Pointer(&sp))
	c.execCtx.framePointerBeforeGoCall = c.stackTop - 64

	_, _, _, stack, owner := c.cloneStack(uintptr(len(c.stack)) + 16)
	s := &snapshot{sp: sp, stack: stack, stackOwner: owner}
	s.stack[0] = 42

	// Adopt the clone, as doRestore does, then grow past it twice.
	for i := 0; i < 2; i++ {
		c.stack, c.stackOwner = s.stack, s.stackOwner
		c.stackTop = alignedStackTop(s.stack)
		sp = c.stackTop - 128
		c.execCtx.stackPointerBeforeGoCall = *(**uint64)(unsafe.Pointer(&sp))
		c.execCtx.framePointerBeforeGoCall = c.stackTop - 64
		_, _, err := c.growStack()
		require.NoError(t, err)
		for j := 0; j < 3; j++ {
			runtime.GC()
		}
		require.Equal(t, byte(42), s.stack[0])
	}
}
