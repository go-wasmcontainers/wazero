package wazevo

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// stackMapping owns a MAP_STACK region, which OpenBSD requires for the stack
// pointer of native code. The region is invisible to the garbage collector, so
// every holder of the stack slice (callEngine, snapshot, tryHandler) must also
// hold its stackMapping. The region is unmapped once none of them is reachable.
type stackMapping struct{ mem []byte }

func allocateStack(size int) ([]byte, *stackMapping) {
	mem, err := unix.Mmap(
		-1,
		0,
		size,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_ANON|unix.MAP_PRIVATE|unix.MAP_STACK,
	)
	if err != nil {
		panic(err)
	}
	owner := &stackMapping{mem: mem}
	runtime.AddCleanup(owner, releaseStack, mem)
	return mem, owner
}

func releaseStack(mem []byte) {
	if err := unix.Munmap(mem); err != nil {
		panic(err)
	}
}
