package wazevo

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// stackMapping owns a MAP_STACK region, which OpenBSD requires for the stack
// pointer of native code. The region is invisible to the garbage collector, so
// every holder of the stack slice (callEngine, snapshot, tryHandler) must also
// hold its stackMapping. The region is unmapped once none of them is reachable,
// and stacks asks for collections so that this happens before memory runs out.
type stackMapping struct{ mem []byte }

// stacks is shared by every runtime of the process, as the limit on mapped
// memory is.
var stacks = newStackGCPacer(256 << 20)

func allocateStack(size int) ([]byte, *stackMapping) {
	stacks.reserve(int64(size), runtime.GC)

	var mem []byte
	err := retryOnENOMEM(func() (err error) {
		mem, err = unix.Mmap(
			-1,
			0,
			size,
			unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_ANON|unix.MAP_PRIVATE|unix.MAP_STACK,
		)
		return
	}, runtime.GC, time.Sleep)
	if err != nil {
		stacks.release(int64(size))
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
	stacks.release(int64(len(mem)))
}
