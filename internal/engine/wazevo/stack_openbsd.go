package wazevo

import (
	"math"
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
var stacks = newStackBudget(256<<20, maxStackBytes())

// maxStackBytes is half of the data size limit (ulimit -d), leaving the other
// half to the Go heap, whose failure to map memory is fatal to the process.
func maxStackBytes() int64 {
	limit := unix.Rlimit{Cur: math.MaxInt64}
	if err := unix.Getrlimit(unix.RLIMIT_DATA, &limit); err != nil {
		panic(err)
	}
	return int64(min(uint64(limit.Cur), math.MaxInt64) / 2)
}

func allocateStack(size int) ([]byte, *stackMapping) {
	var mem []byte
	err := stacks.charge(int64(size), func() (err error) {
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
