package wazevo

import (
	"errors"
	"sync/atomic"
	"syscall"
	"time"
)

// Native stacks mapped outside the Go heap are released by GC cleanups, but
// mapping them does not count towards the next garbage collection. Without
// help, dead stacks pile up until mmap fails with ENOMEM, which also takes the
// Go runtime down. The types below ask for a collection as stacks are mapped.

// mapAttempts bounds the retries of a mapping refused with ENOMEM. The pauses
// double from a millisecond, so giving up takes about half a second.
const mapAttempts = 10

// stackGCPacer requests a garbage collection every time the mapped bytes have
// grown by step. It bounds nothing and refuses nothing.
type stackGCPacer struct {
	step          int64
	mapped, limit atomic.Int64
}

func newStackGCPacer(step int64) *stackGCPacer {
	b := &stackGCPacer{step: step}
	b.limit.Store(step)
	return b
}

// reserve accounts for n bytes about to be mapped, calling collect first if
// they cross the limit.
func (b *stackGCPacer) reserve(n int64, collect func()) {
	if mapped := b.mapped.Add(n); mapped > b.limit.Load() {
		b.limit.Store(mapped + b.step)
		collect()
	}
}

// release accounts for n bytes unmapped, and brings the limit back down.
func (b *stackGCPacer) release(n int64) {
	next := b.mapped.Add(-n) + b.step
	if limit := b.limit.Load(); next < limit {
		b.limit.CompareAndSwap(limit, next)
	}
}

// retryOnENOMEM calls mapStack until it returns something else than ENOMEM,
// collecting and giving the cleanups time to run between attempts.
func retryOnENOMEM(mapStack func() error, collect func(), sleep func(time.Duration)) (err error) {
	for attempt := range mapAttempts {
		if err = mapStack(); !errors.Is(err, syscall.ENOMEM) || attempt == mapAttempts-1 {
			return
		}
		collect()
		sleep(time.Millisecond << attempt)
	}
	return
}
