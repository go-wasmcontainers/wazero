//go:build !plan9

package wazevo

import (
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
)

// Native stacks mapped outside the Go heap are released by GC cleanups, but
// mapping them does not count towards the next garbage collection. Without
// help, dead stacks pile up until mmap fails with ENOMEM, which also takes the
// Go runtime down. The types below ask for a collection as stacks are mapped,
// and refuse to map beyond a ceiling.

// mapAttempts bounds the retries of a mapping refused with ENOMEM. The pauses
// double from a millisecond, so giving up takes about half a second.
const mapAttempts = 10

// unrefusedStackBytes is the largest stack mapped whatever the budget says.
const unrefusedStackBytes = 64 << 10

// errStackBudget wraps ENOMEM so that it is retried as a refusal of mmap is:
// a collection may release enough dead stacks.
var errStackBudget = fmt.Errorf("native stacks exceed their budget: %w", syscall.ENOMEM)

// stackBudget bounds the bytes mapped for native stacks to max, and requests a
// garbage collection every time they have grown by step.
type stackBudget struct {
	step, max     int64
	mapped, limit atomic.Int64
}

func newStackBudget(step, max int64) *stackBudget {
	b := &stackBudget{step: step, max: max}
	b.limit.Store(step)
	return b
}

// charge accounts for n bytes and then calls mapStack to map them, unless that
// would exceed the budget. A failed charge leaves nothing accounted for, also
// between two attempts, so that a waiting request does not count against others.
func (b *stackBudget) charge(n int64, mapStack func() error, collect func(), sleep func(time.Duration)) error {
	return retryOnENOMEM(func() (err error) {
		b.reserve(n, collect)
		if err = b.admit(n, mapStack); err != nil {
			b.release(n)
		}
		return
	}, collect, sleep)
}

// admit calls mapStack unless the n bytes, already accounted for, exceed the
// budget. Small stacks are never refused: they include the initial ones of all
// but huge signatures, which the host creates outside any guest call, where a
// failure could only panic.
func (b *stackBudget) admit(n int64, mapStack func() error) error {
	if n <= unrefusedStackBytes {
		return mapStack()
	}
	if b.mapped.Load() > b.max {
		return errStackBudget
	}
	return mapStack()
}

// reserve accounts for n bytes about to be mapped, calling collect first if
// they cross the limit.
func (b *stackBudget) reserve(n int64, collect func()) {
	if mapped := b.mapped.Add(n); mapped > b.limit.Load() {
		b.limit.Store(mapped + b.step)
		collect()
	}
}

// release accounts for n bytes unmapped, and brings the limit back down.
func (b *stackBudget) release(n int64) {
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
