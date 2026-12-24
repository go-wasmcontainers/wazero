//go:build !plan9

package wazevo

import (
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/tetratelabs/wazero/internal/testing/require"
)

func TestStackBudget_reserve(t *testing.T) {
	collections := 0
	collect := func() { collections++ }
	b := newStackBudget(100, 1000)

	b.reserve(100, collect)
	require.Equal(t, 0, collections)
	b.reserve(1, collect)
	require.Equal(t, 1, collections)

	// The next collection is a full step further.
	b.reserve(100, collect)
	require.Equal(t, 1, collections)
	b.reserve(1, collect)
	require.Equal(t, 2, collections)

	// Releasing brings the limit down with the mapped bytes.
	b.release(202)
	require.Equal(t, int64(100), b.limit.Load())
	b.reserve(101, collect)
	require.Equal(t, 3, collections)

	// A release never raises the limit.
	b.limit.Store(10)
	b.release(1)
	require.Equal(t, int64(10), b.limit.Load())
}

func TestStackBudget_exceeded(t *testing.T) {
	const size, budget = 1 << 20, 10 << 20
	b := newStackBudget(1<<30, budget)
	nothing, noSleep := func() {}, func(time.Duration) {}
	mapped := 0
	mapStack := func() error { mapped++; return nil }

	// Stacks add up to exactly the budget, and the next one is refused.
	var err error
	for i := 0; i < 100 && err == nil; i++ {
		err = b.charge(size, mapStack, nothing, noSleep)
	}
	require.True(t, errors.Is(err, errStackBudget))
	require.Equal(t, 10, mapped)
	require.Equal(t, int64(budget), b.mapped.Load())

	// An initial stack is still mapped; anything larger is not.
	require.NoError(t, b.charge(unrefusedStackBytes, mapStack, nothing, noSleep))
	require.Equal(t, 11, mapped)
	err = b.charge(unrefusedStackBytes+1, mapStack, nothing, noSleep)
	require.True(t, errors.Is(err, errStackBudget))
	require.Equal(t, 11, mapped)
	b.release(unrefusedStackBytes)

	// A collection which releases a dead stack lets the mapping through.
	require.NoError(t, b.charge(size, mapStack, func() { b.release(size) }, noSleep))
	require.Equal(t, 12, mapped)
	require.Equal(t, int64(budget), b.mapped.Load())

	// A mapping which fails is not accounted for.
	b.release(size)
	require.Equal(t, syscall.EINVAL, b.charge(size, func() error { return syscall.EINVAL }, nothing, noSleep))
	require.Equal(t, int64(budget-size), b.mapped.Load())
}

func TestRetryOnENOMEM(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		errs                       []error
		expected                   error
		expectedCalls, collections int
		maxPauseMs                 int
	}{
		{name: "success", errs: []error{nil}, expectedCalls: 1},
		{name: "other error", errs: []error{syscall.EINVAL}, expected: syscall.EINVAL, expectedCalls: 1},
		{name: "recovers", errs: []error{syscall.ENOMEM, syscall.ENOMEM, nil}, expectedCalls: 3, collections: 2, maxPauseMs: 2},
		{name: "gives up", errs: []error{syscall.ENOMEM}, expected: syscall.ENOMEM, expectedCalls: mapAttempts, collections: mapAttempts - 1, maxPauseMs: 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, collections := 0, 0
			var longest time.Duration
			err := retryOnENOMEM(
				func() error {
					e := tc.errs[min(calls, len(tc.errs)-1)]
					calls++
					return e
				},
				func() { collections++ },
				func(d time.Duration) { longest = max(longest, d) },
			)
			require.Equal(t, tc.expected, err)
			require.Equal(t, tc.expectedCalls, calls)
			require.Equal(t, tc.collections, collections)
			require.Equal(t, time.Duration(tc.maxPauseMs)*time.Millisecond, longest)
		})
	}
}
