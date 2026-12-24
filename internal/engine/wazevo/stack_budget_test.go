package wazevo

import (
	"syscall"
	"testing"
	"time"

	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

func TestStackGCPacer(t *testing.T) {
	collections := 0
	collect := func() { collections++ }
	b := newStackGCPacer(100)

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
