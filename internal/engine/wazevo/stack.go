//go:build !openbsd

package wazevo

// stackMapping owns a native stack that the garbage collector does not manage.
// It is nil on targets where stacks are ordinary Go allocations.
type stackMapping struct{}

func allocateStack(size int) ([]byte, *stackMapping) {
	return make([]byte, size), nil
}
