//go:build !windows

package sysfs

import (
	"os"

	"github.com/go-wasmcontainers/wazero/experimental/sys"
)

func fsync(f *os.File) sys.Errno {
	return sys.UnwrapOSError(f.Sync())
}
