//go:build !plan9

package wazevo

import "syscall"

// errENOMEM is the error of a mapping refused for lack of memory.
var errENOMEM error = syscall.ENOMEM
