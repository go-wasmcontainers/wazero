package wazevo

import "errors"

// errENOMEM stands for syscall.ENOMEM, which plan9 lacks.
var errENOMEM = errors.New("cannot allocate memory")
