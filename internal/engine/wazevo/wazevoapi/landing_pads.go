package wazevoapi

import "runtime"

// LandingPadsEnabled makes the backends emit indirect-branch landing pads
// (ENDBR64 on amd64, BTI on arm64). Only OpenBSD enforces branch CFI on
// native code wazero generates, so other targets do not pay the code size.
//
// It is a variable so that tests can exercise the emission on any host.
var LandingPadsEnabled = runtime.GOOS == "openbsd"
