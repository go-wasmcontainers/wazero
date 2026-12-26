package backend_test

import "github.com/go-wasmcontainers/wazero/internal/engine/wazevo/wazevoapi"

// The golden outputs of this package include the landing pads.
func init() { wazevoapi.LandingPadsEnabled = true }
