module github.com/go-wasmcontainers/wazero/internal/integration_test/fuzz

go 1.25.0

require github.com/go-wasmcontainers/wazero v0.0.0

require golang.org/x/sys v0.44.0 // indirect

replace github.com/go-wasmcontainers/wazero => ../../../
