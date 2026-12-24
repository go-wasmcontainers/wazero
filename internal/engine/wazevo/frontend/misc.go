package frontend

import (
	"github.com/go-wasmcontainers/wazero/internal/engine/wazevo/ssa"
	"github.com/go-wasmcontainers/wazero/internal/wasm"
)

func FunctionIndexToFuncRef(idx wasm.Index) ssa.FuncRef {
	return ssa.FuncRef(idx)
}
