// Package coremark measures CoreMark under the interpreter and the compiler,
// optionally against a native build of the same sources. See README.md.
package coremark

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-wasmcontainers/wazero"
	"github.com/go-wasmcontainers/wazero/api"
	"github.com/go-wasmcontainers/wazero/internal/platform"
	"github.com/go-wasmcontainers/wazero/internal/testing/require"
)

var (
	wasmPath   = flag.String("coremark.wasm", "", "CoreMark built for wasm32; the test is skipped without it")
	nativePath = flag.String("coremark.native", "", "CoreMark built natively from the same sources")
	rounds     = flag.Int("coremark.rounds", 10, "interleaved rounds")
	duration   = flag.Duration("coremark.time", 2*time.Second, "target length of one run")
)

// run executes CoreMark for n iterations and returns the time of its kernel.
type run func(t *testing.T, n int) time.Duration

const banner = "2K performance run parameters"

// check fails on the messages CoreMark prints when a CRC is wrong, and on the
// absence of the one which says the CRCs were checked at all.
func check(t *testing.T, output string) {
	t.Helper()
	require.True(t, strings.Contains(output, banner), "CRCs not validated: %s", output)
	require.False(t, strings.Contains(output, "]ERROR!"), "wrong CRC: %s", output)
}

func wasmRun(config wazero.RuntimeConfig, binary []byte) run {
	return func(t *testing.T, n int) time.Duration {
		ctx := context.Background()
		r := wazero.NewRuntimeWithConfig(ctx, config)
		defer r.Close(ctx)

		var begin time.Time
		var elapsed time.Duration
		var output strings.Builder
		_, err := r.NewHostModuleBuilder("env").
			NewFunctionBuilder().WithFunc(func() uint32 { return uint32(n) }).Export("iterations").
			NewFunctionBuilder().WithFunc(func() { begin = time.Now() }).Export("start").
			NewFunctionBuilder().WithFunc(func() { elapsed = time.Since(begin) }).Export("stop").
			NewFunctionBuilder().WithFunc(func(_ context.Context, m api.Module, fmt uint32) {
			for ; ; fmt++ {
				c, ok := m.Memory().ReadByte(fmt)
				if !ok || c == 0 {
					return
				}
				output.WriteByte(c)
			}
		}).Export("print").
			Instantiate(ctx)
		require.NoError(t, err)

		mod, err := r.InstantiateWithConfig(ctx, binary, wazero.NewModuleConfig().WithStartFunctions())
		require.NoError(t, err)
		_, err = mod.ExportedFunction("main").Call(ctx, 0, 0)
		require.NoError(t, err)
		check(t, output.String())
		return elapsed
	}
}

func nativeRun(path string) run {
	return func(t *testing.T, n int) time.Duration {
		out, err := exec.Command(path, strconv.Itoa(n)).Output()
		require.NoError(t, err)
		check(t, string(out))
		_, after, found := strings.Cut(string(out), "elapsed_ns=")
		require.True(t, found, "no elapsed_ns: %s", out)
		ns, err := strconv.ParseInt(strings.TrimSpace(after), 10, 64)
		require.NoError(t, err)
		return time.Duration(ns)
	}
}

// calibrate returns an iteration count which lasts about the target duration.
func calibrate(t *testing.T, r run) int {
	for n := 10; ; n *= 10 {
		if d := r(t, n); d >= *duration/10 {
			return max(1, int(float64(n)*float64(*duration)/float64(d)))
		}
	}
}

// quartiles returns the first quartile, median and third quartile of values.
func quartiles(values []float64) (q1, median, q3 float64) {
	s := slices.Clone(values)
	slices.Sort(s)
	at := func(p float64) float64 {
		x := p * float64(len(s)-1)
		i := int(x)
		if i == len(s)-1 {
			return s[i]
		}
		return s[i] + (x-float64(i))*(s[i+1]-s[i])
	}
	return at(0.25), at(0.5), at(0.75)
}

func TestCoreMark(t *testing.T) {
	if *wasmPath == "" {
		t.Skip("-coremark.wasm not given")
	}
	binary, err := os.ReadFile(*wasmPath)
	require.NoError(t, err)

	names := []string{"interpreter"}
	runs := []run{wasmRun(wazero.NewRuntimeConfigInterpreter(), binary)}
	if platform.CompilerSupported() {
		names = append(names, "compiler")
		runs = append(runs, wasmRun(wazero.NewRuntimeConfigCompiler(), binary))
	}
	if *nativePath != "" {
		names = append(names, "native")
		runs = append(runs, nativeRun(*nativePath))
	}

	iterations := make([]int, len(runs))
	for i, r := range runs {
		iterations[i] = calibrate(t, r)
	}

	rates := make([][]float64, len(runs)) // iterations per second, per round
	for round := 0; round < *rounds; round++ {
		for i, r := range runs {
			d := r(t, iterations[i])
			rates[i] = append(rates[i], float64(iterations[i])/d.Seconds())
		}
	}

	for i, name := range names {
		q1, median, q3 := quartiles(rates[i])
		t.Logf("%-11s %10.0f iterations/s (IQR %.0f..%.0f, %d rounds of %d iterations)",
			name, median, q1, q3, *rounds, iterations[i])
	}
	// Ratios are taken within a round, so that load which changes between
	// rounds does not enter them.
	for i := 1; i < len(runs); i++ {
		for j := 0; j < i; j++ {
			ratios := make([]float64, *rounds)
			for round := range ratios {
				ratios[round] = rates[i][round] / rates[j][round]
			}
			q1, median, q3 := quartiles(ratios)
			t.Logf("%s/%s: %.2f (IQR %.2f..%.2f)", names[i], names[j], median, q1, q3)
		}
	}
}
