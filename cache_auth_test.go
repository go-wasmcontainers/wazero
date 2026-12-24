package wazero_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/internal/platform"
	"github.com/tetratelabs/wazero/internal/testing/binaryencoding"
	"github.com/tetratelabs/wazero/internal/testing/require"
	"github.com/tetratelabs/wazero/internal/wasm"
)

var (
	cacheSecret  = bytes.Repeat([]byte{1}, 32)
	cachePrivate = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	cachePublic  = cachePrivate.Public().(ed25519.PublicKey)
)

// answerWasm exports a function named "answer" which returns the given value.
func answerWasm(value byte) []byte {
	return binaryencoding.EncodeModule(&wasm.Module{
		TypeSection:     []wasm.FunctionType{{Results: []wasm.ValueType{wasm.ValueTypeI32}}},
		FunctionSection: []wasm.Index{0},
		ExportSection:   []wasm.Export{{Name: "answer", Type: wasm.ExternTypeFunc, Index: 0}},
		CodeSection:     []wasm.Code{{Body: []byte{wasm.OpcodeI32Const, value, wasm.OpcodeEnd}}},
	})
}

// requireAnswer compiles with the cache in dir, then calls "answer".
func requireAnswer(t testing.TB, dir string, value byte, opts ...wazero.CacheOption) {
	ctx := context.Background()
	cc, err := wazero.NewCompilationCacheWithDir(dir, opts...)
	require.NoError(t, err)
	r := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigCompiler().WithCompilationCache(cc))
	defer func() {
		require.NoError(t, r.Close(ctx))
		require.NoError(t, cc.Close(ctx))
	}()
	m, err := r.Instantiate(ctx, answerWasm(value))
	require.NoError(t, err)
	res, err := m.ExportedFunction("answer").Call(ctx)
	require.NoError(t, err)
	require.Equal(t, []uint64{uint64(value)}, res)
}

// cacheEntries returns the paths of the entries in the cache directory dir.
func cacheEntries(t testing.TB, dir string) []string {
	paths, err := filepath.Glob(filepath.Join(dir, "*", "*"))
	require.NoError(t, err)
	return paths
}

func onlyEntry(t testing.TB, dir string) string {
	paths := cacheEntries(t, dir)
	require.Equal(t, 1, len(paths))
	return paths[0]
}

// aged is the modification time given to an entry, to tell whether it was then
// replaced. Comparing inodes would not: a file system reuses them.
var aged = time.Unix(1_000_000, 0)

func age(t *testing.T, p string) {
	require.NoError(t, os.Chtimes(p, aged, aged))
}

func replaced(t *testing.T, p string) bool {
	info, err := os.Lstat(p)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	return !info.ModTime().Equal(aged)
}

// executableStart returns where the native code starts in an entry holding one
// function.
func executableStart(entry []byte) int {
	const magicLen, versionLenSize, countSize, offsetSize, sizeSize = 6, 1, 4, 8, 8
	return magicLen + versionLenSize + int(entry[magicLen]) + countSize + offsetSize + sizeSize
}

func TestCompilationCache_authenticated(t *testing.T) {
	if !platform.CompilerSupported() {
		t.Skip()
	}

	modes := map[string]wazero.CacheOption{
		"key":    wazero.WithCacheKey(cacheSecret),
		"signer": wazero.WithCacheSigner(cachePrivate),
	}

	// Each case makes the entry one which must not be executed.
	tampers := map[string]func(t *testing.T, p string, entry []byte){
		"flipped executable byte": func(t *testing.T, p string, entry []byte) {
			entry[executableStart(entry)] ^= 1
			require.NoError(t, os.WriteFile(p, entry, 0o600))
		},
		"flipped metadata byte": func(t *testing.T, p string, entry []byte) {
			// The offset of the function.
			entry[executableStart(entry)-16] ^= 1
			require.NoError(t, os.WriteFile(p, entry, 0o600))
		},
		"executable replaced with a matching checksum": func(t *testing.T, p string, entry []byte) {
			// What an entry only protected by CRC32-C would accept.
			start := executableStart(entry)
			size := int(binary.LittleEndian.Uint64(entry[start-8:]))
			entry[start] ^= 1
			sum := castagnoli(entry[start : start+size])
			binary.LittleEndian.PutUint32(entry[start+size:], sum)
			require.NoError(t, os.WriteFile(p, entry, 0o600))
		},
		"truncated": func(t *testing.T, p string, entry []byte) {
			require.NoError(t, os.WriteFile(p, entry[:len(entry)/2], 0o600))
		},
		"oversized header": func(t *testing.T, p string, entry []byte) {
			binary.LittleEndian.PutUint64(entry[executableStart(entry)-8:], 1<<62)
			require.NoError(t, os.WriteFile(p, entry, 0o600))
		},
		"oversized file": func(t *testing.T, p string, entry []byte) {
			// Sparse: nothing this large is written, nor must it be read.
			require.NoError(t, os.Truncate(p, 1<<30+1))
		},
		"symlink": func(t *testing.T, p string, entry []byte) {
			target := filepath.Join(t.TempDir(), "entry")
			require.NoError(t, os.Rename(p, target))
			if err := os.Symlink(target, p); err != nil {
				t.Skip("symlinks unavailable:", err)
			}
		},
		"entry of another module": func(t *testing.T, p string, entry []byte) {
			dir := t.TempDir()
			requireAnswer(t, dir, 7, wazero.WithCacheKey(cacheSecret))
			other, err := os.ReadFile(onlyEntry(t, dir))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, other, 0o600))
		},
		"entry made with another secret": func(t *testing.T, p string, entry []byte) {
			dir := t.TempDir()
			requireAnswer(t, dir, 42, wazero.WithCacheKey(bytes.Repeat([]byte{9}, 32)))
			other, err := os.ReadFile(onlyEntry(t, dir))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, other, 0o600))
		},
		"unauthenticated entry": func(t *testing.T, p string, entry []byte) {
			dir := t.TempDir()
			requireAnswer(t, dir, 42)
			other, err := os.ReadFile(onlyEntry(t, dir))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, other, 0o600))
		},
	}

	for mode, opt := range modes {
		t.Run(mode, func(t *testing.T) {
			t.Run("hit", func(t *testing.T) {
				dir := t.TempDir()
				requireAnswer(t, dir, 42, opt)
				p := onlyEntry(t, dir)
				age(t, p)
				requireAnswer(t, dir, 42, opt)
				require.False(t, replaced(t, p))
			})

			for name, tamper := range tampers {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					requireAnswer(t, dir, 42, opt)
					p := onlyEntry(t, dir)
					entry, err := os.ReadFile(p)
					require.NoError(t, err)
					tamper(t, p, entry)
					// Through a symbolic link, this ages its target.
					age(t, p)

					// The module is compiled again, and its entry replaced.
					requireAnswer(t, dir, 42, opt)
					require.Equal(t, p, onlyEntry(t, dir))
					require.True(t, replaced(t, p))

					// The replacement is accepted.
					age(t, p)
					requireAnswer(t, dir, 42, opt)
					require.False(t, replaced(t, p))
				})
			}
		})
	}

	t.Run("verifier", func(t *testing.T) {
		dir := t.TempDir()
		verifier := wazero.WithCacheVerifier(cachePublic)

		// Without an entry, the module is compiled but not saved.
		requireAnswer(t, dir, 42, verifier)
		require.Equal(t, 0, len(cacheEntries(t, dir)))

		requireAnswer(t, dir, 42, wazero.WithCacheSigner(cachePrivate))
		p := onlyEntry(t, dir)
		age(t, p)
		requireAnswer(t, dir, 42, verifier)
		require.False(t, replaced(t, p))

		// A refused entry is compiled again, and left as it is.
		entry, err := os.ReadFile(p)
		require.NoError(t, err)
		entry[executableStart(entry)] ^= 1
		require.NoError(t, os.WriteFile(p, entry, 0o600))
		requireAnswer(t, dir, 42, verifier)
		left, err := os.ReadFile(p)
		require.NoError(t, err)
		require.Equal(t, entry, left)
	})
}

func TestNewCompilationCacheWithDir_options(t *testing.T) {
	const tooMany = "only one of WithCacheKey, WithCacheSigner and WithCacheVerifier can be used"
	tests := []struct {
		name   string
		opts   []wazero.CacheOption
		expErr string
	}{
		{
			name:   "short key",
			opts:   []wazero.CacheOption{wazero.WithCacheKey(cacheSecret[1:])},
			expErr: "cache key must be at least 32 bytes, but was 31",
		},
		{
			name:   "private key size",
			opts:   []wazero.CacheOption{wazero.WithCacheSigner(cachePrivate[1:])},
			expErr: "invalid ed25519 private key size",
		},
		{
			name:   "public key size",
			opts:   []wazero.CacheOption{wazero.WithCacheVerifier(cachePublic[1:])},
			expErr: "invalid ed25519 public key size",
		},
		{
			name: "two options",
			opts: []wazero.CacheOption{
				wazero.WithCacheKey(cacheSecret), wazero.WithCacheVerifier(cachePublic),
			},
			expErr: tooMany,
		},
		{
			name: "an error before a valid option",
			opts: []wazero.CacheOption{
				wazero.WithCacheKey(nil), wazero.WithCacheVerifier(cachePublic),
			},
			expErr: "cache key must be at least 32 bytes, but was 0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cc, err := wazero.NewCompilationCacheWithDir(t.TempDir(), tc.opts...)
			require.EqualError(t, err, tc.expErr)
			require.Nil(t, cc)
		})
	}
}

// BenchmarkCompilationCache_warmStart measures loading a module from the cache,
// which is where an entry is verified.
func BenchmarkCompilationCache_warmStart(b *testing.B) {
	if !platform.CompilerSupported() {
		b.Skip()
	}
	bin, err := os.ReadFile("internal/integration_test/bench/testdata/case.wasm")
	require.NoError(b, err)
	large, err := os.ReadFile("imports/wasi_snapshot_preview1/testdata/zig-cc/wasi.wasm")
	require.NoError(b, err)

	for _, module := range []struct {
		name string
		bin  []byte
	}{{"case", bin}, {"zig-cc-wasi", large}} {
		for _, mode := range []struct {
			name string
			opts []wazero.CacheOption
		}{
			{"crc32", nil},
			{"hmac-sha256", []wazero.CacheOption{wazero.WithCacheKey(cacheSecret)}},
			{"ed25519", []wazero.CacheOption{wazero.WithCacheSigner(cachePrivate)}},
		} {
			b.Run(module.name+"/"+mode.name, func(b *testing.B) {
				ctx := context.Background()
				dir := b.TempDir()
				load := func() {
					cc, err := wazero.NewCompilationCacheWithDir(dir, mode.opts...)
					require.NoError(b, err)
					r := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigCompiler().WithCompilationCache(cc))
					_, err = r.CompileModule(ctx, module.bin)
					require.NoError(b, err)
					require.NoError(b, r.Close(ctx))
					require.NoError(b, cc.Close(ctx))
				}
				load()
				info, err := os.Stat(onlyEntry(b, dir))
				require.NoError(b, err)
				b.ReportAllocs()
				for b.Loop() {
					load()
				}
				b.ReportMetric(float64(info.Size()), "entry-B")
			})
		}
	}
}
