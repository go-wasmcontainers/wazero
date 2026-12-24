package filecache

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/tetratelabs/wazero/internal/testing/require"
)

var (
	testKey     = Key{1, 2, 3}
	testContent = []byte("native code")
)

func testAuthenticators() map[string]Authenticator {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	return map[string]Authenticator{
		"hmac":    NewHMAC(bytes.Repeat([]byte{2}, 32)),
		"ed25519": NewEd25519(private.Public().(ed25519.PublicKey), private),
	}
}

func newTestCache(dir string, auth Authenticator) *authenticatedCache {
	return NewAuthenticated(dir, auth, "v1", "arch").(*authenticatedCache)
}

func entryPath(dir string, key Key) string {
	return filepath.Join(dir, hex.EncodeToString(key[:]))
}

// requireEntry adds testContent and returns the path and bytes of its entry.
func requireEntry(t *testing.T, c *authenticatedCache) (string, []byte) {
	require.NoError(t, c.Add(testKey, bytes.NewReader(testContent)))
	p := entryPath(c.files.dirPath, testKey)
	entry, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, len(testContent)+c.auth.TagSize(), len(entry))
	return p, entry
}

func requireHit(t *testing.T, c Cache, key Key) {
	content, ok, err := c.Get(key)
	require.NoError(t, err)
	require.True(t, ok)
	got, err := io.ReadAll(content)
	require.NoError(t, err)
	require.Equal(t, testContent, got)
	require.NoError(t, content.Close())
}

func requireMiss(t *testing.T, c Cache, key Key) {
	content, ok, err := c.Get(key)
	require.NoError(t, err)
	require.False(t, ok)
	require.Nil(t, content)
}

func requireGone(t *testing.T, p string) {
	_, err := os.Lstat(p)
	require.True(t, os.IsNotExist(err))
}

func TestAuthenticatedCache(t *testing.T) {
	for name, auth := range testAuthenticators() {
		t.Run(name, func(t *testing.T) {
			testAuthenticatedCache(t, auth)
		})
	}
}

func testAuthenticatedCache(t *testing.T, auth Authenticator) {
	t.Run("round trip", func(t *testing.T) {
		c := newTestCache(t.TempDir(), auth)
		requireMiss(t, c, testKey)
		requireEntry(t, c)
		requireHit(t, c, testKey)
		require.NoError(t, c.Delete(testKey))
		requireMiss(t, c, testKey)
	})

	// Neither a missing directory nor a missing entry is a failure.
	for name, dir := range map[string]string{
		"directory not exist": filepath.Join(t.TempDir(), "nope"),
		"entry not exist":     t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, require.CapturePanic(func() {
				requireMiss(t, newTestCache(dir, auth), testKey)
			}))
		})
	}

	t.Run("directory is a file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(p, nil, 0o600))
		_, ok, err := newTestCache(p, auth).Get(testKey)
		require.Error(t, err)
		require.False(t, ok)
	})

	// Each tampering leaves an entry which is refused then deleted.
	refused := map[string]func(t *testing.T, p string, entry []byte){
		"flipped content byte": func(t *testing.T, p string, entry []byte) {
			entry[0] ^= 1
			require.NoError(t, os.WriteFile(p, entry, 0o600))
		},
		"flipped tag byte": func(t *testing.T, p string, entry []byte) {
			entry[len(entry)-1] ^= 1
			require.NoError(t, os.WriteFile(p, entry, 0o600))
		},
		"truncated": func(t *testing.T, p string, entry []byte) {
			require.NoError(t, os.WriteFile(p, entry[:len(entry)-1], 0o600))
		},
		"shorter than a tag": func(t *testing.T, p string, entry []byte) {
			require.NoError(t, os.WriteFile(p, entry[:3], 0o600))
		},
		"appended": func(t *testing.T, p string, entry []byte) {
			require.NoError(t, os.WriteFile(p, append(entry, 0), 0o600))
		},
		"symlink to a valid entry": func(t *testing.T, p string, entry []byte) {
			target := p + ".target"
			require.NoError(t, os.Rename(p, target))
			if err := os.Symlink(filepath.Base(target), p); err != nil {
				t.Skip("symlinks unavailable:", err)
			}
		},
	}
	for name, tamper := range refused {
		t.Run(name, func(t *testing.T) {
			c := newTestCache(t.TempDir(), auth)
			p, entry := requireEntry(t, c)
			tamper(t, p, entry)
			requireMiss(t, c, testKey)
			requireGone(t, p)
		})
	}

	t.Run("entry of another key", func(t *testing.T) {
		c := newTestCache(t.TempDir(), auth)
		_, entry := requireEntry(t, c)
		other := Key{9}
		p := entryPath(c.files.dirPath, other)
		require.NoError(t, os.WriteFile(p, entry, 0o600))
		requireMiss(t, c, other)
		requireGone(t, p)
		requireHit(t, c, testKey)
	})

	t.Run("entry of another binding", func(t *testing.T) {
		dir := t.TempDir()
		p, _ := requireEntry(t, newTestCache(dir, auth))
		// The same bytes split differently must not be accepted either.
		requireMiss(t, NewAuthenticated(dir, auth, "v1a", "rch"), testKey)
		requireGone(t, p)
	})

	t.Run("too large to read", func(t *testing.T) {
		c := newTestCache(t.TempDir(), auth)
		p, entry := requireEntry(t, c)
		c.maxSize = int64(len(entry)) - 1
		requireMiss(t, c, testKey)
		requireGone(t, p)
	})

	t.Run("too large to add", func(t *testing.T) {
		c := newTestCache(t.TempDir(), auth)
		c.maxSize = int64(len(testContent) + auth.TagSize() - 1)
		require.NoError(t, c.Add(testKey, bytes.NewReader(testContent)))
		requireGone(t, entryPath(c.files.dirPath, testKey))

		c.maxSize++
		requireEntry(t, c)
		requireHit(t, c, testKey)
	})

	// There is nothing to refuse, delete or read where there is no entry.
	t.Run("no entry", func(t *testing.T) {
		c := newTestCache(t.TempDir(), auth)
		require.NoError(t, require.CapturePanic(func() { requireMiss(t, c, testKey) }))
	})

	// An entry which cannot be opened or read is an error, not a refusal: it is
	// reported and kept.
	failing := map[string]func(*os.Root, string) (io.ReadCloser, error){
		"open error": func(*os.Root, string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(nil)), io.ErrClosedPipe
		},
		"read error": func(*os.Root, string) (io.ReadCloser, error) {
			return io.NopCloser(errorReader{}), nil
		},
	}
	for name, open := range failing {
		t.Run(name, func(t *testing.T) {
			c := newTestCache(t.TempDir(), auth)
			p, _ := requireEntry(t, c)
			c.open = open
			content, ok, err := c.Get(testKey)
			require.Equal(t, io.ErrClosedPipe, err)
			require.False(t, ok)
			require.Nil(t, content)
			_, err = os.Lstat(p)
			require.NoError(t, err)
		})
	}

	t.Run("content error", func(t *testing.T) {
		c := newTestCache(t.TempDir(), auth)
		require.Equal(t, io.ErrClosedPipe, c.Add(testKey, errorReader{}))
		requireGone(t, entryPath(c.files.dirPath, testKey))
	})
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestAuthenticatedCache_verifyOnly(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	dir := t.TempDir()
	signer := newTestCache(dir, NewEd25519(public, private))
	verifier := newTestCache(dir, NewEd25519(public, nil))

	// A verifier has no tag to give.
	require.NoError(t, require.CapturePanic(func() {
		_, canTag := verifier.auth.Tag(testContent)
		require.False(t, canTag)
	}))

	// Nothing is written.
	require.NoError(t, verifier.Add(testKey, bytes.NewReader(testContent)))
	requireGone(t, entryPath(dir, testKey))

	// What the signer wrote is read, and never deleted.
	p, entry := requireEntry(t, signer)
	requireHit(t, verifier, testKey)
	require.NoError(t, verifier.Delete(testKey))
	requireHit(t, verifier, testKey)

	// A refused entry is left in place.
	entry[0] ^= 1
	require.NoError(t, os.WriteFile(p, entry, 0o600))
	requireMiss(t, verifier, testKey)
	_, err := os.Lstat(p)
	require.NoError(t, err)

	// Another signer is refused.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	requireEntry(t, newTestCache(dir, NewEd25519(other.Public().(ed25519.PublicKey), other)))
	requireMiss(t, verifier, testKey)
}

func FuzzAuthenticatedEntry(f *testing.F) {
	auth := testAuthenticators()["hmac"]
	seedDir := f.TempDir()
	seed := newTestCache(seedDir, auth)
	if err := seed.Add(testKey, bytes.NewReader(testContent)); err != nil {
		f.Fatal(err)
	}
	valid, err := os.ReadFile(entryPath(seedDir, testKey))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(valid[:len(valid)-1])
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, entry []byte) {
		c := newTestCache(t.TempDir(), auth)
		require.NoError(t, os.WriteFile(entryPath(c.files.dirPath, testKey), entry, 0o600))
		content, ok, err := c.Get(testKey)
		require.NoError(t, err)
		require.Equal(t, bytes.Equal(valid, entry), ok)
		if ok {
			got, err := io.ReadAll(content)
			require.NoError(t, err)
			require.Equal(t, testContent, got)
		}
	})
}
