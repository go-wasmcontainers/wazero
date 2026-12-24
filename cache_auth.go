package wazero

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/tetratelabs/wazero/internal/filecache"
)

// minCacheKeyLen is the size of the output of the hash used with the key.
const minCacheKeyLen = 32

// CacheOption configures wazero.NewCompilationCacheWithDir.
//
// The cache holds native code, which is executed as-is. These options refuse an
// entry which was not produced by the holder of a key. A refused entry is never
// executed: the module is compiled again.
//
// At most one of them can be used at a time.
type CacheOption func(*cacheOptions)

type cacheOptions struct {
	auth []filecache.Authenticator
	err  error
}

// WithCacheKey authenticates each entry with HMAC-SHA256, for a cache which is
// written and read by holders of the same secret key.
//
// The key must be at least 32 random bytes, and must not be stored in the cache
// directory, nor anywhere writable by whoever can write to it.
func WithCacheKey(key []byte) CacheOption {
	return func(o *cacheOptions) {
		if len(key) < minCacheKeyLen {
			o.err = fmt.Errorf("cache key must be at least %d bytes, but was %d", minCacheKeyLen, len(key))
			return
		}
		o.auth = append(o.auth, filecache.NewHMAC(key))
	}
}

// WithCacheSigner signs each entry with ed25519, and refuses entries not signed
// by the same key. This is how to build a cache which is then read with
// WithCacheVerifier.
func WithCacheSigner(private ed25519.PrivateKey) CacheOption {
	return func(o *cacheOptions) {
		if len(private) != ed25519.PrivateKeySize {
			o.err = errors.New("invalid ed25519 private key size")
			return
		}
		public := private.Public().(ed25519.PublicKey)
		o.auth = append(o.auth, filecache.NewEd25519(public, private))
	}
}

// WithCacheVerifier only loads entries signed with the private key matching
// public, for a cache produced elsewhere, for example when building an image.
//
// Such a cache is never modified: a module which has no acceptable entry is
// compiled, but not saved. As the private key is not needed, nothing on the host
// running the code can produce an entry it accepts.
//
// Entries are specific to the wazero version, GOOS, GOARCH and CPU features of
// the process which signed them.
//
// Note: A signature does not expire. Change the key pair to revoke entries.
func WithCacheVerifier(public ed25519.PublicKey) CacheOption {
	return func(o *cacheOptions) {
		if len(public) != ed25519.PublicKeySize {
			o.err = errors.New("invalid ed25519 public key size")
			return
		}
		o.auth = append(o.auth, filecache.NewEd25519(public, nil))
	}
}

// authenticator returns the one configured, or nil if there is no option.
func authenticator(opts []CacheOption) (filecache.Authenticator, error) {
	var o cacheOptions
	for _, opt := range opts {
		opt(&o)
		if o.err != nil {
			return nil, o.err
		}
	}
	switch len(o.auth) {
	case 0:
		return nil, nil
	case 1:
		return o.auth[0], nil
	default:
		return nil, errors.New("only one of WithCacheKey, WithCacheSigner and WithCacheVerifier can be used")
	}
}
