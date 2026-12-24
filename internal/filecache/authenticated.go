package filecache

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
)

// MaxEntrySize bounds the size of an entry, and so what reading one allocates.
const MaxEntrySize = 1 << 30

// Authenticator computes and checks the tag which follows an authenticated
// entry.
type Authenticator interface {
	// TagSize is the length of a tag in bytes.
	TagSize() int
	// Tag returns the tag of the message, or false if this Authenticator can
	// only verify.
	Tag(message []byte) ([]byte, bool)
	// Verify returns true if tag is one of the message.
	Verify(message, tag []byte) bool
}

// NewHMAC authenticates entries with HMAC-SHA256.
func NewHMAC(key []byte) Authenticator {
	return hmacAuthenticator(bytes.Clone(key))
}

type hmacAuthenticator []byte

func (k hmacAuthenticator) TagSize() int { return sha256.Size }

func (k hmacAuthenticator) Tag(message []byte) ([]byte, bool) {
	h := hmac.New(sha256.New, k)
	h.Write(message)
	return h.Sum(nil), true
}

func (k hmacAuthenticator) Verify(message, tag []byte) bool {
	expected, _ := k.Tag(message)
	return hmac.Equal(expected, tag)
}

// NewEd25519 authenticates entries with ed25519 signatures. private is nil for
// an Authenticator which only verifies. Both keys must be of the right size.
func NewEd25519(public ed25519.PublicKey, private ed25519.PrivateKey) Authenticator {
	return &ed25519Authenticator{public: bytes.Clone(public), private: bytes.Clone(private)}
}

type ed25519Authenticator struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func (a *ed25519Authenticator) TagSize() int { return ed25519.SignatureSize }

func (a *ed25519Authenticator) Tag(message []byte) ([]byte, bool) {
	if len(a.private) == 0 {
		return nil, false
	}
	return ed25519.Sign(a.private, message), true
}

func (a *ed25519Authenticator) Verify(message, tag []byte) bool {
	return ed25519.Verify(a.public, message, tag)
}

// NewAuthenticated is like New, except that Get only returns an entry whose tag
// was computed for the same binding and Key.
//
// An entry is its content followed by the tag of: the binding, the Key, then
// the content. binding names what else the content is only valid for.
//
// Get treats a refused entry as a miss, so that the caller compiles again. It
// is also deleted, unless auth cannot make a replacement.
func NewAuthenticated(dir string, auth Authenticator, binding ...string) Cache {
	prefix := []byte("wazero-compilation-cache\x00")
	for _, b := range binding {
		prefix = binary.LittleEndian.AppendUint64(prefix, uint64(len(b)))
		prefix = append(prefix, b...)
	}
	return &authenticatedCache{files: newFileCache(dir), auth: auth, prefix: prefix, maxSize: MaxEntrySize, open: openInRoot}
}

func openInRoot(root *os.Root, name string) (io.ReadCloser, error) {
	return root.Open(name)
}

type authenticatedCache struct {
	files  *fileCache
	auth   Authenticator
	prefix []byte
	// maxSize is MaxEntrySize, except in tests.
	maxSize int64
	// open is openInRoot, except in tests.
	open func(root *os.Root, name string) (io.ReadCloser, error)
}

// message returns the authenticated bytes of an entry, with room for size bytes
// of content after the returned slice.
func (c *authenticatedCache) message(key Key, size int) []byte {
	m := make([]byte, 0, len(c.prefix)+len(key)+size)
	m = append(m, c.prefix...)
	return append(m, key[:]...)
}

var errRefused = errors.New("compilationcache: entry refused")

// Get implements Cache.Get.
func (c *authenticatedCache) Get(key Key) (io.ReadCloser, bool, error) {
	content, err := c.read(key)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case errors.Is(err, errRefused):
		if _, canTag := c.auth.Tag(nil); canTag {
			return nil, false, c.files.Delete(key)
		}
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return io.NopCloser(bytes.NewReader(content)), true, nil
}

// read returns the content of a verified entry.
func (c *authenticatedCache) read(key Key) ([]byte, error) {
	// The root refuses a path which leaves the directory, including through a
	// symbolic link swapped in after the check below.
	root, err := os.OpenRoot(c.files.dirPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	name := hex.EncodeToString(key[:])
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	tagSize := int64(c.auth.TagSize())
	if !info.Mode().IsRegular() || info.Size() < tagSize || info.Size() > c.maxSize {
		return nil, errRefused
	}

	f, err := c.open(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// The size is the one checked above: a file which grows meanwhile is cut
	// there. One which shrinks leaves zeros, which the tag does not match.
	size := int(info.Size())
	message := c.message(key, size)
	start := len(message)
	message = message[:start+size]
	_, err = io.ReadFull(f, message[start:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}

	end := len(message) - int(tagSize)
	if !c.auth.Verify(message[:end], message[end:]) {
		return nil, errRefused
	}
	return message[start:end], nil
}

// Add implements Cache.Add. It does nothing if the entry cannot be tagged, or
// would be too large to be read back.
func (c *authenticatedCache) Add(key Key, content io.Reader) error {
	if _, canTag := c.auth.Tag(nil); !canTag {
		return nil
	}
	message := bytes.NewBuffer(c.message(key, 0))
	start := message.Len()
	if _, err := message.ReadFrom(content); err != nil {
		return err
	}
	if int64(message.Len()-start) > c.maxSize-int64(c.auth.TagSize()) {
		return nil
	}
	tag, _ := c.auth.Tag(message.Bytes())
	message.Write(tag)
	return c.files.Add(key, bytes.NewReader(message.Bytes()[start:]))
}

// Delete implements Cache.Delete. Like Add, it does nothing if auth can only
// verify.
func (c *authenticatedCache) Delete(key Key) error {
	if _, canTag := c.auth.Tag(nil); !canTag {
		return nil
	}
	return c.files.Delete(key)
}
