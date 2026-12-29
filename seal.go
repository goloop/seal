package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Limits of one value. They suit database fields: a secret, a note, a
// private key. Larger data belongs in a file encrypted another way.
const (
	// MaxPlaintext is the largest plaintext Seal accepts, in bytes.
	MaxPlaintext = 1 << 20
	// MaxContext is the largest context Seal and Open accept, in bytes.
	MaxContext = 4 << 10
)

const (
	prefix   = "seal1:"
	domain   = "goloop/seal\x00"
	keySize  = 32
	maxKeyID = 32
	overhead = 12 + 16 // nonce and tag
)

// maxBody is the longest encoded body: the largest plaintext with its nonce
// and tag. maxSealed adds the longest header.
var (
	maxBody   = body.EncodedLen(MaxPlaintext + overhead)
	maxSealed = len(prefix) + maxKeyID + 1 + maxBody
)

var (
	body   = base64.RawURLEncoding.Strict()
	stdKey = base64.RawStdEncoding.Strict()
)

var (
	// ErrKey reports a key specification or key id that cannot be used, and
	// an unknown key id in NeedsReseal.
	ErrKey = errors.New("seal: invalid key")

	// ErrContext reports an empty or oversized context.
	ErrContext = errors.New("seal: invalid context")

	// ErrTooLarge reports a plaintext larger than MaxPlaintext.
	ErrTooLarge = errors.New("seal: plaintext too large")

	// ErrOpen reports a value that does not open: not a sealed value, sealed
	// under a key the ring does not hold, sealed for another context, or
	// altered. The cases are not told apart.
	ErrOpen = errors.New("seal: value does not open")
)

// Ring holds the keys that seal and open values. The first key seals; every
// key opens. A Ring is immutable and safe for concurrent use.
type Ring struct {
	active string
	aeads  map[string]cipher.AEAD
	order  []string
}

// Parse builds a ring from a specification of comma-separated id:key
// entries, such as the value of an environment variable:
//
//	k2:base64-key,k1:base64-key
//
// The first entry seals; all of them open. An id is 1 to 32 characters of
// [a-z0-9-] that starts with a letter or digit. A key is 32 bytes in base64,
// standard or URL alphabet, with or without padding. Spaces, tabs and line
// breaks around entries, such as the newline that ends a secret file, and
// empty entries are ignored. A repeated id, or the same key under two ids,
// is an error.
//
// Errors name the entry by position and never include key material.
func Parse(spec string) (*Ring, error) {
	r := &Ring{aeads: map[string]cipher.AEAD{}}
	seen := map[[keySize]byte]bool{}
	n := 0
	for entry := range strings.SplitSeq(spec, ",") {
		n++
		entry = strings.Trim(entry, " \t\r\n")
		if entry == "" {
			continue
		}
		id, encoded, ok := strings.Cut(entry, ":")
		if !ok || !validID(id) {
			return nil, fmt.Errorf("%w: entry %d: want id:base64 with an id of [a-z0-9-]", ErrKey, n)
		}
		key, ok := decodeKey(encoded)
		if !ok {
			return nil, fmt.Errorf("%w: entry %d (%s): want 32 bytes in base64", ErrKey, n, id)
		}
		if _, dup := r.aeads[id]; dup {
			return nil, fmt.Errorf("%w: entry %d: id %s is repeated", ErrKey, n, id)
		}
		if seen[key] {
			return nil, fmt.Errorf("%w: entry %d (%s): the same key is listed under another id", ErrKey, n, id)
		}
		aead, err := newAEAD(key[:])
		if err != nil {
			return nil, fmt.Errorf("%w: entry %d (%s): %v", ErrKey, n, id, err)
		}
		seen[key] = true
		// Keep the id without retaining the original base64 key specification.
		id = strings.Clone(id)
		r.aeads[id] = aead
		r.order = append(r.order, id)
	}
	if len(r.order) == 0 {
		return nil, fmt.Errorf("%w: no key configured", ErrKey)
	}
	r.active = r.order[0]
	return r, nil
}

// NewKey returns a new specification entry "id:base64" holding 32 random
// bytes. During rotation, deploy the new entry last on every process
// before moving it to the front to start sealing with it.
func NewKey(id string) (string, error) {
	if !validID(id) {
		return "", fmt.Errorf("%w: an id is 1 to 32 characters of [a-z0-9-] starting with a letter or digit", ErrKey)
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return id + ":" + base64.StdEncoding.EncodeToString(key), nil
}

// KeyID returns the key id a sealed value names, after checking its syntax.
// The id is not authenticated: only Open proves the value is genuine. Use it
// to find values to reseal, never to trust them.
func KeyID(sealed string) (string, error) {
	id, encoded, err := split(sealed)
	if err != nil {
		return "", err
	}
	// Rotation scans only need the id, even when the value fills a database
	// column, so the body is checked against the alphabet without decoding
	// it. Only the final partial quantum carries bits a strict decoder
	// refuses, and that one is decoded.
	var foreign byte
	rest := encoded
	for len(rest) >= 8 {
		foreign |= alphabet[rest[0]] | alphabet[rest[1]] | alphabet[rest[2]] | alphabet[rest[3]] |
			alphabet[rest[4]] | alphabet[rest[5]] | alphabet[rest[6]] | alphabet[rest[7]]
		rest = rest[8:]
	}
	for i := 0; i < len(rest); i++ {
		foreign |= alphabet[rest[i]]
	}
	if foreign != 0 {
		return "", ErrOpen
	}
	if tail := len(encoded) % 4; tail != 0 {
		var scratch [2]byte
		if _, err := body.Decode(scratch[:], []byte(encoded[len(encoded)-tail:])); err != nil {
			return "", ErrOpen
		}
	}
	return strings.Clone(id), nil
}

// alphabet holds zero for the characters of unpadded base64url and one for
// every other byte.
var alphabet = func() (t [256]byte) {
	for i := range t {
		t[i] = 1
	}
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
		t[c] = 0
	}
	return t
}()

// ActiveKeyID returns the id of the key that seals.
func (r *Ring) ActiveKeyID() string { return r.active }

// KeyIDs returns the ids of all keys in specification order; the first
// one seals.
func (r *Ring) KeyIDs() []string { return append([]string(nil), r.order...) }

// String describes the ring without its keys.
func (r Ring) String() string {
	return fmt.Sprintf("seal.Ring{active: %s, keys: %d}", r.active, len(r.order))
}

// GoString describes the ring without its keys, for %#v.
func (r Ring) GoString() string { return r.String() }

// Seal encrypts plaintext with the active key and binds it to context.
//
// The context names where the value lives, such as "users.note", so a value
// copied into another field does not open. To keep a value from moving
// between rows or owners too, include a stable row or owner id in it, with
// an unambiguous separator. The context is required and is not stored: Open
// must be given the same bytes.
//
// The result is "seal1:<key id>:<base64url>", safe to store in a text
// column. An empty plaintext is sealed like any other.
func (r *Ring) Seal(context, plaintext []byte) (string, error) {
	if len(context) == 0 || len(context) > MaxContext {
		return "", ErrContext
	}
	if len(plaintext) > MaxPlaintext {
		return "", ErrTooLarge
	}
	aead, ok := r.aeads[r.active]
	if !ok {
		return "", fmt.Errorf("%w: the ring holds no key; build it with Parse", ErrKey)
	}
	out := aead.Seal(nil, nil, plaintext, additional(r.active, context))
	// Encoding in whole quanta through a small scratch buffer builds the
	// string in place, without a second copy of the value.
	var b strings.Builder
	b.Grow(len(prefix) + len(r.active) + 1 + body.EncodedLen(len(out)))
	b.WriteString(prefix)
	b.WriteString(r.active)
	b.WriteByte(':')
	const quanta = 768
	var scratch [quanta / 3 * 4]byte
	for len(out) > 0 {
		n := min(quanta, len(out))
		body.Encode(scratch[:], out[:n])
		b.Write(scratch[:body.EncodedLen(n)])
		out = out[n:]
	}
	return b.String(), nil
}

// Open decrypts a value sealed for context by any key of the ring. Every
// failure is ErrOpen and returns no plaintext, except an invalid context,
// which is ErrContext.
func (r *Ring) Open(context []byte, sealed string) ([]byte, error) {
	if len(context) == 0 || len(context) > MaxContext {
		return nil, ErrContext
	}
	id, encoded, err := split(sealed)
	if err != nil {
		return nil, ErrOpen
	}
	aead, ok := r.aeads[id]
	if !ok {
		return nil, ErrOpen
	}
	raw, err := body.DecodeString(encoded)
	if err != nil {
		return nil, ErrOpen
	}
	plain, err := aead.Open(raw[:0], nil, raw, additional(id, context))
	if err != nil {
		return nil, ErrOpen
	}
	if len(plain) == 0 {
		return nil, nil
	}
	return plain[:len(plain):len(plain)], nil
}

// NeedsReseal reports whether a sealed value names a key of the ring other
// than the active one. It returns ErrOpen for a value that is not well
// formed and ErrKey for one naming a key the ring does not hold.
//
// The answer only selects candidates: reseal a value after Open succeeds,
// and write it back only if the stored value has not changed meanwhile.
func (r *Ring) NeedsReseal(sealed string) (bool, error) {
	id, err := KeyID(sealed)
	if err != nil {
		return false, err
	}
	if _, ok := r.aeads[id]; !ok {
		return false, fmt.Errorf("%w: unknown key id %s", ErrKey, id)
	}
	return id != r.active, nil
}

// split checks the header and body bounds. Callers decode the body with
// strict raw base64url. Its decoder ignores line breaks, so reject them here.
func split(sealed string) (string, string, error) {
	if len(sealed) > maxSealed || !strings.HasPrefix(sealed, prefix) {
		return "", "", ErrOpen
	}
	id, encoded, ok := strings.Cut(sealed[len(prefix):], ":")
	if !ok || !validID(id) || len(encoded) < body.EncodedLen(overhead) ||
		len(encoded) > maxBody || strings.IndexByte(encoded, '\n') >= 0 || strings.IndexByte(encoded, '\r') >= 0 {
		return "", "", ErrOpen
	}
	return id, encoded, nil
}

// additional builds the authenticated data: a domain tag, the header of the
// value and the caller's context. Binding the header means a value cannot be
// relabelled with another key id or format version.
func additional(id string, context []byte) []byte {
	b := make([]byte, 0, len(domain)+len(prefix)+len(id)+1+len(context))
	b = append(b, domain+prefix...)
	b = append(b, id...)
	b = append(b, ':')
	return append(b, context...)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// decodeKey accepts a 32-byte key in any of the four base64 forms: 43
// characters without padding or 44 with it. Line breaks, which the decoders
// would skip, and non-zero trailing bits are refused.
func decodeKey(s string) (key [keySize]byte, ok bool) {
	s = strings.TrimSuffix(s, "=")
	if len(s) != 43 || strings.ContainsAny(s, "\r\n") {
		return key, false
	}
	enc := stdKey
	if strings.ContainsAny(s, "-_") {
		enc = body
	}
	n, err := enc.Decode(key[:], []byte(s))
	return key, err == nil && n == keySize
}

// validID reports whether id is 1 to 32 characters of [a-z0-9-] starting
// with a letter or digit.
func validID(id string) bool {
	if len(id) == 0 || len(id) > maxKeyID || id[0] == '-' {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
