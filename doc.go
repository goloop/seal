// Package seal encrypts small values a database must hold, such as provider
// keys, access tokens and private notes, so a copy of the database or a
// backup alone does not reveal them.
//
// Values are sealed with AES-256-GCM under a ring of named keys that lives
// outside the database, typically in an environment variable. The first key
// seals; every key opens, so keys rotate without downtime. The package uses
// the standard library alone.
//
// # Sealing
//
//	ring, err := seal.Parse(os.Getenv("DATA_KEYS")) // "k1:base64-key"
//	if err != nil {
//		return err
//	}
//
//	sealed, err := ring.Seal([]byte("users.note"), []byte(note))
//	if err != nil {
//		return err
//	}
//	// sealed is "seal1:k1:..." - store it in a text column
//
//	plain, err := ring.Open([]byte("users.note"), sealed)
//
// The first argument is the context: where the value lives. It is bound into
// the ciphertext and not stored, so a value copied into another field does
// not open. Add a stable row or owner id to it to keep values from moving
// between rows as well.
//
// # Format
//
// A sealed value is
//
//	seal1:<key id>:<base64url without padding of nonce | ciphertext | tag>
//
// with a 12-byte random nonce and a 16-byte tag. The authenticated data is
// the bytes "goloop/seal\x00", the header "seal1:<key id>:" and the context,
// so neither the key id nor the format version can be changed without the
// value failing to open.
//
// # Rotation
//
// Generate a key with NewKey (or the seal command) and add it last, so
// every process can open it before anything seals with it. Then move it to
// the front, reseal values whose NeedsReseal reports true, and remove the
// old key:
//
//	"k1:...,k2:..."  // deployed everywhere first
//	"k2:...,k1:..."  // k2 seals, both open
//	"k2:..."         // once nothing uses k1
//
// # Limits
//
// A plaintext may hold up to MaxPlaintext bytes and a context up to
// MaxContext. With random nonces one key should seal no more than 2^32
// values in total, across all processes; rotate well before that.
package seal
