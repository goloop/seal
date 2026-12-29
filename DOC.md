# seal - reference

`seal` encrypts small database values with AES-256-GCM under a ring of named
keys. Full English reference; Ukrainian in [DOC.UK.md](DOC.UK.md).

## Contents

- [Model](#model)
- [Keys](#keys)
- [Sealing and opening](#sealing-and-opening)
- [Format](#format)
- [Rotation](#rotation)
- [Errors](#errors)
- [Command line](#command-line)
- [Security notes](#security-notes)
- [Scope](#scope)

## Model

A `Ring` holds one or more AES-256 keys, each under a short id. The first key
seals; every key opens. A sealed value names the key that sealed it, so values
sealed under an older key keep opening while that key stays in the ring. A
`Ring` is immutable after `Parse` and safe for concurrent use.

## Keys

```go
func Parse(spec string) (*Ring, error)
func NewKey(id string) (string, error)

func (r *Ring) ActiveKeyID() string
func (r *Ring) KeyIDs() []string
```

The specification is comma-separated `id:key` entries:

```text
k2:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=,k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
```

- An id is 1 to 32 characters of `[a-z0-9-]` and starts with a letter or digit.
- A key is exactly 32 bytes in base64: standard or URL alphabet, with or
  without padding. Line breaks and non-zero trailing bits are refused.
- Spaces, tabs and line breaks around an entry and empty entries are ignored,
  so a secret file that ends with a newline, or lists one entry per line,
  parses as it is. A line break inside an id or a key is an error.
- A repeated id, or the same key bytes under two ids, is an error.

`Parse` fails with `ErrKey` and never puts key material in the message; it
names the entry by position and, once known, by id. `NewKey` returns a fresh
entry with 32 bytes from `crypto/rand`, in standard base64 with padding.

`KeyIDs` lists ids in specification order. `String` and `GoString` describe a
ring by its active id and key count only, so logging a ring is safe.

## Sealing and opening

```go
func (r *Ring) Seal(context, plaintext []byte) (string, error)
func (r *Ring) Open(context []byte, sealed string) ([]byte, error)
```

`Seal` encrypts `plaintext` with the active key and a fresh random nonce, and
binds it to `context`. Sealing the same plaintext twice gives different
values. An empty plaintext is sealed like any other; how an application
represents a field with no value (`NULL`, `""`) is its own choice.

`Open` accepts any key of the ring. It either returns the plaintext or an
error, never both and never part of it: `ErrContext` for an empty or
oversized context, `ErrOpen` for everything else. A `Ring` that was not built
with `Parse` holds no key: `Seal` returns `ErrKey`.

The context is required, at most `MaxContext` (4 KiB) long, and not stored.
Use a stable name of the field (`"users.note"`) so a value copied into another
field does not open. To keep values from moving between rows or owners too,
include a stable id, joined with a separator that cannot occur in the parts:

```go
ctx := []byte("providers.api_key\x00" + accountID)
```

A plaintext may be at most `MaxPlaintext` (1 MiB).

## Format

```text
seal1:<key id>:<body>
```

`body` is base64url without padding of `nonce (12 bytes) | ciphertext | tag
(16 bytes)`. `Open` accepts only that exact encoding: padding, line breaks,
the standard alphabet and non-zero trailing bits are refused, so every value
has one spelling.

The authenticated data is the concatenation of

1. the bytes `goloop/seal` followed by a zero byte,
2. the header `seal1:<key id>:`,
3. the context.

A value relabelled with another key id or version, or opened with another
context, fails authentication. The test vector: key bytes `00..1f`, nonce
`00..0b`, key id `k1`, context `users.note`, plaintext `abc`:

```text
seal1:k1:AAECAwQFBgcICQoLJmC1F861tOVFkCw9icuTSA9USg
```

## Rotation

```go
func KeyID(sealed string) (string, error)
func (r *Ring) NeedsReseal(sealed string) (bool, error)
```

1. Generate a key and add it **last**: `"k1:...,k2:..."`. `k1` still seals,
   and every process can now open values sealed under `k2`. Deploy this to
   every reader and worker first.
2. Move the new key to the front: `"k2:...,k1:..."`. Now `k2` seals and old
   values still open.
3. Reseal values for which `NeedsReseal` reports true: open, seal, and write
   back only if the stored value has not changed meanwhile (compare the old
   ciphertext or a row version). Check every error before writing.
4. When no row, history table, queue or backup you still need holds a value
   under `k1`, remove it: `"k2:..."`.

Skipping step 1 during a rolling deploy lets an updated process seal values
that processes still on the old specification cannot open.

`KeyID` checks the syntax and returns the id a value names. The id is not
authenticated: it selects candidates, only a successful `Open` proves a value.
`NeedsReseal` returns `ErrOpen` for a malformed value and `ErrKey` for one
naming a key the ring does not hold.

## Errors

| Error | Meaning |
|---|---|
| `ErrKey` | bad specification or id; a value names a key the ring lacks (`NeedsReseal`) |
| `ErrContext` | empty context or one over `MaxContext` |
| `ErrTooLarge` | plaintext over `MaxPlaintext` |
| `ErrOpen` | the value does not open, for any reason |

`Open` does not tell a wrong key from a wrong context or an altered value.

## Command line

```shell
go install github.com/goloop/seal/cmd/seal@latest
seal keygen k2
```

`keygen` prints one entry. There is no reseal command: only the application
knows each value's context, what an empty field means and how to write a row
back safely.

## Security notes

- Keep keys out of the database and its backups; an environment variable or a
  secret manager of the platform is the usual place.
- With random 96-bit nonces one key should seal at most 2^32 values in total,
  counting every process. Rotate long before that.
- The ciphertext length reveals the plaintext length.
- A context that is not unique per row lets a value be swapped with another
  of the same field; add a row or owner id when that matters.

## Scope

`seal` is a value cipher. It is not a secret store, not an envelope encryption
service and not a file encryption tool, and it does not manage keys beyond
parsing them.
