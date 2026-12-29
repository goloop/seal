[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fseal) [![Go Reference](https://pkg.go.dev/badge/github.com/goloop/seal.svg)](https://pkg.go.dev/github.com/goloop/seal) [![License](https://img.shields.io/badge/license-MIT-brightgreen?style=flat)](https://github.com/goloop/seal/blob/v1/LICENSE) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20♥&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# seal

`seal` encrypts small values a database must hold - provider keys, access
tokens, private notes - so a copy of the database or a backup alone does not
reveal them. Values are sealed with AES-256-GCM under a ring of named keys that
lives outside the database, and keys rotate without downtime.

The package has **zero dependencies**: standard library only.

## Features

- **Authenticated encryption** - AES-256-GCM with a random nonce per value; an
  altered value never opens.
- **Bound to its place** - every value is sealed for a context such as
  `users.note`, so a value copied into another field does not open.
- **Key rotation** - the first key seals, every key opens; `NeedsReseal` finds
  the values still under an old key.
- **Text-safe format** - `seal1:<key id>:<base64url>` fits a text column; the
  key id and version are authenticated too.
- **No key leaks** - errors name entries by position, and printing a ring shows
  only its key ids.
- **Command line** - `seal keygen <id>` prints a new key entry.

## Installation

```shell
go get github.com/goloop/seal
go install github.com/goloop/seal/cmd/seal@latest   # optional
```

Requires Go 1.24 or newer.

## Quick start

```shell
$ seal keygen k1
k1:qD3m...=
```

```go
ring, err := seal.Parse(os.Getenv("DATA_KEYS"))
if err != nil {
	log.Fatal(err) // a missing or malformed key stops the start
}

sealed, err := ring.Seal([]byte("users.note"), []byte(note))
if err != nil {
	return err
}
// store sealed ("seal1:k1:...") in a text column

plain, err := ring.Open([]byte("users.note"), sealed)
if err != nil {
	return err
}
```

## Contexts

The context names where a value lives and must be given again to open it. It
is not stored. A field name keeps values from moving between fields; add a
stable row or owner id to keep them from moving between rows:

```go
ctx := []byte("providers.api_key\x00" + accountID)
```

## Rotating keys

```text
DATA_KEYS="k1:..."          # k1 seals and opens
DATA_KEYS="k1:...,k2:..."   # deploy everywhere first: every process can open k2
DATA_KEYS="k2:...,k1:..."   # then k2 seals, both open; reseal old values
DATA_KEYS="k2:..."          # once nothing uses k1
```

```go
need, err := ring.NeedsReseal(stored)
if err != nil || !need {
	return err
}
plain, err := ring.Open(ctx, stored)
if err != nil {
	return err
}
fresh, err := ring.Seal(ctx, plain)
if err != nil {
	return err
}
// write fresh back only if the row still holds stored
```

## Scope

`seal` encrypts and opens values. Where keys come from, what an empty field
means and how rows are rewritten during a rotation stay with the application.
It is not a secret store and not a file encryption tool.

## Documentation

- English reference: [DOC.md](DOC.md)
- Ukrainian reference: [DOC.UK.md](DOC.UK.md)

## License

MIT - see [LICENSE](LICENSE).

## Release v1.0.1

Accepts a key specification that ends with a line break and checks sealed values faster.
