package seal_test

import (
	"errors"
	"fmt"

	"github.com/goloop/seal"
)

// A fixed key for the examples; real keys come from NewKey or the seal
// command and live outside the code.
const keys = "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func Example() {
	ring, err := seal.Parse(keys)
	if err != nil {
		panic(err)
	}

	sealed, err := ring.Seal([]byte("users.note"), []byte("allergic to penicillin"))
	if err != nil {
		panic(err)
	}

	plain, err := ring.Open([]byte("users.note"), sealed)
	fmt.Println(string(plain), err)

	// The same value does not open as another field.
	_, err = ring.Open([]byte("users.name"), sealed)
	fmt.Println(errors.Is(err, seal.ErrOpen))
	// Output:
	// allergic to penicillin <nil>
	// true
}

func ExampleRing_NeedsReseal() {
	old, _ := seal.Parse(keys)
	stored, _ := old.Seal([]byte("tokens.secret"), []byte("s3cr3t"))

	// k2 was deployed last everywhere, then moved to the front.
	ring, err := seal.Parse("k2:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=," + keys)
	if err != nil {
		panic(err)
	}

	ctx := []byte("tokens.secret")
	need, err := ring.NeedsReseal(stored)
	if err != nil {
		panic(err)
	}
	if need {
		plain, err := ring.Open(ctx, stored)
		if err != nil {
			panic(err) // never reseal a value that did not open
		}
		fresh, err := ring.Seal(ctx, plain)
		if err != nil {
			panic(err)
		}
		stored = fresh // write back only if the row still holds the old value
	}
	id, _ := seal.KeyID(stored)
	fmt.Println(id)
	// Output: k2
}

func ExampleNewKey() {
	entry, _ := seal.NewKey("k3")
	ring, _ := seal.Parse(entry)
	fmt.Println(ring.ActiveKeyID())
	// Output: k3
}
