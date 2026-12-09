// Command seal creates keys for the seal package.
//
//	seal keygen k2
//	k2:Zm9vYmFy...
//
// First deploy the new entry as the last key on every process, then move
// it to the front to seal new values. Keep the old keys until every value
// that still needs to open has been resealed.
//
//	DATA_KEYS="k1:...,k2:..."
//	DATA_KEYS="k2:...,k1:..."
//
// Resealing is not offered here: only the application knows the context
// each value was sealed for, what an empty field means and how to write a
// row back without losing a concurrent edit.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/goloop/seal"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

const usage = `usage: seal keygen <id>

Prints a new key entry "id:base64" with 32 random bytes. The id is 1 to 32
characters of [a-z0-9-] starting with a letter or digit.
To rotate, deploy the entry last on every process before moving it to the front.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its edges passed in, so the behaviour can be tested.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		if _, err := fmt.Fprint(stdout, usage); err != nil {
			fmt.Fprintln(stderr, "seal: cannot write help:", err)
			return exitError
		}
		return exitOK
	}
	if len(args) != 2 || args[0] != "keygen" {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	entry, err := seal.NewKey(args[1])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	if _, err := fmt.Fprintln(stdout, entry); err != nil {
		fmt.Fprintln(stderr, "seal: cannot write the key:", err)
		return exitError
	}
	return exitOK
}
