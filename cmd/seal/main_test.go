package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/goloop/seal"
)

func TestKeygen(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"keygen", "k2"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	r, err := seal.Parse(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatal(err)
	}
	if r.ActiveKeyID() != "k2" {
		t.Fatal(r.ActiveKeyID())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"keygen"}, {"reseal", "k1"}, {"keygen", "Bad"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != exitUsage || out.Len() != 0 {
			t.Errorf("%v: exit %d, out %q", args, code, out.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"-h"}, &out, &out); code != exitOK || !strings.Contains(out.String(), "keygen") {
		t.Errorf("help: %d %q", code, out.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteError(t *testing.T) {
	var errOut bytes.Buffer
	if code := run([]string{"keygen", "k1"}, failWriter{}, &errOut); code != exitError || !strings.Contains(errOut.String(), "cannot write") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if code := run([]string{"--help"}, failWriter{}, &errOut); code != exitError {
		t.Fatalf("help write error: exit %d", code)
	}
}

func TestInvalidIDNotEchoed(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"keygen", "SECRET-looking"}, &out, &errOut)
	if strings.Contains(errOut.String(), "SECRET") {
		t.Fatalf("stderr echoes the argument: %q", errOut.String())
	}
}
