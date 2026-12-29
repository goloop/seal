package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func seq(n int, from byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

func ring(t testing.TB, spec string) *Ring {
	t.Helper()
	r, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func spec(id string, key []byte) string {
	return id + ":" + base64.StdEncoding.EncodeToString(key)
}

// TestVector pins the format: key 00..1f, nonce 00..0b, key id k1,
// context "users.note", plaintext "abc".
const vector = "seal1:k1:AAECAwQFBgcICQoLJmC1F861tOVFkCw9icuTSA9USg"

func TestVector(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 0)))
	plain, err := r.Open([]byte("users.note"), vector)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "abc" {
		t.Fatalf("plain = %q", plain)
	}

	// Rebuild the vector from the construction itself.
	block, _ := aes.NewCipher(seq(32, 0))
	gcm, _ := cipher.NewGCM(block)
	nonce := seq(12, 0)
	out := gcm.Seal(append([]byte(nil), nonce...), nonce, []byte("abc"),
		[]byte("goloop/seal\x00seal1:k1:users.note"))
	if got := "seal1:k1:" + base64.RawURLEncoding.EncodeToString(out); got != vector {
		t.Fatalf("construction = %s", got)
	}
}

func TestRoundTrip(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 1)))
	ctx := []byte("users.note")
	for _, plain := range [][]byte{{}, []byte("x"), []byte("hello, world"), seq(256, 0), bytes.Repeat([]byte{0xff}, MaxPlaintext)} {
		sealed, err := r.Seal(ctx, plain)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(sealed, "seal1:k1:") {
			t.Fatalf("sealed = %.20s", sealed)
		}
		got, err := r.Open(ctx, sealed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatal("round trip changed the plaintext")
		}
	}
}

func TestRandomNonce(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 1)))
	a, _ := r.Seal([]byte("c"), []byte("same"))
	b, _ := r.Seal([]byte("c"), []byte("same"))
	if a == b {
		t.Fatal("two seals of the same value are equal")
	}
}

func TestOpenRefuses(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 0)))
	other := ring(t, spec("k1", seq(32, 1)))
	tampered := []byte(vector)
	tampered[len(tampered)-3] ^= 1

	cases := map[string]struct {
		r      *Ring
		ctx    string
		sealed string
	}{
		"other key bytes":   {other, "users.note", vector},
		"other context":     {r, "users.name", vector},
		"tampered":          {r, "users.note", string(tampered)},
		"relabelled id":     {ring(t, spec("k2", seq(32, 0))), "users.note", strings.Replace(vector, "k1", "k2", 1)},
		"other version":     {r, "users.note", strings.Replace(vector, "seal1", "seal2", 1)},
		"empty":             {r, "users.note", ""},
		"no body":           {r, "users.note", "seal1:k1:"},
		"short body":        {r, "users.note", "seal1:k1:AAEC"},
		"padding":           {r, "users.note", vector + "=="},
		"newline":           {r, "users.note", vector[:20] + "\n" + vector[20:]},
		"std alphabet":      {r, "users.note", strings.NewReplacer("-", "+", "_", "/").Replace(vector) + "+"},
		"bad id":            {r, "users.note", "seal1:K1:" + vector[9:]},
		"unknown id":        {r, "users.note", "seal1:k9:" + vector[9:]},
		"plain text":        {r, "users.note", "abc"},
		"too long":          {r, "users.note", "seal1:k1:" + strings.Repeat("A", maxSealed)},
		"trailing bits":     {r, "users.note", vector[:len(vector)-1] + "B"},
		"missing separator": {r, "users.note", "seal1k1" + vector[8:]},
	}
	for name, c := range cases {
		plain, err := c.r.Open([]byte(c.ctx), c.sealed)
		if !errors.Is(err, ErrOpen) || plain != nil {
			t.Errorf("%s: Open = %q, %v", name, plain, err)
		}
	}
}

func TestContext(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 0)))
	if _, err := r.Seal(nil, []byte("x")); !errors.Is(err, ErrContext) {
		t.Errorf("Seal(nil ctx) = %v", err)
	}
	if _, err := r.Seal(make([]byte, MaxContext+1), []byte("x")); !errors.Is(err, ErrContext) {
		t.Errorf("Seal(big ctx) = %v", err)
	}
	if _, err := r.Open(nil, vector); !errors.Is(err, ErrContext) {
		t.Errorf("Open(nil ctx) = %v", err)
	}
	if _, err := r.Seal(make([]byte, MaxContext), []byte("x")); err != nil {
		t.Errorf("Seal(max ctx) = %v", err)
	}
	if _, err := r.Seal([]byte("c"), make([]byte, MaxPlaintext+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Seal(big) = %v", err)
	}
}

func TestRotation(t *testing.T) {
	k1, k2 := spec("k1", seq(32, 0)), spec("k2", seq(32, 100))
	old := ring(t, k1)
	sealed, _ := old.Seal([]byte("c"), []byte("secret"))

	both := ring(t, k2+","+k1)
	if both.ActiveKeyID() != "k2" {
		t.Fatalf("active = %s", both.ActiveKeyID())
	}
	if got := fmt.Sprint(both.KeyIDs()); got != "[k2 k1]" {
		t.Fatalf("KeyIDs = %s", got)
	}
	if plain, err := both.Open([]byte("c"), sealed); err != nil || string(plain) != "secret" {
		t.Fatalf("Open old = %q, %v", plain, err)
	}
	if need, err := both.NeedsReseal(sealed); !need || err != nil {
		t.Fatalf("NeedsReseal old = %v, %v", need, err)
	}
	fresh, _ := both.Seal([]byte("c"), []byte("secret"))
	if need, err := both.NeedsReseal(fresh); need || err != nil {
		t.Fatalf("NeedsReseal fresh = %v, %v", need, err)
	}
	if id, _ := KeyID(fresh); id != "k2" {
		t.Fatalf("KeyID = %s", id)
	}

	// Once k1 is dropped, its values no longer open.
	only := ring(t, k2)
	if _, err := only.Open([]byte("c"), sealed); !errors.Is(err, ErrOpen) {
		t.Fatalf("Open after drop = %v", err)
	}
	if _, err := only.NeedsReseal(sealed); !errors.Is(err, ErrKey) {
		t.Fatalf("NeedsReseal after drop = %v", err)
	}
	if _, err := only.NeedsReseal("garbage"); !errors.Is(err, ErrOpen) {
		t.Fatalf("NeedsReseal garbage = %v", err)
	}
	if _, err := KeyID("garbage"); !errors.Is(err, ErrOpen) {
		t.Fatalf("KeyID garbage = %v", err)
	}
}

func TestParse(t *testing.T) {
	key := seq(32, 7)
	forms := []string{
		base64.StdEncoding.EncodeToString(key),
		base64.URLEncoding.EncodeToString(key),
		base64.RawStdEncoding.EncodeToString(key),
		base64.RawURLEncoding.EncodeToString(key),
	}
	for _, f := range forms {
		if _, err := Parse(" k1:" + f + " , "); err != nil {
			t.Errorf("Parse(%s) = %v", f, err)
		}
	}
	std := forms[0]
	bad := []string{
		"",
		" , ",
		"k1",
		"k1:",
		":" + std,
		"K1:" + std,
		"-k:" + std,
		"k_1:" + std,
		strings.Repeat("a", 33) + ":" + std,
		"k1:" + base64.StdEncoding.EncodeToString(seq(16, 0)),
		"k1:" + base64.StdEncoding.EncodeToString(seq(33, 0)),
		"k1:" + std[:20] + "\n" + std[20:],
		"k1:not base64!",
		"k1:" + std + ",k1:" + base64.StdEncoding.EncodeToString(seq(32, 9)),
		"k1:" + std + ",k2:" + forms[3],
	}
	for _, s := range bad {
		r, err := Parse(s)
		if !errors.Is(err, ErrKey) || r != nil {
			t.Errorf("Parse(%q) = %v, %v", s, r, err)
		}
		if err != nil && strings.Contains(err.Error(), std[:12]) {
			t.Errorf("error leaks key material: %v", err)
		}
	}
	if _, err := Parse(strings.Repeat("a", 32) + ":" + std); err != nil {
		t.Errorf("32-character id: %v", err)
	}
	if _, err := Parse(" ,k1:" + std + ",,bad"); !errors.Is(err, ErrKey) || !strings.Contains(err.Error(), "entry 4") {
		t.Errorf("entry position after empty entries: %v", err)
	}
}

func TestNewKey(t *testing.T) {
	entry, err := NewKey("k2")
	if err != nil {
		t.Fatal(err)
	}
	r := ring(t, entry)
	if r.ActiveKeyID() != "k2" {
		t.Fatal(r.ActiveKeyID())
	}
	if _, err := NewKey("Bad"); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	other, _ := NewKey("k2")
	if other == entry {
		t.Fatal("two new keys are equal")
	}
}

func TestStringHidesKeys(t *testing.T) {
	key := seq(32, 0x41) // printable bytes
	r := ring(t, spec("k1", key))
	for _, v := range []any{r, *r} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(format, v); got != "seal.Ring{active: k1, keys: 1}" {
				t.Errorf("format %s did not redact the ring", format)
			}
		}
	}
}

func TestConcurrent(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 0)))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := []byte(fmt.Sprintf("row.%d", i))
			for j := 0; j < 100; j++ {
				s, err := r.Seal(ctx, []byte("v"))
				if err != nil {
					t.Error(err)
					return
				}
				if p, err := r.Open(ctx, s); err != nil || string(p) != "v" {
					t.Error("concurrent round trip failed")
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzOpen(f *testing.F) {
	r := ring(f, spec("k1", seq(32, 0)))
	f.Add([]byte("users.note"), vector)
	f.Add([]byte("x"), "seal1:k1:")
	f.Add([]byte("x"), "seal1::AAAA")
	f.Fuzz(func(t *testing.T, ctx []byte, sealed string) {
		plain, err := r.Open(ctx, sealed)
		if err != nil && plain != nil {
			t.Fatal("plaintext returned with an error")
		}
		if err == nil {
			again, err := r.Seal(ctx, plain)
			if err != nil {
				t.Fatal(err)
			}
			if p, err := r.Open(ctx, again); err != nil || !bytes.Equal(p, plain) {
				t.Fatal("reseal round trip failed")
			}
		}
		id, idErr := KeyID(sealed)
		need, resealErr := r.NeedsReseal(sealed)
		// KeyID checks the body without decoding it and must agree with
		// the strict decoder Open uses.
		if _, encoded, splitErr := split(sealed); splitErr == nil {
			if _, decodeErr := body.DecodeString(encoded); (decodeErr == nil) != (idErr == nil) {
				t.Fatalf("KeyID and the decoder disagree: %v, %v", idErr, decodeErr)
			}
		} else if idErr == nil {
			t.Fatal("KeyID accepted a value with a bad header")
		}
		switch {
		case idErr != nil:
			if !errors.Is(resealErr, ErrOpen) || err == nil {
				t.Fatal("malformed value passed a ring check")
			}
		case id != r.ActiveKeyID():
			if !errors.Is(resealErr, ErrKey) || err == nil {
				t.Fatal("unknown key passed a ring check")
			}
		case need || resealErr != nil:
			t.Fatal("value naming the only key marked for rotation")
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add(spec("k1", seq(32, 0)))
	f.Add("k1:AAAA,k2:BBBB")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if (r == nil) == (err == nil) {
			t.Fatal("Parse must return a ring or an error")
		}
		if r != nil && !validID(r.ActiveKeyID()) {
			t.Fatal("invalid active id")
		}
	})
}

func BenchmarkSeal(b *testing.B) {
	r := ring(b, spec("k1", seq(32, 0)))
	ctx, plain := []byte("users.note"), seq(256, 0)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = r.Seal(ctx, plain)
	}
}

func BenchmarkOpen(b *testing.B) {
	r := ring(b, spec("k1", seq(32, 0)))
	ctx := []byte("users.note")
	sealed, _ := r.Seal(ctx, seq(256, 0))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = r.Open(ctx, sealed)
	}
}

func BenchmarkKeyID(b *testing.B) {
	r := ring(b, spec("k1", seq(32, 0)))
	sealed, err := r.Seal([]byte("note"), make([]byte, MaxPlaintext))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		KeyID(sealed)
	}
}

func TestKeyIDEncoding(t *testing.T) {
	for _, length := range []int{overhead - 1, overhead, 767, 768, 769, 1536} {
		enc := body.EncodeToString(seq(length, 0))
		for _, s := range []string{enc, enc + "=", enc + "A", enc + "B", enc + "\n", "!" + enc[1:]} {
			raw, err := body.DecodeString(s)
			valid := err == nil && len(raw) >= overhead && !strings.ContainsAny(s, "\r\n")
			id, err := KeyID("seal1:k1:" + s)
			if valid && (err != nil || id != "k1") || !valid && (!errors.Is(err, ErrOpen) || id != "") {
				t.Errorf("body length %d: id %q, error %v, valid %t", len(s), id, err, valid)
			}
		}
	}
}

func TestBodyLimit(t *testing.T) {
	key := seq(32, 3)
	for _, id := range []string{"k", strings.Repeat("a", 32)} {
		r := ring(t, spec(id, key))
		ctx := []byte("c")
		max, err := r.Seal(ctx, make([]byte, MaxPlaintext))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Open(ctx, max); err != nil {
			t.Fatalf("%s: Open(max) = %v", id, err)
		}
		if _, err := KeyID(max); err != nil {
			t.Fatalf("%s: KeyID(max) = %v", id, err)
		}

		// A value one plaintext byte too long, sealed by hand under the
		// same key, is refused before decoding, whatever the id length.
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCMWithRandomNonce(block)
		out := gcm.Seal(nil, nil, make([]byte, MaxPlaintext+1), []byte("goloop/seal\x00seal1:"+id+":c"))
		big := "seal1:" + id + ":" + base64.RawURLEncoding.EncodeToString(out)
		if _, err := r.Open(ctx, big); !errors.Is(err, ErrOpen) {
			t.Fatalf("%s: Open(max+1) = %v", id, err)
		}
		if _, err := KeyID(big); !errors.Is(err, ErrOpen) {
			t.Fatalf("%s: KeyID(max+1) = %v", id, err)
		}
	}
}

func TestZeroRing(t *testing.T) {
	var r Ring
	if _, err := r.Seal([]byte("c"), []byte("x")); !errors.Is(err, ErrKey) {
		t.Fatalf("zero Seal = %v", err)
	}
	if _, err := r.Open([]byte("c"), vector); !errors.Is(err, ErrOpen) {
		t.Fatalf("zero Open = %v", err)
	}
}

func TestParseAlphabets(t *testing.T) {
	// 0xfb 0xff encode to "+/" in the standard alphabet and "-_" in the URL one.
	key := bytes.Repeat([]byte{0xfb, 0xff}, 16)
	std := base64.StdEncoding.EncodeToString(key)
	url := base64.URLEncoding.EncodeToString(key)
	if !strings.ContainsAny(std, "+/") || !strings.ContainsAny(url, "-_") {
		t.Fatal("key does not tell the alphabets apart")
	}
	for i, s := range []string{std, url, strings.TrimRight(std, "="), strings.TrimRight(url, "=")} {
		r, err := Parse(fmt.Sprintf("k%d:%s", i, s))
		if err != nil {
			t.Fatalf("form %d: %v", i, err)
		}
		if _, err := r.Seal([]byte("c"), []byte("x")); err != nil {
			t.Fatalf("form %d: %v", i, err)
		}
	}
	// The forms decode to the same bytes.
	a := ring(t, "k0:"+std)
	b := ring(t, "k0:"+strings.TrimRight(url, "="))
	sealed, _ := a.Seal([]byte("c"), []byte("same"))
	if p, err := b.Open([]byte("c"), sealed); err != nil || string(p) != "same" {
		t.Fatalf("alphabets decode differently: %v", err)
	}
	// Mixed alphabets in one key are refused.
	mixed := strings.Replace(std, "+", "-", 1)
	if _, err := Parse("k1:" + mixed); !errors.Is(err, ErrKey) {
		t.Fatalf("mixed alphabets = %v", err)
	}
	// A long entry is refused before decoding.
	if _, err := Parse("k1:" + strings.Repeat("A", 1<<20)); !errors.Is(err, ErrKey) {
		t.Fatalf("long key = %v", err)
	}
}

func TestOversizedKeyAllocs(t *testing.T) {
	long := strings.Repeat("A", 1<<20)
	allocs := testing.AllocsPerRun(10, func() { decodeKey(long) })
	if allocs != 0 {
		t.Fatalf("oversized key decoding allocated %.0f times", allocs)
	}
}

func TestParseLineBreaks(t *testing.T) {
	std := base64.StdEncoding.EncodeToString(seq(32, 7))
	other := base64.StdEncoding.EncodeToString(seq(32, 9))
	// A secret file usually ends with a newline, and a list may be kept one
	// entry per line.
	for _, s := range []string{"k1:" + std + "\n", "k1:" + std + "\r\n", "\n k1:" + std + ",\n\tk2:" + other + "\n", "k1:" + std + ",\n"} {
		if _, err := Parse(s); err != nil {
			t.Errorf("Parse(%q) = %v", s, err)
		}
	}
	for _, s := range []string{"k1:\n" + std, "k1\n:" + std, "k1:" + std[:10] + "\r\n" + std[10:]} {
		if _, err := Parse(s); !errors.Is(err, ErrKey) {
			t.Errorf("Parse(%q) = %v", s, err)
		}
	}
}

func TestSealSizes(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 0)))
	ctx := []byte("users.note")
	for _, n := range []int{0, 1, 2, 3, 739, 740, 741, 767, 768, 769, 1535, 1536, 1537, 5000, MaxPlaintext} {
		plain := seq(n, 3)
		sealed, err := r.Seal(ctx, plain)
		if err != nil {
			t.Fatal(n, err)
		}
		if want := len(prefix) + 3 + body.EncodedLen(n+overhead); len(sealed) != want {
			t.Fatalf("size %d: sealed length %d, want %d", n, len(sealed), want)
		}
		raw, err := body.DecodeString(sealed[len(prefix)+3:])
		if err != nil || len(raw) != n+overhead {
			t.Fatalf("size %d: body does not decode: %v", n, err)
		}
		got, err := r.Open(ctx, sealed)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: %v", n, err)
		}
		if id, err := KeyID(sealed); err != nil || id != "k1" {
			t.Fatalf("size %d: KeyID = %q, %v", n, id, err)
		}
	}
}

func TestKeyIDBody(t *testing.T) {
	r := ring(t, spec("k1", seq(32, 0)))
	for _, n := range []int{0, 1, 2, 7, 8, 9, 100} {
		sealed, _ := r.Seal([]byte("note"), seq(n, 1))
		start := len(prefix) + 3
		for _, at := range []int{start, start + 7, start + 8, len(sealed) - 9, len(sealed) - 2, len(sealed) - 1} {
			for _, c := range []byte{'+', '/', '=', ' ', '\n', '\r', 0, 0x80, '.'} {
				bad := []byte(sealed)
				bad[at] = c
				if _, err := KeyID(string(bad)); !errors.Is(err, ErrOpen) {
					t.Fatalf("size %d: byte %q at %d accepted", n, c, at)
				}
				if _, err := r.Open([]byte("note"), string(bad)); !errors.Is(err, ErrOpen) {
					t.Fatalf("size %d: Open accepted byte %q at %d", n, c, at)
				}
			}
		}
	}
}
