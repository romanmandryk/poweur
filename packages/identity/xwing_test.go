package identity

import (
	"bytes"
	"strings"
	"testing"
)

func TestXWingRoundTripAndSizes(t *testing.T) {
	pk, seed, err := GenerateXWingKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != 1216 || len(seed) != 32 {
		t.Fatalf("sizes: pk %d seed %d", len(pk), len(seed))
	}
	ss, ct, err := XWingEncapsulate(pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != 1120 || len(ss) != 32 {
		t.Fatalf("sizes: ct %d ss %d", len(ct), len(ss))
	}
	got, err := XWingDecapsulate(seed, ct)
	if err != nil || !bytes.Equal(got, ss) {
		t.Fatalf("round trip failed: %v", err)
	}
	ss2, ct2, err := XWingEncapsulate(pk)
	if err != nil || bytes.Equal(ss, ss2) || bytes.Equal(ct, ct2) {
		t.Fatal("encapsulation must be randomized")
	}

	// Tampering either half changes the secret (ML-KEM rejects implicitly;
	// the X25519 half feeds the combiner).
	for _, at := range []int{0, 1087, 1088, 1119} {
		bad := append([]byte{}, ct...)
		bad[at] ^= 1
		if got, err := XWingDecapsulate(seed, bad); err == nil && bytes.Equal(got, ss) {
			t.Fatalf("tamper at %d still yields the shared secret", at)
		}
	}
	// A different recipient gets a different secret.
	_, otherSeed, _ := GenerateXWingKeypair()
	if got, _ := XWingDecapsulate(otherSeed, ct); bytes.Equal(got, ss) {
		t.Fatal("wrong key yields the shared secret")
	}
}

func TestXWingRejectsBadLengths(t *testing.T) {
	pk, seed, _ := GenerateXWingKeypair()
	if _, err := XWingPublicKey(seed[:31]); err == nil {
		t.Fatal("short seed accepted")
	}
	if _, _, err := XWingEncapsulate(pk[:1215]); err == nil {
		t.Fatal("short public key accepted")
	}
	if _, err := XWingDecapsulate(seed, make([]byte, 1119)); err == nil {
		t.Fatal("short ciphertext accepted")
	}
}

func TestXWingPublicKeyText(t *testing.T) {
	pk, _, _ := GenerateXWingKeypair()
	text := FormatXWingPublicKey(pk)
	if !strings.HasPrefix(text, "xwing:") || len(text) != len("xwing:")+1622 {
		t.Fatalf("format: %d chars", len(text))
	}
	for _, in := range []string{text, strings.TrimPrefix(text, "xwing:"), "  " + text + "\n"} {
		got, err := ParseXWingPublicKey(in)
		if err != nil || !bytes.Equal(got, pk) {
			t.Fatalf("parse %q…: %v", in[:12], err)
		}
	}
	// An ML-KEM half with an out-of-range coefficient is refused.
	bad := append([]byte{}, pk...)
	bad[0], bad[1] = 0xff, 0xff
	for _, in := range []string{"xwing:", "xwing:AAAA", FormatXWingPublicKey(pk[:100]), FormatXWingPublicKey(bad), "xwing:!!"} {
		if _, err := ParseXWingPublicKey(in); err == nil {
			t.Fatalf("accepted bad key %q…", in[:min(len(in), 12)])
		}
	}
}
