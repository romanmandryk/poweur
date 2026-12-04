package identity

import (
	"bytes"
	"encoding/base64"
	"testing"
)

var allSealDomains = []string{MessageSealDomain, DriveSealDomain, DriveNameDomain, DriveRecordDomain, GroupKeyDomain, EmailBlobSealDomain, EmailUploadSealDomain, PairingSeedDomain}

func contextFor(domain string) []byte {
	if domain == MessageSealDomain {
		return nil
	}
	return []byte("fixture context for " + domain)
}

func TestSealV2RoundTripEveryDomain(t *testing.T) {
	pk, seed, err := GenerateXWingKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range allSealDomains {
		ctx := contextFor(domain)
		for _, msg := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{0xab}, 70000)} {
			p, err := SealV2(pk, msg, domain, ctx)
			if err != nil {
				t.Fatalf("%s: %v", domain, err)
			}
			enc, _ := base64.RawURLEncoding.DecodeString(p.EphemeralPublicKey)
			nonce, _ := base64.RawURLEncoding.DecodeString(p.Nonce)
			if len(enc) != 1120 || len(nonce) != 12 {
				t.Fatalf("%s: field sizes enc %d nonce %d", domain, len(enc), len(nonce))
			}
			got, err := OpenSealV2(seed, p, domain, ctx)
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("%s: open: %v", domain, err)
			}
		}
	}
}

func TestSealV2DomainRules(t *testing.T) {
	pk, _, _ := GenerateXWingKeypair()
	if _, err := SealV2(pk, []byte("x"), MessageSealDomain, []byte("ctx")); err == nil {
		t.Fatal("message seal accepted context")
	}
	if _, err := SealV2(pk, []byte("x"), DriveSealDomain, nil); err == nil {
		t.Fatal("drive seal accepted empty context")
	}
	if _, err := SealV2(pk, []byte("x"), "poweur/msg/v2", nil); err == nil {
		t.Fatal("unknown domain accepted")
	}
}

func TestSealV2RejectsTamperingAndConfusion(t *testing.T) {
	pk, seed, _ := GenerateXWingKeypair()
	ctx := []byte("node 42")
	p, err := SealV2(pk, []byte("drive secret"), DriveSealDomain, ctx)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(field string, at int) SealedPayload {
		q := p
		ptr := map[string]*string{"ciphertext": &q.Ciphertext, "enc": &q.EphemeralPublicKey, "nonce": &q.Nonce}[field]
		b, _ := base64.RawURLEncoding.DecodeString(*ptr)
		b[at] ^= 1
		*ptr = base64.RawURLEncoding.EncodeToString(b)
		return q
	}
	cases := map[string]func() ([]byte, error){
		"ciphertext":    func() ([]byte, error) { return OpenSealV2(seed, flip("ciphertext", 0), DriveSealDomain, ctx) },
		"ml-kem half":   func() ([]byte, error) { return OpenSealV2(seed, flip("enc", 5), DriveSealDomain, ctx) },
		"x25519 half":   func() ([]byte, error) { return OpenSealV2(seed, flip("enc", 1100), DriveSealDomain, ctx) },
		"nonce":         func() ([]byte, error) { return OpenSealV2(seed, flip("nonce", 3), DriveSealDomain, ctx) },
		"other domain":  func() ([]byte, error) { return OpenSealV2(seed, p, DriveRecordDomain, ctx) },
		"other context": func() ([]byte, error) { return OpenSealV2(seed, p, DriveSealDomain, []byte("node 43")) },
		"short enc": func() ([]byte, error) {
			q := p
			q.EphemeralPublicKey = q.EphemeralPublicKey[:40]
			return OpenSealV2(seed, q, DriveSealDomain, ctx)
		},
		"opened as v1": func() ([]byte, error) { return OpenSeal(seed, p, DriveSealDomain, ctx) },
		"wrong seed": func() ([]byte, error) {
			_, other, _ := GenerateXWingKeypair()
			return OpenSealV2(other, p, DriveSealDomain, ctx)
		},
		"unknown alg":      func() ([]byte, error) { return OpenSealAny("xwing-aes-gcm", nil, seed, p, DriveSealDomain, ctx) },
		"v2 without a key": func() ([]byte, error) { return OpenSealAny(SealAlgorithmV2, seed, nil, p, DriveSealDomain, ctx) },
	}
	for name, open := range cases {
		if got, err := open(); err == nil {
			t.Fatalf("%s: opened (%q)", name, got)
		}
	}

	// A v1 seal is not opened by the v2 path.
	xpub, xpriv, _ := GenerateX25519Keypair()
	v1, _ := Seal(xpub, []byte("old"), DriveSealDomain, ctx)
	if _, err := OpenSealV2(seed, v1, DriveSealDomain, ctx); err == nil {
		t.Fatal("v2 opened a v1 seal")
	}
	// OpenSealAny dispatches by name.
	if got, err := OpenSealAny(SealAlgorithm, xpriv, seed, v1, DriveSealDomain, ctx); err != nil || string(got) != "old" {
		t.Fatalf("v1 via OpenSealAny: %v", err)
	}
	if got, err := OpenSealAny(SealAlgorithmV2, xpriv, seed, p, DriveSealDomain, ctx); err != nil || string(got) != "drive secret" {
		t.Fatalf("v2 via OpenSealAny: %v", err)
	}
}

func BenchmarkSealV2(b *testing.B) {
	pk, _, _ := GenerateXWingKeypair()
	msg := make([]byte, 1024)
	for b.Loop() {
		if _, err := SealV2(pk, msg, MessageSealDomain, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpenSealV2(b *testing.B) {
	pk, seed, _ := GenerateXWingKeypair()
	p, _ := SealV2(pk, make([]byte, 1024), MessageSealDomain, nil)
	for b.Loop() {
		if _, err := OpenSealV2(seed, p, MessageSealDomain, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealV1(b *testing.B) {
	pub, _, _ := GenerateX25519Keypair()
	msg := make([]byte, 1024)
	for b.Loop() {
		if _, err := Seal(pub, msg, MessageSealDomain, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSealForPicksByAdvertisedKey(t *testing.T) {
	xPub, xPriv, _ := GenerateX25519Keypair()
	kemPub, kemSeed, _ := GenerateXWingKeypair()

	alg, p, err := SealFor(RecipientKeys{X25519: xPub}, []byte("hi"), MessageSealDomain, nil)
	if err != nil || alg != SealAlgorithm {
		t.Fatalf("classical: %s %v", alg, err)
	}
	if got, err := OpenSealAny(alg, xPriv, nil, p, MessageSealDomain, nil); err != nil || string(got) != "hi" {
		t.Fatalf("open v1: %v", err)
	}
	alg, p, err = SealFor(RecipientKeys{X25519: xPub, KEM: kemPub}, []byte("hi"), MessageSealDomain, nil)
	if err != nil || alg != SealAlgorithmV2 {
		t.Fatalf("pq: %s %v", alg, err)
	}
	if got, err := OpenSealAny(alg, xPriv, kemSeed, p, MessageSealDomain, nil); err != nil || string(got) != "hi" {
		t.Fatalf("open v2: %v", err)
	}
	if _, _, err := SealFor(RecipientKeys{}, []byte("hi"), MessageSealDomain, nil); err == nil {
		t.Fatal("sealed to nobody")
	}
}
