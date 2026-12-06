package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEnvelopePQSignature(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	pub, err := PQPublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	canonical := "alice@a.test\nbob@b.test\n2026-12-06T10:00:00Z\npayload\nid:m1"
	sig, err := SignEnvelopePQ(seed, canonical)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelopePQ(pub, canonical, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyEnvelopePQ(pub, canonical+"x", sig); !errors.Is(err, ErrPQSignatureInvalid) {
		t.Fatalf("altered string: %v", err)
	}
	if err := VerifyEnvelopePQ(pub, canonical, ""); !errors.Is(err, ErrPQSignatureMissing) {
		t.Fatalf("missing: %v", err)
	}
	if err := VerifyEnvelopePQ(pub, canonical, "not base64!"); !errors.Is(err, ErrPQSignatureInvalid) {
		t.Fatalf("garbage: %v", err)
	}
	// The identity-statement context does not verify an envelope.
	raw, _ := PQSign(seed, []byte(canonical), "poweur/identity/v1")
	if PQVerify(pub, []byte(canonical), PQContextMessage, raw) {
		t.Fatal("identity-context signature verified as an envelope signature")
	}
}

// EPIC-032 T12 acceptance: an envelope from a sender the recipient pinned as
// post-quantum capable, with only the Ed25519 signature, is refused.
func TestCheckEnvelopePQ(t *testing.T) {
	doc, pqSeed := pqFixture(t, "alice.test")
	pinned, _, _ := CheckContactPQSig(Contact{Identity: "alice.test"}, doc)
	canonical := "alice.test\nbob.test\n2026-12-06T10:00:00Z\nciphertext\nid:m1"
	sig, _ := SignEnvelopePQ(pqSeed, canonical)

	if err := CheckEnvelopePQ(pinned, doc, canonical, sig); err != nil {
		t.Fatalf("hybrid envelope: %v", err)
	}
	if err := CheckEnvelopePQ(pinned, doc, canonical, ""); !errors.Is(err, ErrPQSignatureMissing) {
		t.Fatalf("Ed25519 only from a pinned sender: %v", err)
	}
	if err := CheckEnvelopePQ(pinned, doc, canonical+"x", sig); !errors.Is(err, ErrPQSignatureInvalid) {
		t.Fatalf("altered envelope: %v", err)
	}
	stripped := doc
	stripped.PQ = nil
	if err := CheckEnvelopePQ(pinned, stripped, canonical, sig); !errors.Is(err, ErrPQSigDowngrade) {
		t.Fatalf("document lost its statement: %v", err)
	}
	dnsOnly := IdentityDocument{Identity: "alice.test", PublicKey: doc.PublicKey}
	if err := CheckEnvelopePQ(pinned, dnsOnly, canonical, sig); !errors.Is(err, ErrPQSigDowngrade) {
		t.Fatalf("DNS-only document: %v", err)
	}
	// Unpinned contacts and strangers are not checked.
	if err := CheckEnvelopePQ(Contact{Identity: "alice.test"}, stripped, canonical, ""); err != nil {
		t.Fatalf("unpinned: %v", err)
	}
}

func TestAdoptSignedDocument(t *testing.T) {
	doc, _ := pqFixture(t, "alice.test")
	raw, _ := json.Marshal(doc)
	dnsDoc := IdentityDocument{Version: 1, Identity: "alice.test", PublicKey: doc.PublicKey}
	got, ok := AdoptSignedDocument(dnsDoc, raw, "")
	if !ok || got.PQ == nil {
		t.Fatal("signed copy under the DNS key not adopted")
	}
	kemKey, _, _ := doc.VerifiedKEMKey()
	if _, ok := AdoptSignedDocument(dnsDoc, raw, KEMKeyHash(kemKey)); !ok {
		t.Fatal("matching DNS kemhash refused")
	}
	if _, ok := AdoptSignedDocument(dnsDoc, raw, "other-hash"); ok {
		t.Fatal("adopted against a different DNS kemhash")
	}
	other := dnsDoc
	other.PublicKey = "ed25519:" + strings.Repeat("A", 43)
	if _, ok := AdoptSignedDocument(other, raw, ""); ok {
		t.Fatal("adopted a copy signed by another key")
	}
	tampered := doc
	tampered.Relay = "evil.example"
	traw, _ := json.Marshal(tampered)
	if _, ok := AdoptSignedDocument(dnsDoc, traw, ""); ok {
		t.Fatal("adopted a copy whose signature no longer verifies")
	}
	if _, ok := AdoptSignedDocument(doc, raw, ""); ok {
		t.Fatal("replaced an already signed document")
	}
}
