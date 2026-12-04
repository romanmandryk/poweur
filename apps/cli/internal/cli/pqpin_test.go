package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	idpkg "github.com/poweur/identity"
)

// pqDoc is a signed document for alice.test, with a kem statement for kemSeedByte
// when it is non-zero.
func pqDoc(t *testing.T, kemSeedByte byte) idpkg.IdentityDocument {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	signPub, signPriv, err := idpkg.DeriveSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	encPub, _, _ := idpkg.DeriveEncryptionKey(seed)
	doc := idpkg.NewDocument("alice.test", idpkg.FormatEd25519PublicKey(signPub), idpkg.FormatX25519PublicKey(encPub), "relay.example", nil)
	if kemSeedByte != 0 {
		kemPub, err := idpkg.XWingPublicKey(bytes.Repeat([]byte{kemSeedByte}, 32))
		if err != nil {
			t.Fatal(err)
		}
		st, err := idpkg.NewKEMStatement("alice.test", kemPub, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), signPriv)
		if err != nil {
			t.Fatal(err)
		}
		doc.KEM = &st
	}
	return doc
}

func TestDecidePQPin(t *testing.T) {
	classical, pq, rotated := pqDoc(t, 0), pqDoc(t, 1), pqDoc(t, 2)
	plain := idpkg.Contact{Identity: "alice.test"}

	// Classical contact, classical document: nothing to do.
	if d := decidePQPin(plain, classical, false); d.persist || d.refuse {
		t.Fatalf("classical/classical: %+v", d)
	}

	// First X-Wing key: pinned, persisted, quietly.
	first := decidePQPin(plain, pq, false)
	if first.refuse || !first.persist || !first.contact.PQ || !strings.HasPrefix(first.contact.PinnedKEMKey, "sha256:") || first.message != "" {
		t.Fatalf("first seen: %+v", first)
	}

	// Same key again: unchanged.
	if d := decidePQPin(first.contact, pq, false); d.persist || d.refuse {
		t.Fatalf("unchanged: %+v", d)
	}

	// A new X-Wing key signed by the same identity key: re-pinned with a note.
	re := decidePQPin(first.contact, rotated, false)
	if re.refuse || !re.persist || re.contact.PinnedKEMKey == first.contact.PinnedKEMKey || !strings.Contains(re.message, "new post-quantum key") {
		t.Fatalf("rotated: %+v", re)
	}

	// The key disappears: refused, nothing stored.
	down := decidePQPin(first.contact, classical, false)
	if !down.refuse || down.persist || !strings.Contains(down.message, "REFUSING TO SEND") {
		t.Fatalf("downgrade: %+v", down)
	}

	// --accept-new-key: sent classically, the pq flag cleared.
	accepted := decidePQPin(first.contact, classical, true)
	if accepted.refuse || !accepted.persist || accepted.contact.PQ || accepted.contact.PinnedKEMKey != "" || !strings.Contains(accepted.message, "WARNING") {
		t.Fatalf("accepted downgrade: %+v", accepted)
	}

	// A forged statement (signed by someone else) counts as absent: a
	// downgrade for a pq contact, not a new key.
	forged := pqDoc(t, 3)
	forged.KEM.Signature = pq.KEM.Signature
	if d := decidePQPin(first.contact, forged, false); !d.refuse {
		t.Fatalf("forged statement accepted: %+v", d)
	}
}
