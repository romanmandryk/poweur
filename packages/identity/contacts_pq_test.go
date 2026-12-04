package identity

import (
	"errors"
	"testing"
)

func TestCheckContactPQ(t *testing.T) {
	k1, _, _ := GenerateXWingKeypair()
	k2, _, _ := GenerateXWingKeypair()
	x, _, _ := GenerateX25519Keypair()
	c := Contact{Identity: "bob.test", State: ContactAccepted}

	if _, ch, err := CheckContactPQ(c, RecipientKeys{X25519: x}); err != nil || ch != PQPinUnchanged {
		t.Fatalf("classical contact: %v %v", ch, err)
	}
	c, ch, err := CheckContactPQ(c, RecipientKeys{X25519: x, KEM: k1})
	if err != nil || ch != PQPinFirstSeen || !c.PQ || c.PinnedKEMKey != KEMPin(k1) {
		t.Fatalf("first seen: %+v %v %v", c, ch, err)
	}
	if _, ch, _ := CheckContactPQ(c, RecipientKeys{X25519: x, KEM: k1}); ch != PQPinUnchanged {
		t.Fatal("same key reported as a change")
	}
	c2, ch, err := CheckContactPQ(c, RecipientKeys{X25519: x, KEM: k2})
	if err != nil || ch != PQPinKeyChanged || c2.PinnedKEMKey != KEMPin(k2) {
		t.Fatalf("key change: %v %v", ch, err)
	}
	if _, _, err := CheckContactPQ(c, RecipientKeys{X25519: x}); !errors.Is(err, ErrPQDowngrade) {
		t.Fatalf("downgrade not refused: %v", err)
	}
}

func TestContactPQFieldsRoundTrip(t *testing.T) {
	f := ContactsFile{Version: 1, Contacts: []Contact{{Identity: "bob.test", State: ContactAccepted, PQ: true, PinnedKEMKey: "sha256:abc"}}}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
}
