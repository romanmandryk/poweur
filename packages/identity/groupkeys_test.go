package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func groupKeyFixture(t *testing.T) (ed25519.PrivateKey, map[string][2][]byte) {
	t.Helper()
	_, groupKey, _ := ed25519.GenerateKey(nil)
	people := map[string][2][]byte{}
	for _, id := range []string{"atlas.poweur.net", "bob.poweur.net", "carol.example.org"} {
		pub, priv, err := GenerateX25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		people[id] = [2][]byte{pub, priv}
	}
	return groupKey, people
}

func recipientsOf(people map[string][2][]byte, ids ...string) map[string][]byte {
	out := map[string][]byte{}
	for _, id := range ids {
		out[id] = people[id][0]
	}
	return out
}

func TestGroupKeyringRoundTripAndHistory(t *testing.T) {
	groupKey, people := groupKeyFixture(t)
	ring1, key1, err := NewGroupKeyring("atlas.poweur.net", 1, recipientsOf(people, "atlas.poweur.net", "bob.poweur.net", "carol.example.org"), nil, "2026-09-30T00:00:00Z")
	if err != nil || ring1.Sign(groupKey) != nil {
		t.Fatal(err)
	}
	// Carol leaves: epoch 2 is sealed to the rest and carries epoch 1.
	ring2, key2, err := NewGroupKeyring("atlas.poweur.net", 2, recipientsOf(people, "atlas.poweur.net", "bob.poweur.net"), []GroupEpochKey{key1}, "2026-09-30T01:00:00Z")
	if err != nil || ring2.Sign(groupKey) != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ring2)
	parsed, err := ParseGroupKeyring(raw)
	if err != nil || parsed.VerifySignature(groupKey.Public().(ed25519.PublicKey)) != nil {
		t.Fatalf("parse/verify: %v", err)
	}
	keys, err := parsed.Open("bob.poweur.net", people["bob.poweur.net"][1], nil)
	if err != nil || len(keys) != 2 || keys[0].Epoch != 2 || string(keys[0].Private) != string(key2.Private) || keys[1].Epoch != 1 || string(keys[1].Private) != string(key1.Private) {
		t.Fatalf("bob's keys: %v %+v", err, keys)
	}
	if _, err := parsed.Open("carol.example.org", people["carol.example.org"][1], nil); err == nil {
		t.Fatal("a removed member opened the new epoch")
	}
	// A key sealed to one member cannot be opened as another.
	parsed.Sealed["carol.example.org"] = parsed.Sealed["bob.poweur.net"]
	if _, err := parsed.Open("carol.example.org", people["carol.example.org"][1], nil); err == nil {
		t.Fatal("a copied seal opened for another recipient")
	}
}

func TestGroupKeyringRejectsTampering(t *testing.T) {
	groupKey, people := groupKeyFixture(t)
	ring, _, _ := NewGroupKeyring("atlas.poweur.net", 3, recipientsOf(people, "bob.poweur.net"), nil, "2026-09-30T00:00:00Z")
	if err := ring.Sign(groupKey); err != nil {
		t.Fatal(err)
	}
	pub := groupKey.Public().(ed25519.PublicKey)
	for name, mutate := range map[string]func(*GroupKeyring){
		"epoch":     func(k *GroupKeyring) { k.Epoch = 4 },
		"public":    func(k *GroupKeyring) { k.Public = ring.Sealed["bob.poweur.net"].EphemeralPublicKey },
		"recipient": func(k *GroupKeyring) { k.Sealed["mallory.poweur.net"] = k.Sealed["bob.poweur.net"] },
	} {
		copyRing := ring
		copyRing.Sealed = map[string]SealedPayload{}
		for k, v := range ring.Sealed {
			copyRing.Sealed[k] = v
		}
		mutate(&copyRing)
		if copyRing.VerifySignature(pub) == nil {
			t.Fatalf("%s: tampered keyring verified", name)
		}
	}
	doc := ring.PublicDocument()
	if err := doc.Sign(groupKey); err != nil || doc.VerifySignature(pub) != nil {
		t.Fatalf("public doc: %v", err)
	}
	doc.Epoch = 9
	if doc.VerifySignature(pub) == nil {
		t.Fatal("tampered public doc verified")
	}
	bad := GroupKeyring{Version: 2, Group: "atlas.poweur.net", Epoch: 2, Public: ring.Public, Sealed: ring.Sealed,
		Previous: []GroupPreviousKey{{Epoch: 2, Public: ring.Public}}}
	if bad.Validate() == nil {
		t.Fatal("an earlier epoch not below the current one validated")
	}
}

// EPIC-032 T7: a keyring issued now is version 2 with an X-Wing epoch key.
// Members with X-Wing keys get seal v2, and earlier epochs, X25519 ones
// from a version 1 keyring included, are re-sealed v2 to it. With every
// recipient post-quantum, no epoch key is reachable through a v1 seal.
func TestGroupKeyringMovesToXWing(t *testing.T) {
	groupKey, people := groupKeyFixture(t)
	// Epoch 1 as issued before EPIC-032: an X25519 key, sealed v1.
	oldPub, oldPriv, _ := GenerateX25519Keypair()
	epoch1 := GroupEpochKey{Epoch: 1, Public: oldPub, Private: oldPriv}
	kem := map[string][]byte{}
	recipients := map[string][]byte{}
	for _, id := range []string{"atlas.poweur.net", "bob.poweur.net"} {
		pub, seed, err := GenerateXWingKeypair()
		if err != nil {
			t.Fatal(err)
		}
		kem[id], recipients[id] = seed, pub
	}
	recipients["carol.example.org"] = people["carol.example.org"][0] // no X-Wing key yet
	ring, key2, err := NewGroupKeyring("atlas.poweur.net", 2, recipients, []GroupEpochKey{epoch1}, "2026-12-06T00:00:00Z")
	if err != nil || ring.Sign(groupKey) != nil {
		t.Fatal(err)
	}
	if ring.Version != 2 || !key2.PostQuantum() || !isSealV2(ring.Previous[0].Sealed) ||
		!isSealV2(ring.Sealed["bob.poweur.net"]) || !isSealV2(ring.Sealed["atlas.poweur.net"]) || isSealV2(ring.Sealed["carol.example.org"]) {
		t.Fatalf("keyring seals: %+v", ring)
	}
	if doc := ring.PublicDocument(); doc.Version != 2 || doc.Sign(groupKey) != nil || doc.VerifySignature(groupKey.Public().(ed25519.PublicKey)) != nil {
		t.Fatal("version 2 public document")
	}
	raw, _ := json.Marshal(ring)
	parsed, err := ParseGroupKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := parsed.Open("bob.poweur.net", nil, kem["bob.poweur.net"])
	if err != nil || len(keys) != 2 || string(keys[0].Private) != string(key2.Private) || string(keys[1].Private) != string(oldPriv) || keys[1].PostQuantum() {
		t.Fatalf("bob's keys: %v %+v", err, keys)
	}
	if _, err := parsed.Open("bob.poweur.net", people["bob.poweur.net"][1], nil); err == nil {
		t.Fatal("a v2 member seal opened without the X-Wing seed")
	}
	carol, err := parsed.Open("carol.example.org", people["carol.example.org"][1], nil)
	if err != nil || len(carol) != 2 {
		t.Fatalf("a classical member opens through v1: %v", err)
	}
	// A v2 group key opens what is sealed to it, and the next epoch carries it.
	sealed, err := SealV2(key2.Public, []byte("node key"), GroupKeyDomain, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenSealV2(keys[0].Private, sealed, GroupKeyDomain, []byte("test")); err != nil || string(got) != "node key" {
		t.Fatalf("open with the epoch seed: %v", err)
	}
	ring3, _, err := NewGroupKeyring("atlas.poweur.net", 3, recipients, keys, "2026-12-06T01:00:00Z")
	if err != nil || len(ring3.Previous) != 2 {
		t.Fatalf("epoch 3: %v", err)
	}
	if opened, err := ring3.Open("atlas.poweur.net", nil, kem["atlas.poweur.net"]); err != nil || len(opened) != 3 {
		t.Fatalf("the group opens all epochs: %v", err)
	}
}
