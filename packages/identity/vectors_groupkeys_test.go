package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

type groupKeyVector struct {
	Name            string         `json:"name"`
	Keyring         GroupKeyring   `json:"keyring"`
	Canonical       string         `json:"canonical"`
	Public          GroupPublicKey `json:"public"`
	PublicCanonical string         `json:"public_canonical"`
	Member          string         `json:"member"`
	MemberPrivate   string         `json:"member_private"`
	// MemberKEMSeed opens seal v2 member keys (version 2 keyrings).
	MemberKEMSeed string `json:"member_kem_seed,omitempty"`
	// Opened are the epoch private keys the member reaches, newest first.
	Opened []groupOpenedKey `json:"opened"`
}

type groupOpenedKey struct {
	Epoch   int    `json:"epoch"`
	Private string `json:"private"`
}

func fixedX25519(fill byte) (pub, priv []byte) {
	priv = bytes.Repeat([]byte{fill}, 32)
	pub, _ = X25519PublicFromPrivate(priv)
	return pub, priv
}

// TestVectors_GroupKeys pins the E24-T3 keyring: canonical strings, the
// signature and the seals, so the TS client opens exactly what Go sealed.
func TestVectors_GroupKeys(t *testing.T) {
	priv := vectorKey()
	pub := priv.Public().(ed25519.PublicKey)
	b64 := base64.RawURLEncoding.EncodeToString
	random := bytes.NewReader(bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, 4096))

	bobPub, bobPriv := fixedX25519(0x11)
	groupEncPub, _ := fixedX25519(0x22)
	epoch1Pub, epoch1Priv := fixedX25519(0x31)
	epoch2Pub, epoch2Priv := fixedX25519(0x32)
	const group = "atlas.poweur.net"

	seal := func(recipient, plaintext, context []byte) SealedPayload {
		out, err := SealWithReader(recipient, plaintext, GroupKeyDomain, context, random)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	ring := GroupKeyring{Version: 1, Group: group, Epoch: 2, Public: b64(epoch2Pub), UpdatedAt: VectorTime,
		Sealed: map[string]SealedPayload{
			"bob.poweur.net": seal(bobPub, epoch2Priv, groupMemberSealContext(group, 2, "bob.poweur.net")),
			group:            seal(groupEncPub, epoch2Priv, groupMemberSealContext(group, 2, group)),
		},
		Previous: []GroupPreviousKey{{Epoch: 1, Public: b64(epoch1Pub), Sealed: seal(epoch2Pub, epoch1Priv, groupPreviousSealContext(group, 1, 2))}},
	}
	if err := ring.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := ring.VerifySignature(pub); err != nil {
		t.Fatal(err)
	}
	opened, err := ring.Open("bob.poweur.net", bobPriv, nil)
	if err != nil || len(opened) != 2 {
		t.Fatalf("open: %v", err)
	}
	doc := ring.PublicDocument()
	if err := doc.Sign(priv); err != nil {
		t.Fatal(err)
	}
	// Version 2 (EPIC-032 T7): an X-Wing epoch key, sealed v2 to bob's X-Wing
	// key, and the X25519 key of epoch 1 re-sealed v2 to it.
	nonceFill := byte(0x70)
	sealV2 := func(recipient, plaintext, context []byte) SealedPayload {
		nonceFill++
		out, err := sealV2Deterministic(recipient, plaintext, GroupKeyDomain, context, bytes.Repeat([]byte{nonceFill}, 64), bytes.Repeat([]byte{nonceFill}, 12))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	bobSeed := bytes.Repeat([]byte{0x12}, 32)
	bobKEM, _ := XWingPublicKey(bobSeed)
	epochSeed := bytes.Repeat([]byte{0x42}, 32)
	epochKEM, _ := XWingPublicKey(epochSeed)
	ringV2 := GroupKeyring{Version: 2, Group: group, Epoch: 2, Public: b64(epochKEM), UpdatedAt: VectorTime,
		Sealed: map[string]SealedPayload{
			"bob.poweur.net": sealV2(bobKEM, epochSeed, groupMemberSealContext(group, 2, "bob.poweur.net")),
			group:            seal(groupEncPub, epochSeed, groupMemberSealContext(group, 2, group)),
		},
		Previous: []GroupPreviousKey{{Epoch: 1, Public: b64(epoch1Pub), Sealed: sealV2(epochKEM, epoch1Priv, groupPreviousSealContext(group, 1, 2))}},
	}
	if err := ringV2.Sign(priv); err != nil {
		t.Fatal(err)
	}
	openedV2, err := ringV2.Open("bob.poweur.net", bobPriv, bobSeed)
	if err != nil || len(openedV2) != 2 {
		t.Fatalf("open v2: %v", err)
	}
	docV2 := ringV2.PublicDocument()
	if err := docV2.Sign(priv); err != nil {
		t.Fatal(err)
	}
	WriteVectors(t, vectorsDir, "group-keys", []groupKeyVector{{
		Name: "two-epochs", Keyring: ring, Canonical: ring.Canonical(), Public: doc, PublicCanonical: doc.Canonical(),
		Member: "bob.poweur.net", MemberPrivate: b64(bobPriv),
		Opened: []groupOpenedKey{{2, b64(opened[0].Private)}, {1, b64(opened[1].Private)}},
	}, {
		Name: "post-quantum", Keyring: ringV2, Canonical: ringV2.Canonical(), Public: docV2, PublicCanonical: docV2.Canonical(),
		Member: "bob.poweur.net", MemberPrivate: b64(bobPriv), MemberKEMSeed: b64(bobSeed),
		Opened: []groupOpenedKey{{2, b64(openedV2[0].Private)}, {1, b64(openedV2[1].Private)}},
	}})
}
