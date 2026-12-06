package drive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	identity "github.com/poweur/identity"
	"golang.org/x/crypto/curve25519"
)

// Shared with packages/client-ts/test/drive-pq.test.ts.
const (
	nodeKEMVectorSeed      = "3482ef36bc209a72c0174d96820e4ad1f052586f015b43056cff2f9e4498c710"
	nodeKEMVectorPublicSHA = "82707b1dec7abf0594a847361d4c1da6c5e21a0609c082ed7ff1d1daa3170115"
)

func TestNodeKEMVector(t *testing.T) {
	nodeKey := bytes.Repeat([]byte{0x42}, 32)
	seed, err := NodeKEMSeed(nodeKey)
	if err != nil || hex.EncodeToString(seed) != nodeKEMVectorSeed {
		t.Fatalf("seed = %x, %v", seed, err)
	}
	pub, _ := NodeKEMPublic(nodeKey)
	if sum := sha256.Sum256(pub); hex.EncodeToString(sum[:]) != nodeKEMVectorPublicSHA {
		t.Fatalf("public key hash = %x", sum)
	}
	if _, err := NodeKEMSeed(nodeKey[:31]); err == nil {
		t.Fatal("short node key accepted")
	}
}

func TestDriveSealsV2(t *testing.T) {
	parent := bytes.Repeat([]byte{1}, 32)
	child := bytes.Repeat([]byte{2}, 32)
	ctx, _ := Context("alice.test", "node", PurposeNodeKey, 1)
	pqPub, _ := NodeKEMPublic(parent)
	x25519Pub, _ := curve25519.X25519(parent, curve25519.Basepoint)

	// v2 to the X-Wing key, v1 to the X25519 key; OpenKey opens both.
	v2, err := SealKey(pqPub, child, ctx)
	if err != nil || !IsPostQuantum(v2) {
		t.Fatalf("v2 seal: %v", err)
	}
	v1, _ := SealKey(x25519Pub, child, ctx)
	if IsPostQuantum(v1) {
		t.Fatal("X25519 seal reported as post-quantum")
	}
	for name, p := range map[string]identity.SealedPayload{"v1": v1, "v2": v2} {
		if got, err := OpenKey(parent, p, ctx); err != nil || !bytes.Equal(got, child) {
			t.Fatalf("%s open: %v", name, err)
		}
		if err := validatePayload(p); err != nil {
			t.Fatalf("%s payload rejected: %v", name, err)
		}
	}
	if _, err := OpenKey(child, v2, ctx); err == nil {
		t.Fatal("v2 opened with the wrong node key")
	}
	if _, err := SealKey(pqPub[:100], child, ctx); err == nil {
		t.Fatal("odd-length recipient accepted")
	}

	// Names and records follow the same rule.
	nameCtx, _ := Context("alice.test", "node", PurposeName, 1)
	sealedName, err := SealName(pqPub, "report.pdf", nameCtx)
	if err != nil || !IsPostQuantum(sealedName) {
		t.Fatalf("name v2: %v", err)
	}
	if got, err := OpenName(parent, sealedName, nameCtx); err != nil || got != "report.pdf" {
		t.Fatalf("open name: %q %v", got, err)
	}
	r := AppendRecord{Format: 1, Drive: "alice.test", Node: "0123456789abcdef0123456789abcdef", Author: "bob.test", Generation: 1, Sequence: 1}
	if err := r.SealContent(pqPub, []byte("guest note")); err != nil {
		t.Fatal(err)
	}
	if !IsPostQuantum(*r.Sealed) {
		t.Fatal("record not sealed v2")
	}
	if got, err := r.OpenContent(parent); err != nil || string(got) != "guest note" {
		t.Fatalf("open record: %q %v", got, err)
	}
}

func TestOpenKeyWithIdentityKEM(t *testing.T) {
	kemPub, kemSeed, err := identity.GenerateXWingKeypair()
	if err != nil {
		t.Fatal(err)
	}
	x, xPriv, _ := identity.GenerateX25519Keypair()
	root := bytes.Repeat([]byte{3}, 32)
	ctx, _ := Context("alice.test", "root", PurposeNodeKey, 1)
	sealed, _ := SealKey(RecipientPublic(identity.RecipientKeys{X25519: x, KEM: kemPub}), root, ctx)
	if !IsPostQuantum(sealed) {
		t.Fatal("identity with a KEM key sealed v1")
	}
	if got, err := OpenKeyWith(Opener{X25519: xPriv, KEM: kemSeed}, sealed, ctx); err != nil || !bytes.Equal(got, root) {
		t.Fatalf("open with identity keys: %v", err)
	}
	if _, err := OpenKeyWith(Opener{X25519: xPriv}, sealed, ctx); err == nil {
		t.Fatal("v2 opened without an X-Wing seed")
	}
	if got := RecipientPublic(identity.RecipientKeys{X25519: x}); !bytes.Equal(got, x) {
		t.Fatal("classical identity should get its X25519 key")
	}
}
