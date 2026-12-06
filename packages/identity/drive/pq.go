package drive

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"

	identity "github.com/poweur/identity"
	"golang.org/x/crypto/hkdf"
)

// Post-quantum drive seals (PCP-0012, EPIC-032 E32-T6).
//
// A node key stays a random 32-byte secret. Its post-quantum key is the X-Wing
// key whose seed is HKDF(node key, "poweur/drive/node-kem/v1"): X-Wing expands
// that seed one-way, so a quantum attacker who breaks the X25519 half of the
// published X-Wing key learns nothing about the node key or its ML-KEM half.
// The node's plain X25519 public key (x25519(node key)) must not be published
// any more: from it a quantum computer recovers the node key itself.
//
// The wire shape does not change. A sealed field's ephemeral key is 32 bytes
// for seal v1 and the 1120-byte X-Wing encapsulation for seal v2, so the
// length names the scheme and canonical (signed) bytes stay as they were.
// Seals go to whichever key the sealer holds: 32 bytes (X25519) means v1,
// 1216 bytes (X-Wing) means v2. The root's node key and shares to other
// identities are sealed to the identity's own X-Wing key (PCP-0012 §3),
// never to one derived from its X25519 key, which is public.

// NodeKEMSeedInfo is the HKDF info for a node's X-Wing seed.
const NodeKEMSeedInfo = "poweur/drive/node-kem/v1"

// NodeKEMSeed is the X-Wing seed of a node key.
func NodeKEMSeed(nodeKey []byte) ([]byte, error) {
	if len(nodeKey) != 32 {
		return nil, errors.New("node key must be 32 bytes")
	}
	seed := make([]byte, identity.XWingSeedSize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, nodeKey, nil, []byte(NodeKEMSeedInfo)), seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// NodeKEMPublic is the X-Wing public key of a node key: what children are
// sealed to and what shares publish as node_public.
func NodeKEMPublic(nodeKey []byte) ([]byte, error) {
	seed, err := NodeKEMSeed(nodeKey)
	if err != nil {
		return nil, err
	}
	return identity.XWingPublicKey(seed)
}

// Opener holds what opens a sealed field: the X25519 private key for v1 and
// the X-Wing seed for v2.
type Opener struct {
	X25519 []byte
	KEM    []byte
}

// NodeOpener opens fields sealed to a node, under either scheme.
func NodeOpener(nodeKey []byte) Opener {
	seed, _ := NodeKEMSeed(nodeKey)
	return Opener{X25519: nodeKey, KEM: seed}
}

// IsPostQuantum reports whether a sealed field is seal v2.
func IsPostQuantum(p identity.SealedPayload) bool {
	return base64.RawURLEncoding.DecodedLen(len(p.EphemeralPublicKey)) == identity.XWingCiphertextSize
}

// seal seals to an X25519 (v1) or X-Wing (v2) public key, by its length.
func seal(publicKey, plaintext []byte, domain string, context []byte, random io.Reader) (identity.SealedPayload, error) {
	switch len(publicKey) {
	case identity.XWingPublicKeySize:
		return identity.SealV2(publicKey, plaintext, domain, context)
	case 32:
		if random != nil {
			return identity.SealWithReader(publicKey, plaintext, domain, context, random)
		}
		return identity.Seal(publicKey, plaintext, domain, context)
	}
	return identity.SealedPayload{}, errors.New("recipient key must be an X25519 or X-Wing public key")
}

// open opens a v1 or v2 field, by the length of its ephemeral key.
func open(o Opener, payload identity.SealedPayload, domain string, context []byte) ([]byte, error) {
	if IsPostQuantum(payload) {
		if len(o.KEM) != identity.XWingSeedSize {
			return nil, errors.New("post-quantum seal but no X-Wing key to open it")
		}
		return identity.OpenSealV2(o.KEM, payload, domain, context)
	}
	return identity.OpenSeal(o.X25519, payload, domain, context)
}

// RecipientPublic picks what to seal to for an identity's keys: its X-Wing
// key when it publishes one, else its X25519 key.
func RecipientPublic(keys identity.RecipientKeys) []byte {
	if keys.PostQuantum() {
		return keys.KEM
	}
	return keys.X25519
}
