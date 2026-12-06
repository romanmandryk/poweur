package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The KEM key and its statement in id.json (PCP-0012 §3).

// SeedInfoKEM derives the identity's X-Wing seed from the master seed, the
// same HKDF derivation as SeedInfoSigning / SeedInfoEncryption, so existing
// seed backups already cover it.
const SeedInfoKEM = "poweur/v1/kem"

// KEMAlgXWing is the only statement algorithm PCP-0012 defines.
const KEMAlgXWing = "xwing"

// kemStatementDomain is the first line of the bytes a statement signs.
const kemStatementDomain = "poweur/kem/v1"

// DeriveKEMKey returns the identity's X-Wing public key and its 32-byte seed.
func DeriveKEMKey(seed []byte) (publicKey, kemSeed []byte, err error) {
	kemSeed, err = DeriveSeedKey(seed, SeedInfoKEM)
	if err != nil {
		return nil, nil, err
	}
	publicKey, err = XWingPublicKey(kemSeed)
	if err != nil {
		return nil, nil, err
	}
	return publicKey, kemSeed, nil
}

// KEMStatement publishes an identity's X-Wing key. It sits in id.json beside
// the document, outside CanonicalBytes, signed by the document's key.
type KEMStatement struct {
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
	Signature string `json:"signature"`
}

// KEMStatementSigningBytes is what a statement's signature covers.
func KEMStatementSigningBytes(identity string, st KEMStatement) []byte {
	return []byte(strings.Join([]string{kemStatementDomain, strings.ToLower(identity), st.Alg, st.PublicKey, st.CreatedAt}, "\n"))
}

// NewKEMStatement builds and signs a statement for kemPublicKey.
func NewKEMStatement(identity string, kemPublicKey []byte, createdAt time.Time, signer ed25519.PrivateKey) (KEMStatement, error) {
	if len(kemPublicKey) != XWingPublicKeySize {
		return KEMStatement{}, errors.New("x-wing public key must be 1216 bytes")
	}
	st := KEMStatement{
		Alg:       KEMAlgXWing,
		PublicKey: FormatXWingPublicKey(kemPublicKey),
		CreatedAt: createdAt.UTC().Format(time.RFC3339),
	}
	st.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, KEMStatementSigningBytes(identity, st)))
	return st, nil
}

// Verify checks the statement against the identity and the signing key that
// must have made it (the document's current public_key), and returns the raw
// X-Wing key.
func (st KEMStatement) Verify(identity string, signingKey ed25519.PublicKey) ([]byte, error) {
	if st.Alg != KEMAlgXWing {
		return nil, fmt.Errorf("unsupported kem statement algorithm %q", st.Alg)
	}
	if _, err := time.Parse(time.RFC3339, st.CreatedAt); err != nil {
		return nil, errors.New("kem statement created_at is not RFC 3339")
	}
	key, err := ParseXWingPublicKey(st.PublicKey)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(st.PublicKey, XWingKeyPrefix) {
		return nil, errors.New("kem statement public_key must start with xwing:")
	}
	sig, err := decodeBase64(st.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("kem statement signature is malformed")
	}
	if len(signingKey) != ed25519.PublicKeySize || !ed25519.Verify(signingKey, KEMStatementSigningBytes(identity, st), sig) {
		return nil, errors.New("kem statement signature invalid")
	}
	return key, nil
}

// VerifiedKEMKey returns the document's X-Wing key when its statement is
// valid. ok is false when there is no statement; err is set when there is one
// that does not verify, which clients treat as absent (and report).
func (d IdentityDocument) VerifiedKEMKey() (key []byte, ok bool, err error) {
	if d.KEM == nil {
		return nil, false, nil
	}
	pub, err := ParseEd25519PublicKey(d.PublicKey)
	if err != nil {
		return nil, false, err
	}
	key, err = d.KEM.Verify(d.Identity, pub)
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// KEMKeyHash is the DNS commitment to a key: base64url SHA-256 of its raw
// bytes, published as `poweur-kemhash=<hash>` at _poweur-enc.<identity>.
func KEMKeyHash(kemPublicKey []byte) string {
	sum := sha256.Sum256(kemPublicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AttachKEMStatement sets the top-level "kem" field of a raw id.json and
// leaves every other field's value as it was. The document's signature is
// over CanonicalBytes, which never include "kem", so it stays valid.
func AttachKEMStatement(rawDocument []byte, st KEMStatement) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rawDocument, &fields); err != nil {
		return nil, fmt.Errorf("invalid identity document: %w", err)
	}
	enc, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	fields["kem"] = enc
	return json.Marshal(fields)
}

// AdoptKEMStatement takes the kem statement from another copy of an
// identity's document (its relay's, when DNS alone answered) into doc. It is
// adopted only when that copy names the same identity key, the statement
// verifies against it, and it matches the DNS commitment when there is one.
func AdoptKEMStatement(doc, other IdentityDocument, dnsKEMHash string) (IdentityDocument, bool) {
	if doc.KEM != nil || other.KEM == nil || !strings.EqualFold(doc.Identity, other.Identity) ||
		NormalizePublicKeyKey(doc.PublicKey) != NormalizePublicKeyKey(other.PublicKey) {
		return doc, false
	}
	candidate := doc
	candidate.KEM = other.KEM
	key, ok, err := candidate.VerifiedKEMKey()
	if err != nil || !ok {
		return doc, false
	}
	if dnsKEMHash != "" && KEMKeyHash(key) != dnsKEMHash {
		return doc, false
	}
	return candidate, true
}

// AdoptSignedDocument returns the relay's signed copy in place of a document
// built from DNS records alone, when that copy is signed by the key DNS
// confirmed: same identity and key, a valid document signature, a KEM key
// that matches the DNS commitment (when DNS publishes one), and a pq_sig
// statement, if any, that verifies. The signed copy is what a PCP-0013
// statement covers, so without it a DNS-resolved identity could never be
// pinned or checked as post-quantum (EPIC-032 E32-T12).
func AdoptSignedDocument(doc IdentityDocument, raw []byte, dnsKEMHash string) (IdentityDocument, bool) {
	if doc.Signature != "" {
		return doc, false
	}
	other, err := ParseDocument(raw, true)
	if err != nil || !strings.EqualFold(doc.Identity, other.Identity) ||
		NormalizePublicKeyKey(doc.PublicKey) != NormalizePublicKeyKey(other.PublicKey) {
		return doc, false
	}
	if key, ok, err := other.VerifiedKEMKey(); err != nil || (dnsKEMHash != "" && (!ok || KEMKeyHash(key) != dnsKEMHash)) {
		return doc, false
	}
	if _, _, err := other.VerifiedPQKey(); err != nil {
		return doc, false
	}
	return other, true
}
