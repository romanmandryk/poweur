package identity

import (
	"encoding/base64"
	"errors"
	"fmt"
)

// Hybrid envelope signatures (PCP-0013 §6, EPIC-032 E32-T12).
//
// A message envelope keeps its Ed25519 signature (by the identity or session
// key) over the canonical message string. A sender with an ML-DSA key adds
// pq_signature: ML-DSA-65 by the identity's pq_sig key over the same string,
// under the context below, base64 (standard, padded) like signature.

// PQContextMessage is the ML-DSA context string for message envelopes.
const PQContextMessage = "poweur/message/v1"

// ErrPQSignatureMissing is returned when a sender whose ML-DSA key the
// recipient pinned sends an envelope without pq_signature.
var ErrPQSignatureMissing = errors.New("envelope has no pq_signature, but the sender's ML-DSA key is pinned")

// ErrPQSignatureInvalid is returned when pq_signature does not verify.
var ErrPQSignatureInvalid = errors.New("pq_signature does not verify under the sender's ML-DSA key")

// SignEnvelopePQ signs a canonical message string with the identity's ML-DSA
// seed and returns the pq_signature value.
func SignEnvelopePQ(pqSeed []byte, canonical string) (string, error) {
	sig, err := PQSign(pqSeed, []byte(canonical), PQContextMessage)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyEnvelopePQ checks a pq_signature value against the sender's raw
// ML-DSA public key.
func VerifyEnvelopePQ(pqKey []byte, canonical, pqSignature string) error {
	if pqSignature == "" {
		return ErrPQSignatureMissing
	}
	sig, err := base64.StdEncoding.DecodeString(pqSignature)
	if err != nil || !PQVerify(pqKey, []byte(canonical), PQContextMessage, sig) {
		return ErrPQSignatureInvalid
	}
	return nil
}

// CheckEnvelopePQ is the recipient's rule (PCP-0013 §6): an envelope from a
// contact with a pinned ML-DSA key must carry a pq_signature that verifies
// under the ML-DSA key the sender's current document publishes. A changed
// key is accepted, as the contact pin accepts it (its relay required the
// previous key's signature); a document with no valid statement is a
// downgrade, and an unsigned (DNS-only) document cannot vouch for a key, so
// both refuse. Contacts with no pin are not checked.
func CheckEnvelopePQ(c Contact, doc IdentityDocument, canonical, pqSignature string) error {
	if c.PinnedPQSigKey == "" {
		return nil
	}
	if pqSignature == "" {
		return ErrPQSignatureMissing
	}
	key, ok, err := doc.VerifiedPQKey()
	if doc.Signature == "" || err != nil || !ok {
		return fmt.Errorf("%w: %s", ErrPQSigDowngrade, c.Identity)
	}
	return VerifyEnvelopePQ(key, canonical, pqSignature)
}
