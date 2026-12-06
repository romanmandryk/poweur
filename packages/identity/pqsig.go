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

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Post-quantum identity signatures (PCP-0013, EPIC-032 T10–T12).
//
// Every identity derives an ML-DSA-65 key from its master seed, beside the
// Ed25519 key. A PQ statement in id.json, outside CanonicalBytes like the
// KEM statement, carries the ML-DSA public key and is signed by both keys.
// Its ML-DSA signature also covers a hash of the document's canonical bytes
// and of its X-Wing key, so a verifier that checks it holds the whole
// document, and the key that messages are sealed to, under a post-quantum
// signature. Old verifiers ignore the field and keep working.

const (
	// SeedInfoPQSign derives the identity's ML-DSA-65 seed.
	SeedInfoPQSign = "poweur/v1/pq-sign"
	// PQSigAlgMLDSA65 is the only algorithm PCP-0013 defines.
	PQSigAlgMLDSA65 = "ml-dsa-65"
	// PQSigKeyPrefix marks an ML-DSA-65 public key in text form.
	PQSigKeyPrefix = "mldsa65:"
	// PQSigPublicKeySize and PQSigSize are FIPS 204's ML-DSA-65 sizes.
	PQSigPublicKeySize = mldsa65.PublicKeySize
	PQSigSize          = mldsa65.SignatureSize

	pqStatementDomain = "poweur/pq-sig/v1"
	// pqContextDocument is the ML-DSA context string for statements.
	pqContextDocument = "poweur/identity/v1"
)

// DerivePQSigningKey returns the identity's ML-DSA-65 public key and its
// 32-byte seed, derived from the master seed like every other key.
func DerivePQSigningKey(seed []byte) (publicKey, pqSeed []byte, err error) {
	pqSeed, err = DeriveSeedKey(seed, SeedInfoPQSign)
	if err != nil {
		return nil, nil, err
	}
	publicKey, err = PQPublicKey(pqSeed)
	return publicKey, pqSeed, err
}

func pqKeys(pqSeed []byte) (*mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	if len(pqSeed) != mldsa65.SeedSize {
		return nil, nil, errors.New("ml-dsa-65 seed must be 32 bytes")
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], pqSeed)
	pub, priv := mldsa65.NewKeyFromSeed(&s)
	return pub, priv, nil
}

// PQPublicKey returns the raw ML-DSA-65 public key for a seed.
func PQPublicKey(pqSeed []byte) ([]byte, error) {
	pub, _, err := pqKeys(pqSeed)
	if err != nil {
		return nil, err
	}
	return pub.MarshalBinary()
}

// PQSign signs msg under the ML-DSA context ctx. Signing is deterministic
// (FIPS 204's deterministic variant), so shared vectors are reproducible.
func PQSign(pqSeed, msg []byte, ctx string) ([]byte, error) {
	_, priv, err := pqKeys(pqSeed)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, msg, []byte(ctx), false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// PQVerify checks an ML-DSA-65 signature.
func PQVerify(publicKey, msg []byte, ctx string, sig []byte) bool {
	if len(publicKey) != mldsa65.PublicKeySize || len(sig) != mldsa65.SignatureSize {
		return false
	}
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(publicKey) != nil {
		return false
	}
	return mldsa65.Verify(&pk, msg, []byte(ctx), sig)
}

// FormatPQPublicKey is the text form "mldsa65:<base64url>".
func FormatPQPublicKey(key []byte) string {
	return PQSigKeyPrefix + base64.RawURLEncoding.EncodeToString(key)
}

// ParsePQPublicKey accepts the text form and returns the raw key.
func ParsePQPublicKey(s string) ([]byte, error) {
	if !strings.HasPrefix(s, PQSigKeyPrefix) {
		return nil, errors.New("pq public key must start with mldsa65:")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, PQSigKeyPrefix))
	if err != nil || len(raw) != mldsa65.PublicKeySize {
		return nil, fmt.Errorf("ml-dsa-65 public key must be %d bytes", mldsa65.PublicKeySize)
	}
	return raw, nil
}

// PQStatement publishes an identity's ML-DSA-65 key and holds the document
// under it. It sits in id.json as "pq_sig".
type PQStatement struct {
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
	// DocumentHash is base64url SHA-256 of the document's CanonicalBytes.
	DocumentHash string `json:"document_hash"`
	// KEMHash is KEMKeyHash of the document's X-Wing key, "" when it has none.
	KEMHash string `json:"kem_hash,omitempty"`
	// Signature is Ed25519 by the document's key; PQSignature is ML-DSA-65 by
	// PublicKey. Both cover PQStatementSigningBytes.
	Signature   string `json:"signature"`
	PQSignature string `json:"pq_signature"`
	// PreviousPQSignature is required when the ML-DSA key changes: the
	// previous key's signature over the same bytes, so a forged Ed25519
	// signature alone cannot replace a post-quantum key.
	PreviousPQSignature string `json:"previous_pq_signature,omitempty"`
}

// PQStatementSigningBytes is what both signatures cover.
func PQStatementSigningBytes(identity string, st PQStatement) []byte {
	return []byte(strings.Join([]string{pqStatementDomain, strings.ToLower(identity), st.Alg, st.PublicKey, st.CreatedAt, st.DocumentHash, st.KEMHash}, "\n"))
}

// documentBinding returns the hashes a statement for doc must carry.
func documentBinding(doc IdentityDocument) (docHash, kemHash string, err error) {
	canonical, err := doc.CanonicalBytes()
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(canonical)
	if doc.KEM != nil {
		key, ok, err := doc.VerifiedKEMKey()
		if err != nil || !ok {
			return "", "", errors.New("the document's kem statement does not verify")
		}
		kemHash = KEMKeyHash(key)
	}
	return base64.RawURLEncoding.EncodeToString(sum[:]), kemHash, nil
}

// NewPQStatement signs a statement over doc (which must already carry its
// final KEM statement). previousSeed is the seed of the key being replaced,
// or nil when the key is new or unchanged.
func NewPQStatement(doc IdentityDocument, pqSeed []byte, createdAt time.Time, signer ed25519.PrivateKey, previousSeed []byte) (PQStatement, error) {
	pub, err := PQPublicKey(pqSeed)
	if err != nil {
		return PQStatement{}, err
	}
	docHash, kemHash, err := documentBinding(doc)
	if err != nil {
		return PQStatement{}, err
	}
	st := PQStatement{
		Alg: PQSigAlgMLDSA65, PublicKey: FormatPQPublicKey(pub),
		CreatedAt: createdAt.UTC().Format(time.RFC3339), DocumentHash: docHash, KEMHash: kemHash,
	}
	msg := PQStatementSigningBytes(doc.Identity, st)
	st.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, msg))
	sig, err := PQSign(pqSeed, msg, pqContextDocument)
	if err != nil {
		return PQStatement{}, err
	}
	st.PQSignature = base64.RawURLEncoding.EncodeToString(sig)
	if previousSeed != nil {
		prev, err := PQSign(previousSeed, msg, pqContextDocument)
		if err != nil {
			return PQStatement{}, err
		}
		st.PreviousPQSignature = base64.RawURLEncoding.EncodeToString(prev)
	}
	return st, nil
}

// VerifiedPQKey returns the document's ML-DSA-65 key when its statement
// verifies with both keys and binds this exact document and X-Wing key. ok
// is false when there is no statement; err is set when there is one that
// does not verify, which a verifier pinned to a PQ key treats as a downgrade.
func (d IdentityDocument) VerifiedPQKey() (key []byte, ok bool, err error) {
	st := d.PQ
	if st == nil {
		return nil, false, nil
	}
	if st.Alg != PQSigAlgMLDSA65 {
		return nil, false, fmt.Errorf("unsupported pq statement algorithm %q", st.Alg)
	}
	if _, err := time.Parse(time.RFC3339, st.CreatedAt); err != nil {
		return nil, false, errors.New("pq statement created_at is not RFC 3339")
	}
	key, err = ParsePQPublicKey(st.PublicKey)
	if err != nil {
		return nil, false, err
	}
	docHash, kemHash, err := documentBinding(d)
	if err != nil {
		return nil, false, err
	}
	if st.DocumentHash != docHash {
		return nil, false, errors.New("pq statement covers a different document")
	}
	if st.KEMHash != kemHash {
		return nil, false, errors.New("pq statement covers a different kem key")
	}
	msg := PQStatementSigningBytes(d.Identity, *st)
	pub, err := ParseEd25519PublicKey(d.PublicKey)
	if err != nil {
		return nil, false, err
	}
	sig, err := decodeBase64(st.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		return nil, false, errors.New("pq statement ed25519 signature invalid")
	}
	pqSig, err := decodeBase64(st.PQSignature)
	if err != nil || !PQVerify(key, msg, pqContextDocument, pqSig) {
		return nil, false, errors.New("pq statement ml-dsa signature invalid")
	}
	return key, true, nil
}

// CheckPQSuccession decides whether next may replace a document whose
// verified PQ key is previous (nil when it had none). A document that drops
// the statement, or changes the key without the previous key's signature, is
// refused: either would let a forged Ed25519 signature undo the upgrade.
func CheckPQSuccession(previous []byte, next IdentityDocument) error {
	if previous == nil {
		if next.PQ == nil {
			return nil
		}
		_, _, err := next.VerifiedPQKey()
		return err
	}
	key, ok, err := next.VerifiedPQKey()
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the document drops its post-quantum signature")
	}
	if string(key) == string(previous) {
		return nil
	}
	prev, err := decodeBase64(next.PQ.PreviousPQSignature)
	if err != nil || !PQVerify(previous, PQStatementSigningBytes(next.Identity, *next.PQ), pqContextDocument, prev) {
		return errors.New("a new post-quantum key needs the previous key's signature")
	}
	return nil
}

// AttachPQStatement sets the top-level "pq_sig" field of a raw id.json and
// leaves every other field as it was.
func AttachPQStatement(rawDocument []byte, st PQStatement) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rawDocument, &fields); err != nil {
		return nil, fmt.Errorf("invalid identity document: %w", err)
	}
	enc, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	fields["pq_sig"] = enc
	return json.Marshal(fields)
}
