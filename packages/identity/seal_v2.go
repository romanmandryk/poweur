package identity

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// SealAlgorithmV2 is the hybrid post-quantum seal (PCP-0012 §2): X-Wing
// (ML-KEM-768 + X25519) instead of X25519 alone, then HKDF-SHA256 and
// ChaCha20-Poly1305 as in v1. Its payload has v1's three fields, with the
// 1120-byte X-Wing encapsulation in EphemeralPublicKey, so relays, envelope
// signatures and sealed documents carry it unchanged.
const SealAlgorithmV2 = "xwing-chacha20-poly1305"

// SealV2 seals plaintext for the recipient's X-Wing public key. Domains and
// their context rules are v1's.
func SealV2(recipientKEMPublicKey, plaintext []byte, domain string, context []byte) (SealedPayload, error) {
	if err := validateSealDomain(domain, context); err != nil {
		return SealedPayload{}, err
	}
	ss, enc, err := XWingEncapsulate(recipientKEMPublicKey)
	if err != nil {
		return SealedPayload{}, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return SealedPayload{}, err
	}
	return sealV2Finish(ss, enc, recipientKEMPublicKey, nonce, plaintext, domain, context)
}

func sealV2Finish(ss, enc, recipientPub, nonce, plaintext []byte, domain string, context []byte) (SealedPayload, error) {
	th := sealV2Transcript(enc, recipientPub)
	aead, err := sealV2AEAD(ss, th, domain)
	if err != nil {
		return SealedPayload{}, err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, sealV2AAD(th, domain, context))
	return SealedPayload{
		Ciphertext:         base64.RawURLEncoding.EncodeToString(ciphertext),
		EphemeralPublicKey: base64.RawURLEncoding.EncodeToString(enc),
		Nonce:              base64.RawURLEncoding.EncodeToString(nonce),
	}, nil
}

// OpenSealV2 opens a v2 payload with the recipient's 32-byte X-Wing seed.
func OpenSealV2(recipientKEMSeed []byte, payload SealedPayload, domain string, context []byte) ([]byte, error) {
	if err := validateSealDomain(domain, context); err != nil {
		return nil, err
	}
	enc, err := decodeBase64(payload.EphemeralPublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode encapsulation: %w", err)
	}
	if len(enc) != XWingCiphertextSize {
		return nil, errors.New("x-wing encapsulation must be 1120 bytes")
	}
	nonce, err := decodeBase64(payload.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSize {
		return nil, errors.New("nonce must be 12 bytes")
	}
	ciphertext, err := decodeBase64(payload.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	recipientPub, err := XWingPublicKey(recipientKEMSeed)
	if err != nil {
		return nil, err
	}
	ss, err := XWingDecapsulate(recipientKEMSeed, enc)
	if err != nil {
		return nil, err
	}
	th := sealV2Transcript(enc, recipientPub)
	aead, err := sealV2AEAD(ss, th, domain)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, sealV2AAD(th, domain, context))
}

// OpenSealAny opens a payload by its algorithm name: v1 with the X25519
// private key, v2 with the X-Wing seed. Any other name is refused; a v2 seal
// is never retried as v1.
func OpenSealAny(alg string, x25519PrivateKey, kemSeed []byte, payload SealedPayload, domain string, context []byte) ([]byte, error) {
	switch alg {
	case SealAlgorithm:
		return OpenSeal(x25519PrivateKey, payload, domain, context)
	case SealAlgorithmV2:
		if len(kemSeed) == 0 {
			return nil, errors.New("no x-wing key to open a post-quantum seal")
		}
		return OpenSealV2(kemSeed, payload, domain, context)
	default:
		return nil, fmt.Errorf("unsupported seal algorithm %q", alg)
	}
}

func sealV2Transcript(enc, recipientPub []byte) []byte {
	h := sha256.New()
	h.Write(enc)
	h.Write(recipientPub)
	return h.Sum(nil)
}

func sealV2AEAD(ss, th []byte, domain string) (cipher.AEAD, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ss, th, []byte(SealAlgorithmV2+"\n"+domain)), key); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func sealV2AAD(th []byte, domain string, context []byte) []byte {
	ad := []byte(SealAlgorithmV2 + "\n" + domain + "\n")
	ad = append(ad, th...)
	return append(ad, context...)
}

// RecipientKeys are what a sender seals to: the recipient's X25519 key and,
// when its document carries a valid `kem` statement, its X-Wing key.
type RecipientKeys struct {
	X25519 []byte
	KEM    []byte
}

// RecipientKeysOf extracts both keys from a verified document. An invalid
// statement is treated as absent (PCP-0012 §3).
func RecipientKeysOf(doc IdentityDocument) (RecipientKeys, error) {
	var keys RecipientKeys
	if doc.EncryptionPublicKey != "" {
		x, err := ParseX25519PublicKey(doc.EncryptionPublicKey)
		if err != nil {
			return RecipientKeys{}, err
		}
		keys.X25519 = x
	}
	if kem, ok, err := doc.VerifiedKEMKey(); ok && err == nil {
		keys.KEM = kem
	}
	return keys, nil
}

// PostQuantum reports whether the recipient advertises an X-Wing key.
func (k RecipientKeys) PostQuantum() bool { return len(k.KEM) == XWingPublicKeySize }

// SealFor seals with v2 when the recipient advertises an X-Wing key and with
// v1 otherwise (PCP-0012 §4, rule 1), returning the algorithm used.
func SealFor(keys RecipientKeys, plaintext []byte, domain string, context []byte) (string, SealedPayload, error) {
	if keys.PostQuantum() {
		p, err := SealV2(keys.KEM, plaintext, domain, context)
		return SealAlgorithmV2, p, err
	}
	if len(keys.X25519) != 32 {
		return "", SealedPayload{}, errors.New("recipient has no usable encryption key")
	}
	p, err := Seal(keys.X25519, plaintext, domain, context)
	return SealAlgorithm, p, err
}
