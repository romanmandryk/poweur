// Package crypto provides CLI encryption using the shared identity construction.
package crypto

import (
	"encoding/base64"
	"errors"
	idpkg "github.com/poweur/identity"
	"golang.org/x/crypto/curve25519"
)

const AlgName = idpkg.SealAlgorithm

type EncryptedPayload = idpkg.SealedPayload

func GenerateX25519Keypair() (publicKey, privateKey []byte, err error) {
	return idpkg.GenerateX25519Keypair()
}

func Encrypt(recipientPublicKey, plaintext []byte) (EncryptedPayload, error) {
	return idpkg.Seal(recipientPublicKey, plaintext, idpkg.MessageSealDomain, nil)
}

// EncryptFor seals a message for a recipient's keys: seal v2 when they
// advertise an X-Wing key, v1 otherwise (PCP-0012 §4). It returns the alg to
// put in the envelope.
func EncryptFor(keys idpkg.RecipientKeys, plaintext []byte) (string, EncryptedPayload, error) {
	return idpkg.SealFor(keys, plaintext, idpkg.MessageSealDomain, nil)
}

// RecipientKeysFor combines a looked-up X25519 key with the X-Wing key the
// recipient's document advertises, if it has a valid statement.
func RecipientKeysFor(x25519 []byte, doc idpkg.IdentityDocument) idpkg.RecipientKeys {
	keys, _ := idpkg.RecipientKeysOf(doc)
	keys.X25519 = x25519
	return keys
}

func Decrypt(recipientPrivateKey []byte, payload EncryptedPayload) ([]byte, error) {
	return idpkg.OpenSeal(recipientPrivateKey, payload, idpkg.MessageSealDomain, nil)
}

func decodeBase64(value string) ([]byte, error) {
	if decoded, err := base64.RawURLEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.URLEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.StdEncoding.DecodeString(value)
}

// EncodePublicKey returns the base64url (unpadded) string form of an X25519 public key.
func EncodePublicKey(key []byte) string {
	return base64.RawURLEncoding.EncodeToString(key)
}

// PublicFromPrivate derives the X25519 public key for a given private key.
func PublicFromPrivate(privateKey []byte) ([]byte, error) {
	if len(privateKey) != 32 {
		return nil, errors.New("private key must be 32 bytes")
	}
	return curve25519.X25519(privateKey, curve25519.Basepoint)
}

// DecodePublicKey decodes a base64-encoded X25519 public key. Accepts URL-safe or standard base64.
func DecodePublicKey(value string) ([]byte, error) {
	raw, err := decodeBase64(value)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, errors.New("invalid x25519 public key length")
	}
	return raw, nil
}

// DecryptKeys are what this identity opens messages with: its X25519 key and,
// when it has one, its X-Wing seed (PCP-0012).
type DecryptKeys struct {
	X25519 []byte
	KEM    []byte
}

// CanOpen reports whether these keys hold the one alg needs: the X-Wing seed
// for seal v2, the X25519 key otherwise.
func (k DecryptKeys) CanOpen(alg string) bool {
	if alg == idpkg.SealAlgorithmV2 {
		return len(k.KEM) == idpkg.XWingSeedSize
	}
	return len(k.X25519) == 32
}

// DecryptAny opens a message payload by its algorithm (an empty alg is v1,
// as older senders wrote it). A v2 seal is never retried as v1.
func DecryptAny(keys DecryptKeys, alg string, payload EncryptedPayload) ([]byte, error) {
	return OpenAny(keys, alg, payload, idpkg.MessageSealDomain, nil)
}

// OpenAny is DecryptAny for any seal domain.
func OpenAny(keys DecryptKeys, alg string, payload EncryptedPayload, domain string, context []byte) ([]byte, error) {
	if alg == "" {
		alg = idpkg.SealAlgorithm
	}
	return idpkg.OpenSealAny(alg, keys.X25519, keys.KEM, payload, domain, context)
}
