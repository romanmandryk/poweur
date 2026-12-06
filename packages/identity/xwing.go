package identity

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 and X25519 combined
// with SHA3-256, secure while either half holds. PCP-0012 §1. The private key
// is a 32-byte seed; everything else is expanded from it on use.
const (
	XWingSeedSize       = 32
	XWingPublicKeySize  = mlkem.EncapsulationKeySize768 + 32 // 1216
	XWingCiphertextSize = mlkem.CiphertextSize768 + 32       // 1120
	XWingSharedSize     = 32

	// XWingKeyPrefix marks an X-Wing public key in text, like "x25519:".
	XWingKeyPrefix = "xwing:"
)

// xwingLabel is "\./" "/^\" (hex 5c2e2f2f5e5c).
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

type xwingKeys struct {
	dk  *mlkem.DecapsulationKey768
	skX []byte
	pkX []byte
}

func expandXWing(seed []byte) (xwingKeys, error) {
	if len(seed) != XWingSeedSize {
		return xwingKeys{}, errors.New("x-wing seed must be 32 bytes")
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	dk, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return xwingKeys{}, err
	}
	skX := expanded[64:96]
	pkX, err := curve25519.X25519(skX, curve25519.Basepoint)
	if err != nil {
		return xwingKeys{}, err
	}
	return xwingKeys{dk: dk, skX: skX, pkX: pkX}, nil
}

func (k xwingKeys) publicKey() []byte {
	return append(k.dk.EncapsulationKey().Bytes(), k.pkX...)
}

// GenerateXWingKeypair returns a fresh X-Wing keypair: the 1216-byte public
// key and the 32-byte seed that is the private key.
func GenerateXWingKeypair() (publicKey, seed []byte, err error) {
	seed = make([]byte, XWingSeedSize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, nil, err
	}
	publicKey, err = XWingPublicKey(seed)
	if err != nil {
		return nil, nil, err
	}
	return publicKey, seed, nil
}

// XWingPublicKey derives the public key for a seed (GenerateKeyPairDerand).
func XWingPublicKey(seed []byte) ([]byte, error) {
	k, err := expandXWing(seed)
	if err != nil {
		return nil, err
	}
	return k.publicKey(), nil
}

// mlkemEncaps encapsulates to an ML-KEM-768 key. Production uses the
// randomized stdlib call; known-answer tests pass a derandomized one.
type mlkemEncaps func(ek *mlkem.EncapsulationKey768) (sharedKey, ciphertext []byte, err error)

func randomMLKEMEncaps(ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

// XWingEncapsulate returns a fresh shared secret and its 1120-byte ciphertext.
func XWingEncapsulate(publicKey []byte) (sharedSecret, ciphertext []byte, err error) {
	ekX := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, ekX); err != nil {
		return nil, nil, err
	}
	return xwingEncapsulate(publicKey, ekX, randomMLKEMEncaps)
}

func xwingEncapsulate(publicKey, ekX []byte, encaps mlkemEncaps) ([]byte, []byte, error) {
	if len(publicKey) != XWingPublicKeySize {
		return nil, nil, errors.New("x-wing public key must be 1216 bytes")
	}
	ek, err := mlkem.NewEncapsulationKey768(publicKey[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	pkX := publicKey[mlkem.EncapsulationKeySize768:]
	ctX, err := curve25519.X25519(ekX, curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := curve25519.X25519(ekX, pkX)
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM, err := encaps(ek)
	if err != nil {
		return nil, nil, err
	}
	return xwingCombine(ssM, ssX, ctX, pkX), append(ctM, ctX...), nil
}

// XWingDecapsulate recovers the shared secret from a ciphertext.
func XWingDecapsulate(seed, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != XWingCiphertextSize {
		return nil, errors.New("x-wing ciphertext must be 1120 bytes")
	}
	k, err := expandXWing(seed)
	if err != nil {
		return nil, err
	}
	ssM, err := k.dk.Decapsulate(ciphertext[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	ctX := ciphertext[mlkem.CiphertextSize768:]
	ssX, err := curve25519.X25519(k.skX, ctX)
	if err != nil {
		return nil, err
	}
	return xwingCombine(ssM, ssX, ctX, k.pkX), nil
}

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// FormatXWingPublicKey renders a public key as "xwing:<base64url>".
func FormatXWingPublicKey(publicKey []byte) string {
	return XWingKeyPrefix + base64.RawURLEncoding.EncodeToString(publicKey)
}

// ParseXWingPublicKey accepts "xwing:<base64url>" (or the bare base64url) and
// checks that both halves are well-formed keys.
func ParseXWingPublicKey(value string) ([]byte, error) {
	raw, err := decodeBase64(strings.TrimPrefix(strings.TrimSpace(value), XWingKeyPrefix))
	if err != nil {
		return nil, errors.New("invalid x-wing public key encoding")
	}
	if len(raw) != XWingPublicKeySize {
		return nil, errors.New("x-wing public key must be 1216 bytes")
	}
	if _, err := mlkem.NewEncapsulationKey768(raw[:mlkem.EncapsulationKeySize768]); err != nil {
		return nil, errors.New("invalid x-wing public key: ML-KEM half")
	}
	return raw, nil
}
