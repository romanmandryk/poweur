package bridge

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

func jwsSigningInput(header, claims any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c), nil
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
}

// parseJWS splits a compact JWS and decodes its header and payload. It does
// not verify anything.
func parseJWS(token string) (jwsHeader, []byte, string, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwsHeader{}, nil, "", nil, errors.New("not a compact JWS")
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwsHeader{}, nil, "", nil, errors.New("JWS header is not base64url")
	}
	var h jwsHeader
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		return jwsHeader{}, nil, "", nil, errors.New("JWS header is not JSON")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwsHeader{}, nil, "", nil, errors.New("JWS payload is not base64url")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwsHeader{}, nil, "", nil, errors.New("JWS signature is not base64url")
	}
	return h, payload, parts[0] + "." + parts[1], sig, nil
}

// verifyJWS checks a compact JWS against a key set and returns its payload.
// Accepted algorithms: RS256, ES256, ES384, EdDSA. "none" and HMAC are never
// accepted — a client's JWKS is public, so an HMAC "key" from it is not one.
func verifyJWS(token string, set JWKS) ([]byte, error) {
	h, payload, input, sig, err := parseJWS(token)
	if err != nil {
		return nil, err
	}
	var candidates []JWK
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if h.Kid != "" && k.Kid != "" && k.Kid != h.Kid {
			continue
		}
		candidates = append(candidates, k)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no key matches kid %q", h.Kid)
	}
	for _, k := range candidates {
		if verifyWithJWK(h.Alg, k, input, sig) == nil {
			return payload, nil
		}
	}
	return nil, errors.New("JWS signature does not verify")
}

func verifyWithJWK(alg string, k JWK, input string, sig []byte) error {
	if k.Alg != "" && k.Alg != alg {
		return errors.New("algorithm does not match key")
	}
	switch alg {
	case "RS256":
		pub, err := rsaPublicKey(k)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(input))
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
	case "ES256", "ES384":
		size, curve, crv := 32, elliptic.P256(), "P-256"
		var sum []byte
		if alg == "ES384" {
			size, curve, crv = 48, elliptic.P384(), "P-384"
			h := sha512.Sum384([]byte(input))
			sum = h[:]
		} else {
			h := sha256.Sum256([]byte(input))
			sum = h[:]
		}
		pub, err := ecPublicKeyOn(k, curve, crv, size)
		if err != nil {
			return err
		}
		if len(sig) != 2*size {
			return fmt.Errorf("%s signature must be %d bytes", alg, 2*size)
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, sum, r, s) {
			return errors.New("bad signature")
		}
		return nil
	case "EdDSA":
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			return errors.New("EdDSA needs an Ed25519 OKP key")
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return errors.New("bad Ed25519 key")
		}
		if !ed25519.Verify(ed25519.PublicKey(x), []byte(input), sig) {
			return errors.New("bad signature")
		}
		return nil
	default:
		return fmt.Errorf("algorithm %q is not accepted", alg)
	}
}

func rsaPublicKey(k JWK) (*rsa.PublicKey, error) {
	if k.Kty != "RSA" {
		return nil, errors.New("not an RSA key")
	}
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, errors.New("bad RSA modulus")
	}
	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("bad RSA exponent")
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if pub.N.BitLen() < 2048 {
		return nil, errors.New("RSA keys must be at least 2048 bits")
	}
	return pub, nil
}

func ecPublicKey(k JWK) (*ecdsa.PublicKey, error) {
	return ecPublicKeyOn(k, elliptic.P256(), "P-256", 32)
}

func ecPublicKeyOn(k JWK, curve elliptic.Curve, crv string, size int) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != crv {
		return nil, fmt.Errorf("needs a %s EC key", crv)
	}
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(x) != size {
		return nil, errors.New("bad EC x")
	}
	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(y) != size {
		return nil, errors.New("bad EC y")
	}
	// Uncompressed point; the parser validates it is on the curve.
	point := append([]byte{4}, append(x, y...)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("EC point is not on %s", crv)
	}
	return pub, nil
}
