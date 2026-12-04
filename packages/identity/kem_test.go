package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

var kemFixedTime = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func kemFixture(t *testing.T, identity string) (IdentityDocument, ed25519.PrivateKey, []byte, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{9}, 32)
	signPub, signPriv, err := DeriveSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	encPub, _, err := DeriveEncryptionKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	kemPub, kemSeed, err := DeriveKEMKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	doc := NewDocument(identity, FormatEd25519PublicKey(signPub), FormatX25519PublicKey(encPub), "relay.example", nil)
	doc.UpdatedAt = "2026-12-01T00:00:00Z"
	if err := doc.Sign(signPriv); err != nil {
		t.Fatal(err)
	}
	return doc, signPriv, kemPub, kemSeed
}

func TestDeriveKEMKey(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 32)
	pub, kemSeed, err := DeriveKEMKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := DeriveSeedKey(seed, "poweur/v1/kem")
	if !bytes.Equal(kemSeed, want) {
		t.Fatal("kem seed is not HKDF(seed, poweur/v1/kem)")
	}
	if again, _ := XWingPublicKey(kemSeed); !bytes.Equal(again, pub) {
		t.Fatal("public key does not match the seed")
	}
	enc, _, _ := DeriveEncryptionKey(seed)
	if bytes.Equal(pub[1184:], enc) {
		t.Fatal("kem key reuses the x25519 encryption key")
	}
	if _, _, err := DeriveKEMKey(seed[:16]); err == nil {
		t.Fatal("short master seed accepted")
	}
}

func TestKEMStatement_SignVerifyAndAttach(t *testing.T) {
	doc, signPriv, kemPub, _ := kemFixture(t, "alice.poweur.net")
	st, err := NewKEMStatement("Alice.poweur.net", kemPub, kemFixedTime, signPriv)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(doc)
	withKEM, err := AttachKEMStatement(raw, st)
	if err != nil {
		t.Fatal(err)
	}

	// New verifiers see the key.
	parsed, err := ParseDocument(withKEM, true)
	if err != nil {
		t.Fatal(err)
	}
	key, ok, err := parsed.VerifiedKEMKey()
	if err != nil || !ok || !bytes.Equal(key, kemPub) {
		t.Fatalf("verified kem key: ok=%v err=%v", ok, err)
	}
	// The document signature is untouched, and a verifier that knows nothing
	// of "kem" (canonical bytes without it) still accepts the document.
	before, _ := doc.CanonicalBytes()
	after, _ := parsed.CanonicalBytes()
	if !bytes.Equal(before, after) || parsed.Signature != doc.Signature {
		t.Fatal("attaching a statement changed the signed document")
	}
	var legacy map[string]json.RawMessage
	_ = json.Unmarshal(withKEM, &legacy)
	if _, has := legacy["kem"]; !has {
		t.Fatal("kem field missing from the raw document")
	}
	// Re-marshalling keeps the statement (the field is part of the struct).
	again, _ := json.Marshal(parsed)
	if reparsed, _ := ParseDocument(again, true); reparsed.KEM == nil {
		t.Fatal("statement lost on re-marshal")
	}
	// Replacing a statement replaces it.
	newer, _ := NewKEMStatement("alice.poweur.net", kemPub, kemFixedTime.Add(time.Hour), signPriv)
	replaced, _ := AttachKEMStatement(withKEM, newer)
	if p, _ := ParseDocument(replaced, true); p.KEM.CreatedAt != newer.CreatedAt {
		t.Fatal("statement not replaced")
	}
	if _, err := AttachKEMStatement([]byte("not json"), st); err == nil {
		t.Fatal("attached to garbage")
	}
}

func TestKEMStatement_Invalid(t *testing.T) {
	doc, signPriv, kemPub, _ := kemFixture(t, "alice.poweur.net")
	good, _ := NewKEMStatement("alice.poweur.net", kemPub, kemFixedTime, signPriv)
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	otherKEM, _, _ := GenerateXWingKeypair()

	for name, st := range invalidKEMStatements(good, kemPub, otherKEM, otherPriv) {
		d := doc
		d.KEM = &st
		if key, ok, err := d.VerifiedKEMKey(); err == nil || ok || key != nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := NewKEMStatement("alice.poweur.net", kemPub[:100], kemFixedTime, signPriv); err == nil {
		t.Fatal("built a statement for a short key")
	}
	// No statement: not ok, no error.
	if _, ok, err := doc.VerifiedKEMKey(); ok || err != nil {
		t.Fatalf("absent statement: ok=%v err=%v", ok, err)
	}
}

// invalidKEMStatements are statements every client must treat as absent.
func invalidKEMStatements(good KEMStatement, kemPub, otherKEM []byte, otherPriv ed25519.PrivateKey) map[string]KEMStatement {
	resign := func(st KEMStatement, identity string, priv ed25519.PrivateKey) KEMStatement {
		st.Signature = encodeB64(ed25519.Sign(priv, KEMStatementSigningBytes(identity, st)))
		return st
	}
	out := map[string]KEMStatement{}
	st := good
	st.Signature = good.Signature[:10] + "AAAA" + good.Signature[14:]
	out["tampered signature"] = st
	st = good
	st.PublicKey = FormatXWingPublicKey(otherKEM)
	out["key swapped after signing"] = st
	out["signed by another key"] = resign(good, "alice.poweur.net", otherPriv)
	out["missing signature"] = func() KEMStatement {
		st := good
		st.Signature = ""
		return st
	}()
	st = good
	st.Alg = "kyber"
	out["unknown alg"] = st
	st = good
	st.CreatedAt = "yesterday"
	out["bad created_at"] = st
	st = good
	st.PublicKey = strings.TrimPrefix(good.PublicKey, "xwing:")
	out["missing xwing: prefix"] = st
	st = good
	st.PublicKey = FormatXWingPublicKey(kemPub[:600])
	out["short key"] = st
	return out
}

func encodeB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestKEMKeyHash(t *testing.T) {
	_, _, kemPub, _ := kemFixture(t, "a.test")
	h := KEMKeyHash(kemPub)
	if len(h) != 43 || h == KEMKeyHash(kemPub[:1215]) {
		t.Fatalf("hash %q", h)
	}
}

func serveDoc(t *testing.T, raw []byte) *http.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/poweur/id.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(raw) })
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	transport := &hostRewriteTransport{base: ts.Client().Transport, host: strings.TrimPrefix(ts.URL, "http://")}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errNoRedirect }}
}

func TestResolve_KEMCommitment(t *testing.T) {
	doc, signPriv, kemPub, _ := kemFixture(t, "alice.test")
	st, _ := NewKEMStatement("alice.test", kemPub, kemFixedTime, signPriv)
	plain, _ := json.Marshal(doc)
	withKEM, _ := AttachKEMStatement(plain, st)
	otherKEM, _, _ := GenerateXWingKeypair()
	pubTXT := "poweur-pubkey=" + NormalizePublicKeyKey(doc.PublicKey)

	cases := []struct {
		name    string
		raw     []byte
		kemTXT  []string
		wantErr bool
	}{
		{"no commitment, no statement", plain, nil, false},
		{"no commitment, statement", withKEM, nil, false},
		{"matching commitment", withKEM, []string{"poweur-enckey=x", "poweur-kemhash=" + KEMKeyHash(kemPub)}, false},
		{"commitment to another key", withKEM, []string{"poweur-kemhash=" + KEMKeyHash(otherKEM)}, true},
		{"commitment but statement stripped", plain, []string{"poweur-kemhash=" + KEMKeyHash(kemPub)}, true},
	}
	for _, tc := range cases {
		txt := fakeTXT{"_poweur.alice.test": {pubTXT}}
		if tc.kemTXT != nil {
			txt["_poweur-enc.alice.test"] = tc.kemTXT
		}
		res, err := Resolve(context.Background(), "alice.test", ResolveOptions{
			Scheme: "http", AllowPrivate: true, HTTPClient: serveDoc(t, tc.raw), TXT: txt,
		})
		if tc.wantErr {
			if err == nil || !strings.Contains(err.Error(), "post-quantum key mismatch") {
				t.Fatalf("%s: want mismatch, got %v", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res.Source != SourceBoth {
			t.Fatalf("%s: source %s", tc.name, res.Source)
		}
	}
}

func TestDIDWeb_ListsKEMKey(t *testing.T) {
	doc, signPriv, kemPub, _ := kemFixture(t, "alice.test")
	st, _ := NewKEMStatement("alice.test", kemPub, kemFixedTime, signPriv)
	doc.KEM = &st
	did, err := DIDWeb(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(did.KeyAgreement) != 2 || did.KeyAgreement[1] != "did:web:alice.test#kem-key" {
		t.Fatalf("key agreement %v", did.KeyAgreement)
	}
	vm := did.VerificationMethod[2]
	if vm.PublicKeyJWK.KTY != "AKP" || vm.PublicKeyJWK.Alg != "X-Wing" || vm.PublicKeyJWK.Pub != encodeB64(kemPub) {
		t.Fatalf("jwk %+v", vm.PublicKeyJWK)
	}
	// An invalid statement is left out.
	bad := st
	bad.Signature = st.Signature[:20] + "AAAA" + st.Signature[24:]
	doc.KEM = &bad
	if did, _ := DIDWeb(doc); len(did.KeyAgreement) != 1 {
		t.Fatal("invalid statement listed")
	}
}

type kemVectorFile struct {
	Comment  string          `json:"comment"`
	Document json.RawMessage `json:"document"`
	KEMSeed  string          `json:"kem_seed"`
	KEMKey   string          `json:"kem_public_key"`
	KEMHash  string          `json:"kem_hash"`
	Signing  string          `json:"signing_bytes"`
	Invalid  []struct {
		Name      string       `json:"name"`
		Statement KEMStatement `json:"statement"`
	} `json:"invalid"`
}

// TestVectors_KEMStatements writes the fixture the TS suite verifies: a
// document with a valid statement, and statements that must be refused.
func TestVectors_KEMStatements(t *testing.T) {
	doc, signPriv, kemPub, kemSeed := kemFixture(t, "alice.poweur.net")
	st, _ := NewKEMStatement("alice.poweur.net", kemPub, kemFixedTime, signPriv)
	raw, _ := json.Marshal(doc)
	withKEM, _ := AttachKEMStatement(raw, st)

	out := kemVectorFile{
		Comment:  "PCP-0012 kem statements. Generated by TestVectors_KEMStatements (packages/identity/kem_test.go); do not edit.",
		Document: withKEM,
		KEMSeed:  encodeB64(kemSeed),
		KEMKey:   FormatXWingPublicKey(kemPub),
		KEMHash:  KEMKeyHash(kemPub),
		Signing:  string(KEMStatementSigningBytes("alice.poweur.net", st)),
	}
	otherKEM, _ := XWingPublicKey(bytes.Repeat([]byte{5}, 32))
	otherPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	invalid := invalidKEMStatements(st, kemPub, otherKEM, otherPriv)
	names := make([]string, 0, len(invalid))
	for name := range invalid {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out.Invalid = append(out.Invalid, struct {
			Name      string       `json:"name"`
			Statement KEMStatement `json:"statement"`
		}{name, invalid[name]})
	}
	WriteVectors(t, vectorsDir, "kem-statements", out)
}

func TestAdoptKEMStatement(t *testing.T) {
	doc, signPriv, kemPub, _ := kemFixture(t, "alice.test")
	st, err := NewKEMStatement("alice.test", kemPub, kemFixedTime, signPriv)
	if err != nil {
		t.Fatal(err)
	}
	relayCopy := doc
	relayCopy.KEM = &st
	dnsOnly := IdentityDocument{Identity: "alice.test", PublicKey: doc.PublicKey, EncryptionPublicKey: doc.EncryptionPublicKey}

	got, ok := AdoptKEMStatement(dnsOnly, relayCopy, "")
	if !ok || got.KEM == nil {
		t.Fatal("valid statement not adopted")
	}
	if _, ok := AdoptKEMStatement(dnsOnly, relayCopy, KEMKeyHash(kemPub)); !ok {
		t.Fatal("statement matching the DNS commitment not adopted")
	}
	if _, ok := AdoptKEMStatement(dnsOnly, relayCopy, KEMKeyHash([]byte("other"))); ok {
		t.Fatal("statement contradicting the DNS commitment adopted")
	}
	otherKey := dnsOnly
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	otherKey.PublicKey = FormatEd25519PublicKey(otherPriv.Public().(ed25519.PublicKey))
	if _, ok := AdoptKEMStatement(otherKey, relayCopy, ""); ok {
		t.Fatal("statement from a copy with a different identity key adopted")
	}
	forged := relayCopy
	forgedSt, _ := NewKEMStatement("alice.test", kemPub, kemFixedTime, otherPriv)
	forged.KEM = &forgedSt
	if _, ok := AdoptKEMStatement(dnsOnly, forged, ""); ok {
		t.Fatal("statement signed by another key adopted")
	}
}
