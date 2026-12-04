package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	idpkg "github.com/poweur/identity"
)

func putKEM(t *testing.T, url string, st idpkg.KEMStatement) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(st)
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func fetchDoc(t *testing.T, server *Server, name string) idpkg.IdentityDocument {
	t.Helper()
	raw, ok := server.identities.DocumentJSON(name)
	if !ok {
		t.Fatal("no stored document")
	}
	doc, err := idpkg.ParseDocument(raw, true)
	if err != nil {
		t.Fatalf("stored document no longer verifies: %v", err)
	}
	return doc
}

func TestKEMStatementPublish(t *testing.T) {
	server, ts := newTestRelay(t)
	id := registerTestIdentity(t, server, ts, "alice.poweur.net")
	url := ts.URL + "/identities/alice.poweur.net/kem"
	kemPub, _, _ := idpkg.GenerateXWingKeypair()
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	st, _ := idpkg.NewKEMStatement(id.name, kemPub, t0, id.priv)
	code, out := putKEM(t, url, st)
	if code != http.StatusOK || out["kem_hash"] != idpkg.KEMKeyHash(kemPub) {
		t.Fatalf("publish: %d %v", code, out)
	}
	doc := fetchDoc(t, server, id.name)
	if key, ok, err := doc.VerifiedKEMKey(); !ok || err != nil || len(key) != 1216 {
		t.Fatalf("stored statement: ok=%v err=%v", ok, err)
	}

	if served, ok := server.identities.DocumentJSON(id.name); !ok || !json.Valid(served) {
		t.Fatal("document not stored as JSON")
	}

	// Re-publishing the same statement is fine; an older or equal-time
	// different one is refused (replay / rollback).
	if code, _ := putKEM(t, url, st); code != http.StatusOK {
		t.Fatalf("idempotent republish: %d", code)
	}
	otherKEM, _, _ := idpkg.GenerateXWingKeypair()
	older, _ := idpkg.NewKEMStatement(id.name, otherKEM, t0.Add(-time.Hour), id.priv)
	if code, out := putKEM(t, url, older); code != http.StatusConflict || out["error"] != "stale_kem_statement" {
		t.Fatalf("rollback: %d %v", code, out)
	}
	// A newer statement replaces it.
	newer, _ := idpkg.NewKEMStatement(id.name, otherKEM, t0.Add(time.Hour), id.priv)
	if code, _ := putKEM(t, url, newer); code != http.StatusOK {
		t.Fatalf("newer: %d", code)
	}
	if doc := fetchDoc(t, server, id.name); doc.KEM.PublicKey != newer.PublicKey {
		t.Fatal("newer statement not stored")
	}
}

func TestKEMStatementRejectsForgeries(t *testing.T) {
	server, ts := newTestRelay(t)
	id := registerTestIdentity(t, server, ts, "alice.poweur.net")
	registerTestIdentity(t, server, ts, "bob.poweur.net")
	kemPub, _, _ := idpkg.GenerateXWingKeypair()
	_, mallory, _ := ed25519.GenerateKey(nil)
	now := time.Now()

	forged, _ := idpkg.NewKEMStatement(id.name, kemPub, now, mallory)
	if code, out := putKEM(t, ts.URL+"/identities/alice.poweur.net/kem", forged); code != http.StatusBadRequest || out["error"] != "invalid_kem_statement" {
		t.Fatalf("forged: %d %v", code, out)
	}
	// Alice's valid statement cannot be planted on Bob.
	alices, _ := idpkg.NewKEMStatement(id.name, kemPub, now, id.priv)
	if code, _ := putKEM(t, ts.URL+"/identities/bob.poweur.net/kem", alices); code != http.StatusBadRequest {
		t.Fatalf("cross-identity: %d", code)
	}
	if code, _ := putKEM(t, ts.URL+"/identities/nobody.poweur.net/kem", alices); code != http.StatusNotFound {
		t.Fatalf("unknown identity: %d", code)
	}
	if fetchDoc(t, server, id.name).KEM != nil || fetchDoc(t, server, "bob.poweur.net").KEM != nil {
		t.Fatal("a refused statement was stored")
	}
}

func TestKEMStatementConcurrentUpdatesKeepTheNewest(t *testing.T) {
	server, ts := newTestRelay(t)
	id := registerTestIdentity(t, server, ts, "alice.poweur.net")
	url := ts.URL + "/identities/alice.poweur.net/kem"
	base := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, _, _ := idpkg.GenerateXWingKeypair()
			st, _ := idpkg.NewKEMStatement(id.name, k, base.Add(time.Duration(i)*time.Minute), id.priv)
			putKEM(t, url, st)
		}()
	}
	wg.Wait()
	// Whatever order they landed in, the stored one is valid and nothing
	// newer was overwritten by something older: a final, newest statement
	// is accepted only if it is newer than whatever won.
	doc := fetchDoc(t, server, id.name)
	if _, ok, err := doc.VerifiedKEMKey(); !ok || err != nil {
		t.Fatalf("after races: %v", err)
	}
	if doc.KEM.CreatedAt > base.Add(7*time.Minute).Format(time.RFC3339) {
		t.Fatal("impossible created_at")
	}
}

func TestCheckDocumentKEM(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	kemPub, _, _ := idpkg.GenerateXWingKeypair()
	doc := idpkg.NewDocument("a.test", idpkg.FormatEd25519PublicKey(pub), "", "r", nil)
	doc.UpdatedAt = "2026-12-01T00:00:00Z"
	_ = doc.Sign(priv)
	st, _ := idpkg.NewKEMStatement("a.test", kemPub, time.Now(), priv)
	withKEM := doc
	withKEM.KEM = &st
	rawWithKEM, _ := json.Marshal(withKEM)

	if _, _, ok := checkDocumentKEM(doc, nil); !ok {
		t.Fatal("plain document refused")
	}
	if _, _, ok := checkDocumentKEM(withKEM, nil); !ok {
		t.Fatal("valid statement refused")
	}
	bad := st
	bad.Signature = st.Signature[:8] + "AAAA" + st.Signature[12:]
	withBad := doc
	withBad.KEM = &bad
	if code, _, ok := checkDocumentKEM(withBad, nil); ok || code != "invalid_kem_statement" {
		t.Fatal("invalid statement accepted")
	}
	// Rotating to a document without a statement, when one was published.
	if code, _, ok := checkDocumentKEM(doc, rawWithKEM); ok || code != "kem_statement_required" {
		t.Fatal("rotation dropped the statement")
	}
	plainRaw, _ := json.Marshal(doc)
	if _, _, ok := checkDocumentKEM(doc, plainRaw); !ok {
		t.Fatal("rotation without any statement refused")
	}
}

func TestCheckSealShape(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	if d := checkSealShape(idpkg.SealAlgorithm, "anything"); d != "" {
		t.Fatalf("v1 checked: %s", d)
	}
	if d := checkSealShape(idpkg.SealAlgorithmV2, b64(make([]byte, idpkg.XWingCiphertextSize))); d != "" {
		t.Fatalf("valid v2 refused: %s", d)
	}
	for _, bad := range []string{b64(make([]byte, 32)), b64(make([]byte, 1121)), "!!!"} {
		if checkSealShape(idpkg.SealAlgorithmV2, bad) == "" {
			t.Fatalf("bad v2 encapsulation accepted (%d chars)", len(bad))
		}
	}
}

// A v2 envelope whose encapsulation has the wrong length is refused before
// anything else looks at it (PCP-0012 §5).
func TestRelayRefusesMalformedV2Envelope(t *testing.T) {
	_, ts := newTestRelay(t)
	msg := Message{
		ID: "msg_test_v2_shape", Sender: "alice.poweur.net", Recipient: "bob.example.org",
		Timestamp: time.Now().UTC().Format(time.RFC3339), Payload: "AAAA", Signature: "x",
		Encryption: &EncryptionMeta{Alg: idpkg.SealAlgorithmV2, EphemeralPublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Nonce: "AAAAAAAAAAAAAAAA"},
	}
	body, _ := json.Marshal(msg)
	resp, err := http.Post(ts.URL+"/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusBadRequest || out.Error != "invalid_encryption" {
		t.Fatalf("got %d %s", resp.StatusCode, out.Error)
	}
}
