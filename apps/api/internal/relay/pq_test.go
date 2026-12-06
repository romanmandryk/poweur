package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	idpkg "github.com/poweur/identity"
)

func putJSON(t *testing.T, url string, v any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(v)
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

// EPIC-032 T11: a pq_sig statement is accepted only for the exact document
// and KEM key it covers, and once published it cannot be dropped, nor its key
// replaced without the previous key's signature.
func TestPQStatementPublishAndSuccession(t *testing.T) {
	server, ts := newTestRelay(t)
	id := registerTestIdentity(t, server, ts, "alice.poweur.net")
	base := ts.URL + "/identities/alice.poweur.net/"
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	kemPub, _, _ := idpkg.GenerateXWingKeypair()
	kemSt, _ := idpkg.NewKEMStatement(id.name, kemPub, t0, id.priv)
	if code, out := putKEM(t, base+"kem", kemSt); code != http.StatusOK {
		t.Fatalf("kem: %d %v", code, out)
	}
	pqSeed := bytes.Repeat([]byte{4}, 32)
	doc := fetchDoc(t, server, id.name)
	st, err := idpkg.NewPQStatement(doc, pqSeed, t0, id.priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := putJSON(t, base+"pq", PQStatementRequest{PQ: st}); code != http.StatusOK {
		t.Fatalf("pq: %d %v", code, out)
	}
	stored := fetchDoc(t, server, id.name)
	if _, ok, err := stored.VerifiedPQKey(); !ok || err != nil {
		t.Fatalf("stored pq statement: %v", err)
	}

	// A statement for another document is refused.
	other := doc
	other.Relay = "evil.example"
	bad, _ := idpkg.NewPQStatement(other, pqSeed, t0, id.priv, nil)
	if code, out := putJSON(t, base+"pq", PQStatementRequest{PQ: bad}); code != http.StatusBadRequest || out["error"] != "invalid_pq_statement" {
		t.Fatalf("foreign document: %d %v", code, out)
	}
	// Changing the KEM key alone would break the binding.
	kemPub2, _, _ := idpkg.GenerateXWingKeypair()
	kemSt2, _ := idpkg.NewKEMStatement(id.name, kemPub2, t0.Add(time.Hour), id.priv)
	if code, out := putKEM(t, base+"kem", kemSt2); code != http.StatusConflict || out["error"] != "pq_statement_required" {
		t.Fatalf("kem change without pq: %d %v", code, out)
	}
	// Both together go through.
	withKEM := doc
	withKEM.KEM = &kemSt2
	st2, _ := idpkg.NewPQStatement(withKEM, pqSeed, t0.Add(time.Hour), id.priv, nil)
	if code, out := putJSON(t, base+"pq", PQStatementRequest{KEM: &kemSt2, PQ: st2}); code != http.StatusOK {
		t.Fatalf("kem and pq together: %d %v", code, out)
	}
	if got := fetchDoc(t, server, id.name); got.KEM.PublicKey != kemSt2.PublicKey {
		t.Fatal("kem not replaced")
	}
	// A new ML-DSA key needs the old key's signature.
	newSeed := bytes.Repeat([]byte{8}, 32)
	swap, _ := idpkg.NewPQStatement(withKEM, newSeed, t0.Add(2*time.Hour), id.priv, nil)
	if code, out := putJSON(t, base+"pq", PQStatementRequest{PQ: swap}); code != http.StatusConflict || out["error"] != "pq_succession_refused" {
		t.Fatalf("key swap without the old key: %d %v", code, out)
	}
	swap, _ = idpkg.NewPQStatement(withKEM, newSeed, t0.Add(2*time.Hour), id.priv, pqSeed)
	if code, out := putJSON(t, base+"pq", PQStatementRequest{PQ: swap}); code != http.StatusOK {
		t.Fatalf("key swap signed by the old key: %d %v", code, out)
	}
}

func TestCheckDocumentPQ(t *testing.T) {
	server, ts := newTestRelay(t)
	id := registerTestIdentity(t, server, ts, "bob.poweur.net")
	doc := fetchDoc(t, server, id.name)
	pqSeed := bytes.Repeat([]byte{4}, 32)
	st, _ := idpkg.NewPQStatement(doc, pqSeed, time.Now(), id.priv, nil)
	withPQ := doc
	withPQ.PQ = &st
	prev, _ := json.Marshal(withPQ)
	if _, _, ok := checkDocumentPQ(withPQ, nil); !ok {
		t.Fatal("valid statement refused")
	}
	if code, _, ok := checkDocumentPQ(doc, prev); ok || code != "pq_statement_required" {
		t.Fatalf("a document dropping its pq statement: %s", code)
	}
	if _, _, ok := checkDocumentPQ(doc, nil); !ok {
		t.Fatal("a document without pq refused for an identity that never had one")
	}
}
