package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poweur/cli/internal/identity"
	idpkg "github.com/poweur/identity"
)

// A stub relay that stores id.json and accepts kem statements the way the
// real handler does (verify, attach). The real handler is covered in
// apps/api; this pins the CLI's side of the exchange.
type kemStubRelay struct {
	mu   sync.Mutex
	doc  json.RawMessage
	pub  ed25519.PublicKey
	puts int
}

func (r *kemStubRelay) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /identities/{id}", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"identity": req.PathValue("id"), "identity_document": r.doc})
	})
	mux.HandleFunc("PUT /identities/{id}/kem", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		var st idpkg.KEMStatement
		_ = json.NewDecoder(req.Body).Decode(&st)
		if _, err := st.Verify(req.PathValue("id"), r.pub); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_kem_statement"}`))
			return
		}
		updated, err := idpkg.AttachKEMStatement(r.doc, st)
		if err != nil {
			t.Error(err)
		}
		r.doc = updated
		r.puts++
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("PUT /identities/{id}/pq", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		var body struct {
			KEM *idpkg.KEMStatement `json:"kem"`
			PQ  idpkg.PQStatement   `json:"pq_sig"`
		}
		_ = json.NewDecoder(req.Body).Decode(&body)
		updated := r.doc
		var err error
		if body.KEM != nil {
			if updated, err = idpkg.AttachKEMStatement(updated, *body.KEM); err != nil {
				t.Error(err)
			}
		}
		if updated, err = idpkg.AttachPQStatement(updated, body.PQ); err != nil {
			t.Error(err)
		}
		doc, _ := idpkg.ParseDocument(updated, true)
		if _, ok, err := doc.VerifiedPQKey(); !ok || err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_pq_statement"}`))
			return
		}
		r.doc = updated
		r.puts++
		_, _ = w.Write([]byte(`{}`))
	})
	return mux
}

func TestEnsureKEMPublished(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	keysDir := home + "/.poweur/keys"
	const name = "alice.poweur.net"

	seed := bytes.Repeat([]byte{6}, identity.SeedLen)
	if _, _, err := identity.SaveKeysFromSeed(name, seed); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := identity.KeypairFromSeed(seed)
	docRaw, err := buildSignedIdentityDocument(priv, name, identity.PublicKeyString(pub), "", "relay.poweur.net", "2026-12-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	stub := &kemStubRelay{doc: docRaw, pub: pub}
	ts := httptest.NewServer(stub.handler(t))
	defer ts.Close()

	status, kemPub, err := EnsureKEMPublished(context.Background(), ts.URL, keysDir, name)
	if err != nil || status != "published" {
		t.Fatalf("first: %s %v", status, err)
	}
	_, wantKEM, _ := identity.KEMSeedFromSeed(seed)
	if k, _ := idpkg.XWingPublicKey(wantKEM); !bytes.Equal(k, kemPub) {
		t.Fatal("published key is not the seed-derived one")
	}
	status, _, err = EnsureKEMPublished(context.Background(), ts.URL, keysDir, name)
	if err != nil || status != "current" || stub.puts != 1 {
		t.Fatalf("second: %s %v puts=%d", status, err, stub.puts)
	}
	doc, err := idpkg.ParseDocument(stub.doc, true)
	if err != nil {
		t.Fatalf("document no longer verifies: %v", err)
	}
	if _, ok, err := doc.VerifiedKEMKey(); !ok || err != nil {
		t.Fatalf("statement: %v", err)
	}
	// PCP-0013: the seed-derived ML-DSA key went out with it, in one request.
	_, wantPQ, _ := idpkg.DerivePQSigningKey(seed)
	wantPub, _ := idpkg.PQPublicKey(wantPQ)
	if key, ok, err := doc.VerifiedPQKey(); !ok || err != nil || !bytes.Equal(key, wantPub) {
		t.Fatalf("pq statement: %v", err)
	}
	if rec := kemDNSRecord(name, kemPub); !strings.HasPrefix(rec, "_poweur-enc.alice.poweur.net TXT \"poweur-kemhash=") {
		t.Fatal(rec)
	}
}

func TestAttachKEMStatementKeepsDocumentSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	docRaw, _ := buildSignedIdentityDocument(priv, "a.test", identity.PublicKeyString(pub), "", "r", "2026-12-01T00:00:00Z")
	_, kemSeed, _ := idpkg.GenerateXWingKeypair()
	withKEM, err := attachKEMStatement(docRaw, "a.test", kemSeed, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := idpkg.ParseDocument(withKEM, true)
	if err != nil {
		t.Fatalf("signature broken by statement: %v", err)
	}
	if _, ok, _ := doc.VerifiedKEMKey(); !ok {
		t.Fatal("statement missing")
	}
}
