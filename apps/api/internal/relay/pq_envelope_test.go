package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/poweur/api/internal/crypto"
	idpkg "github.com/poweur/identity"
)

func postPQSignedMessage(t *testing.T, ts *httptest.Server, from hostedID, to string, pqSeed []byte, tamper bool) *http.Response {
	t.Helper()
	pqMsgSeq++
	msg := Message{
		ID:        "msg_pqsig_" + time.Now().Format("150405.000000000") + "_" + string(rune('a'+pqMsgSeq%26)),
		Sender:    from.name,
		Recipient: to,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Payload:   "ciphertext",
	}
	eph := base64.RawURLEncoding.EncodeToString(make([]byte, 1120))
	msg.Encryption = &EncryptionMeta{Alg: "xwing-chacha20-poly1305", EphemeralPublicKey: eph, Nonce: "nonce"}
	canonical := crypto.CanonicalMessageTyped(msg.Sender, msg.Recipient, msg.Timestamp, msg.Payload, msg.ID, "", msg.Type,
		&crypto.EncryptionMeta{Alg: msg.Encryption.Alg, EphemeralPublicKey: eph, Nonce: "nonce"})
	msg.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(from.priv, []byte(canonical)))
	if pqSeed != nil {
		signed := canonical
		if tamper {
			signed += "x"
		}
		sig, err := idpkg.SignEnvelopePQ(pqSeed, signed)
		if err != nil {
			t.Fatal(err)
		}
		msg.PQSignature = sig
	}
	body, _ := json.Marshal(msg)
	resp, err := http.Post(ts.URL+"/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// EPIC-032 T12: the relay checks pq_signature when present against the
// sender's published ML-DSA key, and hands it to the recipient.
func TestEnvelopePQSignature(t *testing.T) {
	server, ts := newTestRelay(t)
	alice := registerTestIdentity(t, server, ts, "alice.poweur.net")
	bob := registerTestIdentity(t, server, ts, "bob.poweur.net")
	pqSeed := bytes.Repeat([]byte{9}, 32)

	// Bob publishes no ML-DSA key yet: nothing to check against here, so the
	// relay passes it on for the recipient to judge.
	mustStatus(t, postPQSignedMessage(t, ts, bob, alice.name, pqSeed, false), http.StatusAccepted, "pq signature without a key")
	if got := lastInboxPQSignature(t, server, alice.name); got == "" {
		t.Fatal("unchecked pq_signature dropped")
	}
	mustStatus(t, postPQSignedMessage(t, ts, bob, alice.name, nil, false), http.StatusAccepted, "Ed25519 only")

	st, err := idpkg.NewPQStatement(fetchDoc(t, server, bob.name), pqSeed, time.Now().UTC(), bob.priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := putJSON(t, ts.URL+"/identities/bob.poweur.net/pq", PQStatementRequest{PQ: st}); code != http.StatusOK {
		t.Fatalf("publish pq: %d %v", code, out)
	}
	mustStatus(t, postPQSignedMessage(t, ts, bob, alice.name, pqSeed, false), http.StatusAccepted, "hybrid")
	if got := lastInboxPQSignature(t, server, alice.name); got == "" {
		t.Fatal("checked pq_signature not stored for the recipient")
	}
	out := mustStatus(t, postPQSignedMessage(t, ts, bob, alice.name, pqSeed, true), http.StatusUnauthorized, "tampered pq signature")
	if out["error"] != "invalid_pq_signature" {
		t.Fatalf("tampered: %v", out)
	}
	other := bytes.Repeat([]byte{8}, 32)
	mustStatus(t, postPQSignedMessage(t, ts, bob, alice.name, other, false), http.StatusUnauthorized, "wrong ML-DSA key")
}

func lastInboxPQSignature(t *testing.T, server *Server, identity string) string {
	t.Helper()
	msgs, _ := server.inbox.Since(identity, "")
	if len(msgs) == 0 {
		t.Fatal("inbox is empty")
	}
	return msgs[len(msgs)-1].PQSignature
}
