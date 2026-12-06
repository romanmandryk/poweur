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
)

// EPIC-032 E32-T13: an inbox policy with require_pq admits only seal v2.

var pqMsgSeq int

func postSealedMessage(t *testing.T, ts *httptest.Server, from hostedID, to, alg string) *http.Response {
	t.Helper()
	pqMsgSeq++
	eph := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if alg == "xwing-chacha20-poly1305" {
		eph = base64.RawURLEncoding.EncodeToString(make([]byte, 1120))
	}
	msg := Message{
		ID:         "msg_pq_" + time.Now().Format("150405.000000000") + "_" + string(rune('a'+pqMsgSeq%26)),
		Sender:     from.name,
		Recipient:  to,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Payload:    "ciphertext",
		Encryption: &EncryptionMeta{Alg: alg, EphemeralPublicKey: eph, Nonce: "nonce"},
	}
	canonical := crypto.CanonicalMessageTyped(msg.Sender, msg.Recipient, msg.Timestamp, msg.Payload, msg.ID, "", msg.Type, &crypto.EncryptionMeta{
		Alg: alg, EphemeralPublicKey: eph, Nonce: "nonce",
	})
	msg.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(from.priv, []byte(canonical)))
	body, _ := json.Marshal(msg)
	resp, err := http.Post(ts.URL+"/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRequirePQRefusesClassicalSeals(t *testing.T) {
	server, ts := newTestRelay(t)
	alice := registerTestIdentity(t, server, ts, "alice.poweur.net")
	bob := registerTestIdentity(t, server, ts, "bob.poweur.net")

	// Without the flag both seals are delivered.
	mustStatus(t, postSealedMessage(t, ts, bob, alice.name, "x25519-chacha20-poly1305"), http.StatusAccepted, "v1 without require_pq")
	mustStatus(t, postSealedMessage(t, ts, bob, alice.name, "xwing-chacha20-poly1305"), http.StatusAccepted, "v2 without require_pq")

	setSysFile(t, server, alice.name, ".poweur/relay/inbox-policy.json",
		`{"version":1,"mode":"open","require_pq":true,"anonymous":{"allow":true,"challenge":"none"}}`)

	out := mustStatus(t, postSealedMessage(t, ts, bob, alice.name, "x25519-chacha20-poly1305"), http.StatusUnprocessableEntity, "v1 under require_pq")
	if out["error"] != "pq_required" {
		t.Fatalf("v1 under require_pq: %v", out)
	}
	mustStatus(t, postSealedMessage(t, ts, bob, alice.name, "xwing-chacha20-poly1305"), http.StatusAccepted, "v2 under require_pq")

	// Anonymous delivery follows the same rule.
	out = mustStatus(t, postAnon(t, ts, alice.name, "anon", "", ""), http.StatusUnprocessableEntity, "anon v1 under require_pq")
	if out["error"] != "pq_required" {
		t.Fatalf("anon v1 under require_pq: %v", out)
	}
}
