package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/poweur/identity"
)

// EPIC-032 E32-T8: mail for a user who publishes an X-Wing key is stored and
// delivered only under seal v2.
func TestPQRecipientGetsOnlyV2Seals(t *testing.T) {
	b := newTestBridge(t)
	john := b.net.add("john.poweur.test", b.self.name)
	b.net.makePQ(john)
	addr := startLMTP(t, b)
	big := make([]byte, 600*1024)
	_, _ = rand.Read(big)
	enc := base64.StdEncoding.EncodeToString(big)
	var lines []string
	for len(enc) > 76 {
		lines, enc = append(lines, enc[:76]), enc[76:]
	}
	lines = append(lines, enc)
	msg := "From: a@example.com\nTo: john@poweur.test\nSubject: big\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nsee attached\n--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=big.bin\nContent-Transfer-Encoding: base64\n\n" + strings.Join(lines, "\n") + "\n--b--\n"
	if res := deliverLMTP(t, addr, "lmtp-password-0123456789", []string{"john@poweur.test"}, msg); res.dataErr != nil {
		t.Fatal(res.dataErr)
	}

	b.net.mu.Lock()
	for _, env := range b.net.posted {
		if env.Recipient == john.name && env.Encryption.Alg != identity.SealAlgorithmV2 {
			b.net.mu.Unlock()
			t.Fatalf("envelope to a PQ user sealed with %s", env.Encryption.Alg)
		}
	}
	b.net.mu.Unlock()
	got := b.net.delivered(john, identity.MsgTypeEmailMessage)
	var m identity.EmailMessage
	_ = json.Unmarshal(got[0], &m)
	ref := m.Attachments[0].Blob
	resp, err := http.Get(ref.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var stored struct {
		Alg string `json:"alg"`
		identity.SealedPayload
	}
	_ = json.NewDecoder(resp.Body).Decode(&stored)
	if stored.Alg != identity.SealAlgorithmV2 {
		t.Fatalf("blob sealed with %q", stored.Alg)
	}
	plain, err := identity.OpenSealV2(john.kemSeed, stored.SealedPayload, identity.EmailBlobSealDomain, identity.EmailBlobContext(ref.ID))
	if err != nil || !bytes.Equal(plain, big) {
		t.Fatalf("v2 blob does not open: %v", err)
	}
	// And X25519 alone does not open it.
	if _, err := identity.OpenSeal(john.encPriv, stored.SealedPayload, identity.EmailBlobSealDomain, identity.EmailBlobContext(ref.ID)); err == nil {
		t.Fatal("v2 blob opened with the classical key")
	}
}

func TestBridgePublishesKEMAndOpensV2(t *testing.T) {
	b := newTestBridge(t)
	if err := b.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b.self.kemPuts != 1 {
		t.Fatalf("kem statement published %d times, want once", b.self.kemPuts)
	}
	doc, err := identity.ParseDocument(b.self.doc, true)
	if err != nil {
		t.Fatal(err)
	}
	kemPub, ok, err := doc.VerifiedKEMKey()
	if !ok || err != nil {
		t.Fatalf("bridge statement: %v", err)
	}
	// A client seals to the published key; the bridge opens it.
	alg, sealed, err := identity.SealFor(identity.RecipientKeys{KEM: kemPub}, []byte(`{"hello":1}`), identity.MessageSealDomain, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := Envelope{Payload: sealed.Ciphertext, Encryption: &identity.EnvelopeEncryption{Alg: alg, EphemeralPublicKey: sealed.EphemeralPublicKey, Nonce: sealed.Nonce}}
	if plain, err := b.Relay.Open(env); err != nil || string(plain) != `{"hello":1}` {
		t.Fatalf("bridge cannot open v2: %v", err)
	}
	env.Encryption.Alg = "rot13"
	if _, err := b.Relay.Open(env); err == nil {
		t.Fatal("unknown alg opened")
	}
}

func TestUploadSealedV2ToBridgeOpens(t *testing.T) {
	b := newTestBridge(t)
	kemSeed, _ := b.cfg.KEMSeed()
	kemPub, _ := identity.XWingPublicKey(kemSeed)
	id := newFileID()
	sealed, err := identity.SealV2(kemPub, []byte("attachment"), identity.EmailUploadSealDomain, identity.EmailBlobContext(id))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(storedSeal{Alg: identity.SealAlgorithmV2, SealedPayload: sealed})
	if err := writeUploadForTest(b, "bob.poweur.test", id, raw); err != nil {
		t.Fatal(err)
	}
	got, err := b.Blobs.TakeUpload(context.Background(), "bob.poweur.test", id, nil, kemSeed)
	if err != nil || string(got) != "attachment" {
		t.Fatalf("v2 upload: %v", err)
	}
}

// writeUploadForTest stores an upload the way ServeUpload does, without the
// signed HTTP request (covered by TestUploadedAttachmentIsSent).
func writeUploadForTest(b *testBridge, owner, id string, body []byte) error {
	if err := os.WriteFile(b.Blobs.path("upload", id), body, 0o600); err != nil {
		return err
	}
	return b.Store.AddFile(context.Background(), id, "upload", owner, int64(len(body)), time.Now().Add(uploadTTL))
}
