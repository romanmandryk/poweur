package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	idpkg "github.com/poweur/identity"
)

func TestEnvelopePQCheckerRefusesClassicalFromPinnedSender(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	doc := idpkg.NewDocument("alice.test", idpkg.FormatEd25519PublicKey(pub), "", "relay.test", nil)
	if err := doc.Sign(priv); err != nil {
		t.Fatal(err)
	}
	pqSeed := bytes.Repeat([]byte{3}, 32)
	st, err := idpkg.NewPQStatement(doc, pqSeed, time.Now().UTC(), priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc.PQ = &st
	pinned, _, _ := idpkg.CheckContactPQSig(idpkg.Contact{Identity: "alice.test"}, doc)

	resolves := 0
	c := &envelopePQChecker{loaded: true, docs: map[string]envelopeDoc{},
		contacts: idpkg.ContactsFile{}.Upsert(pinned),
		resolve: func(context.Context, string) (idpkg.IdentityDocument, error) {
			resolves++
			return doc, nil
		}}
	msg := Message{ID: "m1", Sender: "alice.test", Recipient: "bob.test", Timestamp: "2026-12-06T10:00:00Z", Payload: "ciphertext"}
	if got := c.refusal(msg); !strings.Contains(got, "only the classical signature") {
		t.Fatalf("classical only: %q", got)
	}
	msg.PQSignature, _ = idpkg.SignEnvelopePQ(pqSeed, canonicalMessageString(msg))
	if got := c.refusal(msg); got != "" {
		t.Fatalf("hybrid: %q", got)
	}
	if resolves != 1 {
		t.Fatalf("resolved %d times in one drain", resolves)
	}
	if got := c.refusal(Message{Sender: "stranger.test"}); got != "" {
		t.Fatalf("unpinned sender: %q", got)
	}
}
