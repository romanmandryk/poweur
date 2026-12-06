package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"

	"github.com/poweur/cli/internal/config"
	"github.com/poweur/cli/internal/identity"
	idpkg "github.com/poweur/identity"
)

// envelopePQChecker applies the recipient rule for hybrid envelope
// signatures (PCP-0013 §6, EPIC-032 E32-T12) to one inbox drain: a sender
// pinned as post-quantum capable must sign with ML-DSA too. Contacts and
// sender documents are fetched once per drain, and only when needed.
type envelopePQChecker struct {
	cfg      config.Config
	identity string
	priv     ed25519.PrivateKey

	loaded   bool
	contacts idpkg.ContactsFile
	docs     map[string]envelopeDoc
	resolve  func(ctx context.Context, identity string) (idpkg.IdentityDocument, error)
}

type envelopeDoc struct {
	doc idpkg.IdentityDocument
	err error
}

func newEnvelopePQChecker(cfg config.Config, identityValue string, priv ed25519.PrivateKey) *envelopePQChecker {
	return &envelopePQChecker{cfg: cfg, identity: identityValue, priv: priv, docs: map[string]envelopeDoc{},
		resolve: func(ctx context.Context, id string) (idpkg.IdentityDocument, error) {
			res, err := identity.ResolveIdentity(ctx, id)
			if err != nil {
				return idpkg.IdentityDocument{}, err
			}
			// A DNS answer is unsigned: take the relay's signed copy, which
			// is what carries the ML-DSA statement.
			return recipientDocument(ctx, cfg, id, res), nil
		}}
}

// refusal returns why msg must not be shown as from its sender, or "".
// Without the contacts list (relay unreachable) nothing is pinned to check.
func (c *envelopePQChecker) refusal(msg Message) string {
	if msg.Sender == "" {
		return ""
	}
	if !c.loaded {
		c.loaded = true
		if contacts, err := fetchContacts(context.Background(), c.cfg.RelayURL, c.identity, c.priv); err == nil {
			c.contacts = contacts
		}
	}
	contact, ok := c.contacts.Find(msg.Sender)
	if !ok || contact.PinnedPQSigKey == "" {
		return ""
	}
	key := strings.ToLower(msg.Sender)
	d, ok := c.docs[key]
	if !ok {
		d.doc, d.err = c.resolve(context.Background(), msg.Sender)
		c.docs[key] = d
	}
	if d.err != nil {
		return "cannot resolve " + msg.Sender + " to check its post-quantum signature: " + d.err.Error()
	}
	err := idpkg.CheckEnvelopePQ(contact, d.doc, canonicalMessageString(msg), msg.PQSignature)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, idpkg.ErrPQSignatureMissing):
		return msg.Sender + " signs with a post-quantum key, but this message carries only the classical signature (it may be forged)"
	case errors.Is(err, idpkg.ErrPQSigDowngrade):
		return msg.Sender + "'s identity no longer carries a valid post-quantum signature; check with them over a channel you trust"
	default:
		return "post-quantum signature does not verify (" + err.Error() + ")"
	}
}
