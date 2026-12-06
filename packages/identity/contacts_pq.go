package identity

import (
	"errors"
	"fmt"
)

// Post-quantum contact pins and the downgrade rule (PCP-0012 §4, EPIC-032
// E32-T5 / E32-T13).
//
// A contact becomes `pq` the first time its document carries a valid kem
// statement. From then on a document without one is a downgrade: senders
// refuse to seal classically until the user clears the flag. The X-Wing key
// itself may change: the statement is signed by the identity key, which the
// signing-key pin (E07-T4) already holds to account, so a new KEM key is
// re-pinned and reported, not refused.

// ErrPQDowngrade is returned when a contact pinned as post-quantum no longer
// advertises an X-Wing key.
var ErrPQDowngrade = errors.New("this contact used post-quantum encryption before but its identity no longer publishes a post-quantum key")

// KEMPin is the pinned_kem_key form of an X-Wing public key.
func KEMPin(kemPublicKey []byte) string { return "sha256:" + KEMKeyHash(kemPublicKey) }

// PQPinChange says what CheckContactPQ did to the contact.
type PQPinChange int

const (
	PQPinUnchanged  PQPinChange = iota
	PQPinFirstSeen              // the contact just became pq
	PQPinKeyChanged             // the X-Wing key changed; re-pinned
)

// CheckContactPQ applies the rule to a contact and the keys its current
// document advertises. It returns the contact as it should be stored, what
// changed, and ErrPQDowngrade when sending must stop.
func CheckContactPQ(c Contact, keys RecipientKeys) (Contact, PQPinChange, error) {
	if !keys.PostQuantum() {
		if c.PQ {
			return c, PQPinUnchanged, fmt.Errorf("%w: %s", ErrPQDowngrade, c.Identity)
		}
		return c, PQPinUnchanged, nil
	}
	pin := KEMPin(keys.KEM)
	switch {
	case !c.PQ || c.PinnedKEMKey == "":
		c.PQ, c.PinnedKEMKey = true, pin
		return c, PQPinFirstSeen, nil
	case c.PinnedKEMKey != pin:
		c.PinnedKEMKey = pin
		return c, PQPinKeyChanged, nil
	}
	return c, PQPinUnchanged, nil
}

// ErrPQSigDowngrade is returned when a contact pinned to an ML-DSA key
// (PCP-0013) no longer has a valid post-quantum statement in its document.
var ErrPQSigDowngrade = errors.New("this contact signed with a post-quantum key before but its identity no longer carries a valid post-quantum signature")

// PQSigPin is the pinned_pq_sig_key form of an ML-DSA-65 public key.
func PQSigPin(pqPublicKey []byte) string { return "sha256:" + KEMKeyHash(pqPublicKey) }

// CheckContactPQSig applies the same rule to the ML-DSA key: first seen is
// pinned, a changed key is re-pinned (its relay accepted it only with the
// previous key's signature), and a document that loses a valid statement is
// a downgrade.
func CheckContactPQSig(c Contact, doc IdentityDocument) (Contact, PQPinChange, error) {
	if doc.Signature == "" {
		// Built from DNS records alone (the web copy did not answer): there is
		// no signed document for a statement to cover, so nothing to judge.
		return c, PQPinUnchanged, nil
	}
	key, ok, err := doc.VerifiedPQKey()
	if err != nil || !ok {
		if c.PinnedPQSigKey != "" {
			return c, PQPinUnchanged, fmt.Errorf("%w: %s", ErrPQSigDowngrade, c.Identity)
		}
		return c, PQPinUnchanged, nil
	}
	pin := PQSigPin(key)
	switch c.PinnedPQSigKey {
	case "":
		c.PinnedPQSigKey = pin
		return c, PQPinFirstSeen, nil
	case pin:
		return c, PQPinUnchanged, nil
	}
	c.PinnedPQSigKey = pin
	return c, PQPinKeyChanged, nil
}
