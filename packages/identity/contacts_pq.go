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
