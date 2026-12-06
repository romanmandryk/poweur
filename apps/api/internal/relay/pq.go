package relay

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/poweur/api/internal/crypto"
	idpkg "github.com/poweur/identity"
)

// Post-quantum identity statements (PCP-0013, EPIC-032 E32-T11).
//
// A pq_sig statement is signed by both the document key and the ML-DSA key
// it publishes, and binds the document's canonical bytes and its X-Wing key.
// So the relay accepts one only together with the exact document and KEM
// statement it covers, and once an identity has one it never accepts a
// document or KEM statement that would leave it without a valid one.

// PQStatementRequest is the body of PUT /identities/{identity}/pq. KEM is
// optional: send it to change the X-Wing key in the same step.
type PQStatementRequest struct {
	KEM *idpkg.KEMStatement `json:"kem,omitempty"`
	PQ  idpkg.PQStatement   `json:"pq_sig"`
}

// PQStatementResponse answers a successful PUT.
type PQStatementResponse struct {
	Identity  string `json:"identity"`
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
}

func (s *Server) handlePQStatementPut(w http.ResponseWriter, r *http.Request) {
	identity := strings.ToLower(r.PathValue("identity"))
	var body PQStatementRequest
	if err := decodeJSON(w, r, &body); err != nil {
		return
	}
	kemMu.Lock()
	defer kemMu.Unlock()

	ident, ok := s.identities.Get(identity)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "identity not found")
		return
	}
	if len(ident.DocumentJSON) == 0 {
		writeError(w, http.StatusConflict, "identity_document_required", "this identity has no signed identity document to attach a statement to")
		return
	}
	doc, err := idpkg.ParseDocument(ident.DocumentJSON, true)
	if err != nil {
		writeError(w, http.StatusConflict, "invalid_identity_document", "stored identity document does not verify: "+err.Error())
		return
	}
	previous, _, _ := doc.VerifiedPQKey()
	next := doc
	if body.KEM != nil {
		pub, err := idpkg.ParseEd25519PublicKey(doc.PublicKey)
		if err != nil {
			writeError(w, http.StatusConflict, "invalid_identity_document", err.Error())
			return
		}
		if _, err := body.KEM.Verify(identity, pub); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_kem_statement", err.Error())
			return
		}
		if doc.KEM != nil && *body.KEM != *doc.KEM && !statementNewer(*body.KEM, *doc.KEM) {
			writeError(w, http.StatusConflict, "stale_kem_statement", "created_at must be later than the published statement's")
			return
		}
		next.KEM = body.KEM
	}
	next.PQ = &body.PQ
	if _, _, err := next.VerifiedPQKey(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pq_statement", err.Error())
		return
	}
	if err := idpkg.CheckPQSuccession(previous, next); err != nil {
		writeError(w, http.StatusConflict, "pq_succession_refused", err.Error())
		return
	}
	if doc.PQ != nil && previous != nil && pqOlder(body.PQ, *doc.PQ) {
		writeError(w, http.StatusConflict, "stale_pq_statement", "created_at must not be earlier than the published statement's")
		return
	}
	verifiedActor(r, identity)

	updated := ident.DocumentJSON
	if body.KEM != nil {
		if updated, err = idpkg.AttachKEMStatement(updated, *body.KEM); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
	}
	if updated, err = idpkg.AttachPQStatement(updated, body.PQ); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	ident.DocumentJSON = updated
	if err := s.identities.Put(ident); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_failed", err.Error())
		return
	}
	s.mirrorIdentityDocument(r.Context(), ident)
	s.idCache.Invalidate(identity)
	s.event(r.Context(), "identity.pq_statement", "accepted")
	writeJSON(w, http.StatusOK, PQStatementResponse{Identity: identity, PublicKey: body.PQ.PublicKey, CreatedAt: body.PQ.CreatedAt})
}

func pqOlder(a, b idpkg.PQStatement) bool {
	ta, errA := time.Parse(time.RFC3339, a.CreatedAt)
	tb, errB := time.Parse(time.RFC3339, b.CreatedAt)
	return errA == nil && errB == nil && ta.Before(tb)
}

// checkDocumentPQ validates a document arriving by registration or rotation:
// a pq_sig it carries must verify, and once the identity has a valid one the
// new document must carry one for the same key, or one the old key signed.
func checkDocumentPQ(doc idpkg.IdentityDocument, previous []byte) (code, detail string, ok bool) {
	var prevKey []byte
	if len(previous) > 0 {
		if old, err := idpkg.ParseDocument(previous, false); err == nil {
			prevKey, _, _ = old.VerifiedPQKey()
		}
	}
	if err := idpkg.CheckPQSuccession(prevKey, doc); err != nil {
		if doc.PQ == nil {
			return "pq_statement_required", "the identity publishes a post-quantum signing key: the new document must carry a pq_sig statement", false
		}
		return "invalid_pq_statement", err.Error(), false
	}
	return "", "", true
}

// pqBlocksKEMChange reports whether a stored document's pq_sig would stop
// verifying if its KEM statement changed (PUT /kem must then go through /pq).
func pqBlocksKEMChange(raw []byte) bool {
	var probe struct {
		PQ json.RawMessage `json:"pq_sig"`
	}
	return json.Unmarshal(raw, &probe) == nil && len(probe.PQ) > 0
}

// checkEnvelopePQ verifies a message's pq_signature (PCP-0013 §6) against the
// ML-DSA key the sender's identity document publishes. A local sender's
// document comes from this relay; a remote one from the cache the Ed25519
// check just filled, re-resolved once when the cached key does not verify
// (the sender may have rotated since). It reports whether the signature was
// checked: with no ML-DSA key in the document this relay sees (an identity
// that has not published its statement, or one answered by DNS alone, which
// is unsigned) there is nothing to check against, and the field is passed on
// for the recipient, whose rule is the one that counts (PCP-0013 §6).
func (s *Server) checkEnvelopePQ(ctx context.Context, sender, canonical, pqSignature string) (bool, error) {
	id := strings.ToLower(sender)
	check := func(doc idpkg.IdentityDocument) (bool, error) {
		key, ok, err := doc.VerifiedPQKey()
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		return true, idpkg.VerifyEnvelopePQ(key, canonical, pqSignature)
	}
	if raw, ok := s.identities.DocumentJSON(id); ok {
		doc, err := idpkg.ParseDocument(raw, true)
		if err != nil {
			return false, err
		}
		return check(doc)
	}
	if res, ok := s.idCache.Get(id); ok {
		if checked, err := check(res.Document); checked && err == nil {
			return true, nil
		}
	}
	opts := idpkg.ResolveOptions{Scheme: s.cfg.RelayScheme, AllowPrivate: s.cfg.ResolverAllowPrivate, TXT: s.resolver}
	if s.cfg.ResolverAllowPrivate && s.cfg.RelayAddress != "" {
		opts.HTTPClient = s.virtualHostClient()
	}
	if s.idStore != nil {
		// The same stored copy the Ed25519 check may have just used while
		// the sender's host is down (EPIC-029 stale window).
		opts.Store = idpkg.ReadOnlyStore(s.idStore)
		opts.MaxStale = s.cfg.StaleIdentityMax
	}
	res, err := idpkg.Resolve(ctx, id, opts)
	if err != nil {
		// Nothing to check against here; the recipient's rule decides.
		return false, nil
	}
	return check(res.Document)
}

// admitEnvelopePQ checks msg.PQSignature after the Ed25519 signature has
// verified, answering 401 invalid_pq_signature when it does not verify under
// the ML-DSA key the sender's document publishes.
func (s *Server) admitEnvelopePQ(w http.ResponseWriter, r *http.Request, msg *Message) bool {
	if msg.PQSignature == "" {
		return true
	}
	var encMeta *crypto.EncryptionMeta
	if msg.Encryption != nil {
		encMeta = &crypto.EncryptionMeta{Alg: msg.Encryption.Alg, EphemeralPublicKey: msg.Encryption.EphemeralPublicKey, Nonce: msg.Encryption.Nonce}
	}
	canonical := crypto.CanonicalMessageEnvelope(msg.Sender, msg.Recipient, msg.Timestamp, msg.Payload,
		msg.ID, msg.SessionID, msg.Type, msg.ThreadID, msg.ExpiresAt, msg.Metadata, encMeta)
	if _, err := s.checkEnvelopePQ(r.Context(), msg.Sender, canonical, msg.PQSignature); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_pq_signature", err.Error())
		return false
	}
	return true
}
