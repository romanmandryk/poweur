package relay

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"

	idpkg "github.com/poweur/identity"
)

// Post-quantum KEM statements (PCP-0012 §3, EPIC-032 E32-T3).
//
// A statement is signed by the identity's own key and sits outside the
// document's canonical bytes, so the relay can attach it to the stored
// id.json without the document being re-signed. The statement authenticates
// itself; replaying an older one is refused by requiring created_at to move
// forward, and a statement can be replaced but never removed here.

// kemMu serialises statement updates so two racing PUTs cannot interleave
// their read-modify-write of the stored document.
var kemMu sync.Mutex

// KEMStatementResponse answers a successful PUT.
type KEMStatementResponse struct {
	Identity  string `json:"identity"`
	PublicKey string `json:"kem_public_key"`
	KEMHash   string `json:"kem_hash"`
	CreatedAt string `json:"created_at"`
}

func (s *Server) handleKEMStatementPut(w http.ResponseWriter, r *http.Request) {
	identity := strings.ToLower(r.PathValue("identity"))
	var st idpkg.KEMStatement
	if err := decodeJSON(w, r, &st); err != nil {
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
	pub, err := idpkg.ParseEd25519PublicKey(doc.PublicKey)
	if err != nil {
		writeError(w, http.StatusConflict, "invalid_identity_document", err.Error())
		return
	}
	key, err := st.Verify(identity, pub)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_kem_statement", err.Error())
		return
	}
	if doc.KEM != nil {
		if _, err := doc.KEM.Verify(identity, pub); err == nil && !statementNewer(st, *doc.KEM) {
			if st.PublicKey == doc.KEM.PublicKey && st.CreatedAt == doc.KEM.CreatedAt {
				writeJSON(w, http.StatusOK, kemResponse(identity, key, st)) // idempotent re-publish
				return
			}
			writeError(w, http.StatusConflict, "stale_kem_statement", "created_at must be later than the published statement's")
			return
		}
	}
	if pqBlocksKEMChange(ident.DocumentJSON) {
		writeError(w, http.StatusConflict, "pq_statement_required", "this identity signs its document with a post-quantum key: change the kem statement through PUT /identities/{identity}/pq with a new pq_sig")
		return
	}
	verifiedActor(r, identity)

	updatedJSON, err := idpkg.AttachKEMStatement(ident.DocumentJSON, st)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	ident.DocumentJSON = updatedJSON
	if err := s.identities.Put(ident); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_failed", err.Error())
		return
	}
	s.mirrorIdentityDocument(r.Context(), ident)
	s.idCache.Invalidate(identity)
	s.event(r.Context(), "identity.kem_statement", "accepted")
	writeJSON(w, http.StatusOK, kemResponse(identity, key, st))
}

func kemResponse(identity string, key []byte, st idpkg.KEMStatement) KEMStatementResponse {
	return KEMStatementResponse{Identity: identity, PublicKey: st.PublicKey, KEMHash: idpkg.KEMKeyHash(key), CreatedAt: st.CreatedAt}
}

func statementNewer(a, b idpkg.KEMStatement) bool {
	ta, errA := time.Parse(time.RFC3339, a.CreatedAt)
	tb, errB := time.Parse(time.RFC3339, b.CreatedAt)
	return errA == nil && errB == nil && ta.After(tb)
}

// checkDocumentKEM validates a document arriving by registration or rotation:
// a statement it carries must verify against the document's own key, and a
// rotation must not drop a valid statement the identity already published
// (that would quietly downgrade every sender to classical sealing).
func checkDocumentKEM(doc idpkg.IdentityDocument, previous []byte) (code, detail string, ok bool) {
	if doc.KEM != nil {
		if _, _, err := doc.VerifiedKEMKey(); err != nil {
			return "invalid_kem_statement", err.Error(), false
		}
		return "", "", true
	}
	if len(previous) == 0 {
		return "", "", true
	}
	if old, err := idpkg.ParseDocument(previous, false); err == nil && old.KEM != nil {
		if _, ok, _ := old.VerifiedKEMKey(); ok {
			return "kem_statement_required", "the identity publishes a post-quantum key: the new document must carry a kem statement signed by the new key", false
		}
	}
	return "", "", true
}

// checkSealShape applies PCP-0012 §5: a seal v2 envelope's
// ephemeral_public_key is the X-Wing encapsulation, exactly 1120 bytes. Other
// algorithms are not checked here (v1 relays never did, and receivers reject
// what they cannot open). Returns a reason, or "" when the shape is fine.
func checkSealShape(alg, ephemeralPublicKey string) string {
	if alg != idpkg.SealAlgorithmV2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(ephemeralPublicKey)
	if err != nil {
		return "xwing-chacha20-poly1305: ephemeral_public_key is not base64url"
	}
	if len(raw) != idpkg.XWingCiphertextSize {
		return "xwing-chacha20-poly1305: ephemeral_public_key must be 1120 bytes"
	}
	return ""
}

const pqRequiredDetail = "the recipient accepts only post-quantum sealed messages (xwing-chacha20-poly1305); update your app"

// admitsSeal applies the recipient's require_pq policy (PCP-0012 §4) and,
// once SEAL_V1_UNTIL has passed, refuses seal v1 to a recipient that
// publishes a post-quantum key (EPIC-032 T9).
func (s *Server) admitsSeal(ctx context.Context, recipient, alg string) bool {
	policy, _ := s.recipientPolicy(ctx, recipient)
	if !policy.AdmitsSeal(alg) {
		return false
	}
	if alg == idpkg.SealAlgorithmV2 || s.cfg.SealV1Until.IsZero() || time.Now().Before(s.cfg.SealV1Until) {
		return true
	}
	return !s.publishesKEM(recipient)
}

// publishesKEM reports whether a local identity's stored document carries a
// valid X-Wing key statement.
func (s *Server) publishesKEM(identity string) bool {
	raw, ok := s.identities.DocumentJSON(strings.ToLower(identity))
	if !ok {
		return false
	}
	doc, err := idpkg.ParseDocument(raw, false)
	if err != nil {
		return false
	}
	_, ok, err = doc.VerifiedKEMKey()
	return ok && err == nil
}
