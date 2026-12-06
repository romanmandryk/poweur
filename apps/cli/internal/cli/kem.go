package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/poweur/cli/internal/config"
	cryptoe2e "github.com/poweur/cli/internal/crypto"
	"github.com/poweur/cli/internal/identity"
	idpkg "github.com/poweur/identity"
)

// Post-quantum KEM statements from the CLI (PCP-0012 §3, EPIC-032 E32-T3).
//
// `poweur identity kem` makes sure the identity's X-Wing key is published:
// seed-based identities derive it, older ones get a random `.kem` file, and
// the signed statement goes to the relay unless it already serves this key.

// kemDNSRecord is the optional TXT record that commits DNS to the KEM key.
func kemDNSRecord(identityValue string, kemPub []byte) string {
	return fmt.Sprintf("_poweur-enc.%s TXT \"poweur-kemhash=%s\"", identityValue, idpkg.KEMKeyHash(kemPub))
}

// fetchIdentityDocument reads the stored id.json through the relay.
func fetchIdentityDocument(ctx context.Context, relayURL, identityValue string) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relayURL+"/identities/"+url.PathEscape(identityValue), nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, parseErrorResponse("identity lookup failed", resp)
	}
	var out struct {
		IdentityDocument json.RawMessage `json:"identity_document"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.IdentityDocument, nil
}

// PublishKEMStatement sends a signed statement to the relay.
func PublishKEMStatement(ctx context.Context, relayURL, identityValue string, st idpkg.KEMStatement) error {
	payload, err := json.Marshal(st)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, relayURL+"/identities/"+url.PathEscape(identityValue)+"/kem", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return parseErrorResponse("kem statement publish failed", resp)
	}
	return nil
}

// PublishPQStatement sends a pq_sig statement, with the kem statement it
// covers when that changes too, to PUT /identities/{id}/pq (PCP-0013).
func PublishPQStatement(ctx context.Context, relayURL, identityValue string, kem *idpkg.KEMStatement, pq idpkg.PQStatement) error {
	payload, err := json.Marshal(map[string]any{"kem": kem, "pq_sig": pq})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, relayURL+"/identities/"+url.PathEscape(identityValue)+"/pq", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return parseErrorResponse("pq statement publish failed", resp)
	}
	return nil
}

// EnsureKEMPublished publishes the identity's X-Wing key and its ML-DSA-65
// statement (PCP-0012, PCP-0013) unless the relay already serves both.
// Returns "published", "current" or an error.
func EnsureKEMPublished(ctx context.Context, relayURL, keysDir, identityValue string) (status string, kemPub []byte, err error) {
	kemSeed, _, err := identity.LoadOrCreateKEMSeed(keysDir, identityValue)
	if err != nil {
		return "", nil, err
	}
	if kemPub, err = idpkg.XWingPublicKey(kemSeed); err != nil {
		return "", nil, err
	}
	pqSeed, err := identity.LoadOrCreatePQSeed(keysDir, identityValue)
	if err != nil {
		return "", nil, err
	}
	pqPub, err := idpkg.PQPublicKey(pqSeed)
	if err != nil {
		return "", nil, err
	}
	raw, err := fetchIdentityDocument(ctx, relayURL, identityValue)
	if err != nil {
		return "", nil, err
	}
	var doc idpkg.IdentityDocument
	parsed := false
	if len(raw) > 0 {
		doc, err = idpkg.ParseDocument(raw, false)
		parsed = err == nil
	}
	kemCurrent, pqCurrent := false, false
	if parsed {
		key, ok, _ := doc.VerifiedKEMKey()
		kemCurrent = ok && bytes.Equal(key, kemPub)
		pq, ok, _ := doc.VerifiedPQKey()
		pqCurrent = ok && bytes.Equal(pq, pqPub)
	}
	if kemCurrent && pqCurrent {
		return "current", kemPub, nil
	}
	priv, err := identity.LoadPrivateKey(identity.KeyPath(keysDir, identityValue))
	if err != nil {
		return "", nil, err
	}
	var kemSt *idpkg.KEMStatement
	if !kemCurrent {
		st, err := idpkg.NewKEMStatement(identityValue, kemPub, time.Now(), priv)
		if err != nil {
			return "", nil, err
		}
		kemSt = &st
	}
	if !parsed {
		// No stored document to sign: the relay answers why.
		if kemSt == nil {
			return "", nil, errors.New("the relay serves no identity document")
		}
		return "published", kemPub, PublishKEMStatement(ctx, relayURL, identityValue, *kemSt)
	}
	target := doc
	if kemSt != nil {
		target.KEM = kemSt
	}
	pq, err := idpkg.NewPQStatement(target, pqSeed, time.Now(), priv, nil)
	if err != nil {
		return "", nil, err
	}
	if err := PublishPQStatement(ctx, relayURL, identityValue, kemSt, pq); err != nil {
		return "", nil, err
	}
	return "published", kemPub, nil
}

func runIdentityKEM(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fs := flag.NewFlagSet("identity kem", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useIdentity := fs.String("use-identity", "", "override identity for this command")
	relayURL := fs.String("relay", cfg.RelayURL, "relay base url")
	jsonOut := fs.Bool("json", false, "output json")
	if err := fs.Parse(normalizeArgs(args, map[string]bool{"--json": true})); err != nil {
		return 1
	}
	identityValue := resolveIdentity(*useIdentity, cfg.Identity)
	if identityValue == "" || *relayURL == "" {
		fmt.Fprintln(stderr, "identity and relay url required")
		return 1
	}
	keysDir := cfg.KeysDir
	if keysDir == "" {
		if keysDir, err = config.KeysDir(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, kemPub, err := EnsureKEMPublished(ctx, *relayURL, keysDir, identityValue)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintln(stderr, "relay did not answer in time")
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	output := map[string]any{
		"identity":       identityValue,
		"status":         status,
		"kem_public_key": idpkg.FormatXWingPublicKey(kemPub),
		"kem_hash":       idpkg.KEMKeyHash(kemPub),
		"kem_dns_record": kemDNSRecord(identityValue, kemPub),
	}
	if pqSeed, err := identity.LoadPQSeed(keysDir, identityValue); err == nil {
		if pqPub, err := idpkg.PQPublicKey(pqSeed); err == nil {
			output["pq_public_key"] = idpkg.FormatPQPublicKey(pqPub)
		}
	}
	human := fmt.Sprintf("post-quantum keys %s for %s\noptional DNS commitment (own domains): %s\n", status, identityValue, kemDNSRecord(identityValue, kemPub))
	return writeOutput(stdout, *jsonOut, output, human)
}

// loadDecryptKeys reads the identity's X25519 key and X-Wing seed, either of
// which may be missing (nil). It never creates a KEM key.
func loadDecryptKeys(keysDir, identityValue string) cryptoe2e.DecryptKeys {
	var keys cryptoe2e.DecryptKeys
	keys.X25519, _ = identity.LoadEncryptionPrivateKey(identity.EncryptionKeyPath(keysDir, identityValue))
	keys.KEM, _ = identity.LoadKEMSeed(keysDir, identityValue)
	return keys
}

// relayDocCache holds what recipientDocument made of a DNS answer for this
// process, so one send does not fetch twice (the pin check and the seal).
var relayDocCache sync.Map // identity + signing key → idpkg.IdentityDocument

// recipientDocument is res.Document when it came from the web, and otherwise
// (DNS alone answered: no web host for the identity) the recipient relay's
// signed copy when it is signed by the key DNS confirmed and matches the DNS
// kemhash commitment (EPIC-032 E32-T12: a PCP-0013 statement covers only the
// signed copy). Failing that, the DNS document completed with the relay's
// kem statement, signed by the same key (PCP-0012 §3). Either way the relay
// can withhold, not forge.
func recipientDocument(ctx context.Context, cfg config.Config, recipient string, res idpkg.Result) idpkg.IdentityDocument {
	if res.Source != idpkg.SourceDNS || res.Document.Signature != "" {
		return res.Document
	}
	// Keyed by the DNS-confirmed signing key too: a re-created identity is
	// someone else, and in-process callers (tests) see many of them.
	key := strings.ToLower(recipient) + "|" + idpkg.NormalizePublicKeyKey(res.Document.PublicKey) + "|" + res.KEMHash
	if cached, ok := relayDocCache.Load(key); ok {
		return cached.(idpkg.IdentityDocument)
	}
	relayURL, err := resolveRecipientRelayURL(ctx, recipient, cfg)
	if err != nil {
		return res.Document
	}
	raw, err := fetchIdentityDocument(ctx, relayURL, recipient)
	if err != nil {
		return res.Document
	}
	doc, ok := idpkg.AdoptSignedDocument(res.Document, raw, res.KEMHash)
	if !ok {
		var other idpkg.IdentityDocument
		if json.Unmarshal(raw, &other) == nil {
			doc, _ = idpkg.AdoptKEMStatement(res.Document, other, res.KEMHash)
		}
	}
	relayDocCache.Store(key, doc)
	return doc
}
