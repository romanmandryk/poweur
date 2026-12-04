package integration_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	idpkg "github.com/poweur/identity"
)

// EPIC-032 E32-T18: pairing moves the seed under X-Wing. An older device that
// offers only an X25519 key is refused by the CLI approver unless the person
// passes --allow-classical, and then gets exactly the v1 seal it can open.
func TestINT_PQ_PairingRefusesClassicalWithoutConsent(t *testing.T) {
	relay := newDrillRelay(t, "pqpair.poweur.net")
	approverHome := t.TempDir()
	seed := createSeedIdentity(t, approverHome, "pqpair.poweur.net", relay.url)

	// What a pre-PCP-0012 build offers.
	xPub, xPriv, err := idpkg.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	ephPub := base64.RawURLEncoding.EncodeToString(xPub)
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	commitment := idpkg.PairingCommitment(ephPub, nonce)
	base := relay.url + "/identities/pqpair.poweur.net/enroll"
	var offer struct {
		RendezvousID string `json:"rendezvous_id"`
		ClaimToken   string `json:"claim_token"`
	}
	pqPostJSON(t, base+"/offer", "", map[string]string{"commitment": commitment}, http.StatusCreated, &offer)
	link := idpkg.PairingLink("https://app.test/", "pqpair.poweur.net", offer.RendezvousID, commitment)

	// The approver contributes its nonce, the old device reveals.
	runCLIFull(t, approverHome, "key", "approve", link, "--relay", relay.url, "--no-wait", "--json")
	pqPostJSON(t, base+"/"+offer.RendezvousID+"/reveal", offer.ClaimToken,
		map[string]string{"ephemeral_public_key": ephPub, "commit_nonce": nonce}, http.StatusNoContent, nil)

	code, _, errOut := runCLIFull(t, approverHome, "key", "approve", link, "--relay", relay.url, "--json")
	if code == 0 || !strings.Contains(errOut, "--allow-classical") {
		t.Fatalf("classical pairing approved without consent: %d %s", code, errOut)
	}
	if code, out, errOut := runCLIFull(t, approverHome, "key", "approve", link, "--relay", relay.url, "--allow-classical", "--json"); code != 0 || !strings.Contains(out, `"approved": true`) {
		t.Fatalf("approve --allow-classical = %d %s %s", code, out, errOut)
	}

	var poll struct {
		State  string `json:"state"`
		Sealed string `json:"sealed"`
	}
	pqGetJSON(t, base+"/"+offer.RendezvousID, offer.ClaimToken, &poll)
	got, err := idpkg.OpenPairingSeed(poll.Sealed, commitment, xPriv, false)
	if err != nil {
		t.Fatalf("old device cannot open what it was sent: %v", err)
	}
	if base64.RawURLEncoding.EncodeToString(got) != seed {
		t.Fatal("wrong seed delivered")
	}
}

func pqPostJSON(t *testing.T, url, token string, body any, want int, out any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("POST %s = %d, want %d", url, resp.StatusCode, want)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

func pqGetJSON(t *testing.T, url, token string, out any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}
