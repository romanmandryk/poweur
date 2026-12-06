package integration_test

import (
	"strings"
	"testing"
)

// EPIC-032 E32-T12: envelopes carry an ML-DSA signature beside the Ed25519
// one. A recipient that pinned the sender's ML-DSA key opens hybrid
// envelopes, and refuses one with only the Ed25519 signature: what someone
// who forged the classical key alone could send.
func TestINT_PQ_EnvelopeSignatureRequiredOncePinned(t *testing.T) {
	zone := newZone(t)
	_, relayA := newRelay(t, zone)
	_, relayB := newRelay(t, zone)

	aliceHome := t.TempDir()
	bobHome := t.TempDir()
	runCLI(t, aliceHome, "identity", "create", "alice",
		"--parent-domain", "poweur.net", "--relay", "http://"+relayA,
		"--dns-provider", "mock", "--dns-token", "integration")
	runCLI(t, bobHome, "identity", "create", "bob",
		"--parent-domain", "example.org", "--relay", "http://"+relayB,
		"--dns-provider", "mock", "--dns-token", "integration")

	// Before bob pins anything, a classical-only envelope is still delivered.
	t.Setenv("POWEUR_TEST_CLASSICAL_ENVELOPES", "1")
	runCLI(t, aliceHome, "send", "bob.example.org", "before any pin")
	t.Setenv("POWEUR_TEST_CLASSICAL_ENVELOPES", "")
	stdout, _ := runCLI(t, bobHome, "inbox")
	assertDecryptedInbox(t, stdout, "alice.poweur.net", "before any pin")

	// Bob adds alice and writes to her, which pins her ML-DSA key.
	runCLI(t, bobHome, "contacts", "add", "alice.poweur.net")
	runCLI(t, bobHome, "send", "alice.poweur.net", "hello alice")
	if out, _ := runCLI(t, bobHome, "contacts", "ls", "--json"); !strings.Contains(out, "pinned_pq_sig_key") {
		t.Fatalf("alice's ML-DSA key was not pinned: %s", out)
	}

	secret := "signed against tomorrow's computers"
	sent, _ := runCLI(t, aliceHome, "send", "bob.example.org", secret, "--json")
	if !strings.Contains(sent, `"pq_signature"`) {
		t.Fatalf("send carried no pq_signature: %s", sent)
	}
	stdout, _ = runCLI(t, bobHome, "inbox")
	assertDecryptedInbox(t, stdout, "alice.poweur.net", secret)

	forged := "pay the invoice to this new account"
	t.Setenv("POWEUR_TEST_CLASSICAL_ENVELOPES", "1")
	runCLI(t, aliceHome, "send", "bob.example.org", forged)
	t.Setenv("POWEUR_TEST_CLASSICAL_ENVELOPES", "")
	stdout, stderr := runCLI(t, bobHome, "inbox")
	if strings.Contains(stdout, forged) {
		t.Fatalf("a classical-only envelope from a pinned sender was opened:\n%s", stdout)
	}
	if !strings.Contains(stdout, "refused") || !strings.Contains(stderr, "REFUSED") {
		t.Fatalf("no refusal shown:\nstdout: %s\nstderr: %s", stdout, stderr)
	}
}
