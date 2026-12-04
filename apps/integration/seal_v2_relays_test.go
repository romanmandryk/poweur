package integration_test

import (
	"strings"
	"testing"
)

// EPIC-032 E32-T4 / E32-T5: two CLI identities on two relays both publish
// X-Wing keys, so a send between them is sealed v2 end to end, through the
// forwarding hop, and still opens. A recipient whose policy requires
// post-quantum still receives it.
func TestINT_PQ_SealV2AcrossRelays(t *testing.T) {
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

	// Bob refuses anything classical.
	runCLI(t, bobHome, "policy", "set", "open", "--require-pq")
	if out, _ := runCLI(t, bobHome, "policy", "show"); !strings.Contains(out, "post-quantum: required") {
		t.Fatalf("policy show: %s", out)
	}

	secret := "sealed against tomorrow's computers"
	sent, _ := runCLI(t, aliceHome, "send", "bob.example.org", secret, "--json")
	if !strings.Contains(sent, "xwing-chacha20-poly1305") {
		t.Fatalf("send was not sealed v2: %s", sent)
	}

	stdout, _ := runCLI(t, bobHome, "inbox")
	assertDecryptedInbox(t, stdout, "alice.poweur.net", secret)
}
