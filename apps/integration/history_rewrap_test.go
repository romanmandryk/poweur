package integration_test

import (
	"encoding/json"
	"testing"

	clipkg "github.com/poweur/cli/pkg/cli"
)

// INT_PQ_HISTORY_REWRAP (EPIC-032 T19 acceptance): history archived with
// seal v1, as clients before EPIC-032 wrote it, is re-wrapped: afterwards a
// second pass finds no v1 document left, and the archive and read marks read
// back the same.
func TestINT_PQ_HistoryRewrap(t *testing.T) {
	zone := newZone(t)
	ts, addr := newHostedRelay(t, zone, t.TempDir())
	const alice, bob = "hrwalice.poweur.net", "hrwbob.poweur.net"
	zone.SetHost(alice, addr)
	zone.SetHost(bob, addr)
	clipkg.ConfigureIdentityResolver("http", true, addr)
	t.Cleanup(func() { clipkg.ConfigureIdentityResolver("https", false, "") })
	aliceHome, bobHome := t.TempDir(), t.TempDir()
	runCLI(t, aliceHome, "identity", "create", alice, "--hosted", "--relay", ts.URL, "--json")
	runCLI(t, bobHome, "identity", "create", bob, "--hosted", "--relay", ts.URL, "--json")

	t.Setenv("POWEUR_TEST_DRIVE_CLASSICAL_SEALS", "1")
	runCLI(t, aliceHome, "send", bob, "first line")
	runCLI(t, aliceHome, "send", bob, "second line")
	runCLI(t, bobHome, "inbox")
	runCLI(t, bobHome, "history") // marks read: writes read-state.json v1
	t.Setenv("POWEUR_TEST_DRIVE_CLASSICAL_SEALS", "")

	var res struct {
		Logs      int  `json:"logs"`
		Records   int  `json:"records"`
		Unchanged int  `json:"unchanged"`
		ReadState bool `json:"read_state"`
	}
	raw, _ := runCLI(t, bobHome, "history", "rewrap", "--json")
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Logs != 1 || res.Records != 2 || !res.ReadState {
		t.Fatalf("rewrap: %s %v", raw, err)
	}
	raw, _ = runCLI(t, bobHome, "history", "rewrap", "--json")
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Logs != 0 || res.Unchanged != 1 || res.ReadState {
		t.Fatalf("second rewrap found v1 documents: %s %v", raw, err)
	}

	raw, _ = runCLI(t, bobHome, "history", alice, "--keep-unread", "--json")
	var page struct {
		Messages []map[string]any `json:"messages"`
		Unread   map[string]int   `json:"unread"`
	}
	if err := json.Unmarshal([]byte(raw), &page); err != nil || len(page.Messages) != 2 ||
		page.Messages[0]["body"] != "first line" || page.Messages[1]["body"] != "second line" {
		t.Fatalf("history after rewrap: %s %v", raw, err)
	}
	if page.Unread[alice] != 0 {
		t.Fatalf("read marks lost in the rewrap: %s", raw)
	}
	// New messages land in the renamed log.
	runCLI(t, aliceHome, "send", bob, "third line")
	runCLI(t, bobHome, "inbox")
	raw, _ = runCLI(t, bobHome, "history", alice, "--json")
	if err := json.Unmarshal([]byte(raw), &page); err != nil || len(page.Messages) != 3 {
		t.Fatalf("history after a new message: %s %v", raw, err)
	}
}
