package integration_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	relaypkg "github.com/poweur/api/pkg/relay"
	clipkg "github.com/poweur/cli/pkg/cli"
)

// classicalWraps walks every object in the relay's bucket and returns where
// a node key, name or content key is still sealed v1: a 32-byte X25519
// ephemeral key rather than the 1120-byte X-Wing encapsulation.
func classicalWraps(t *testing.T, cfg relaypkg.Config) []string {
	t.Helper()
	var found []string
	var walk func(where string, v any)
	walk = func(where string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if k == "node_key" || k == "content_key" || k == "name" {
					if sealed, ok := child.(map[string]any); ok {
						if eph, ok := sealed["ephemeral_public_key"].(string); ok {
							if raw, err := base64.RawURLEncoding.DecodeString(eph); err == nil && len(raw) == 32 {
								found = append(found, where+"."+k)
							}
						}
					}
				}
				walk(where+"."+k, child)
			}
		case []any:
			for _, child := range x {
				walk(where, child)
			}
		}
	}
	err := relaypkg.WalkStore(context.Background(), cfg, func(key string, data []byte) error {
		if !strings.HasPrefix(key, "drives/") || !strings.HasSuffix(key, ".json") {
			return nil
		}
		var v any
		if json.Unmarshal(data, &v) == nil {
			walk(key, v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// INT_PQ_DRIVE_REWRAP (EPIC-032 T6 acceptance): a drive written with seal
// v1 (as clients before EPIC-032 did) is re-wrapped, the relay collects,
// and a full copy of the bucket then holds no node key, name or content key
// sealed only with v1 — while the owner and a member still read the file.
func TestINT_PQ_DriveRewrapLeavesNoClassicalWraps(t *testing.T) {
	zone := newZone(t)
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	cfg := relaypkg.Config{
		ListenAddr: addr, RelayAddress: addr, RelayScheme: "http",
		DNSTTL: time.Minute, ChallengeTTL: time.Minute, Version: "integration-test",
		DataDir: t.TempDir(), HostedDomains: []string{"poweur.net"}, ResolverAllowPrivate: true,
		RateLimits: relaypkg.RateLimits{PerMinute: 1000, PerHour: 10000, PerDay: 100000},
		// Superseded versions are collected at once instead of after 30 days.
		DriveRetention: time.Nanosecond,
	}
	providers := relaypkg.NewProviderFactory(cfg)
	relaypkg.RegisterProvider(providers, "mock", zone.Provider())
	server := relaypkg.NewServer(cfg, zone, providers)
	ts.Config.Handler = relaypkg.Router(server)
	ts.Start()
	t.Cleanup(ts.Close)

	const alice, bob = "rwalice.poweur.net", "rwbob.poweur.net"
	zone.SetHost(alice, addr)
	zone.SetHost(bob, addr)
	clipkg.ConfigureIdentityResolver("http", true, addr)
	t.Cleanup(func() { clipkg.ConfigureIdentityResolver("https", false, "") })
	aliceHome, bobHome := t.TempDir(), t.TempDir()
	runCLI(t, aliceHome, "identity", "create", alice, "--hosted", "--relay", ts.URL, "--json")
	runCLI(t, bobHome, "identity", "create", bob, "--hosted", "--relay", ts.URL, "--json")

	// Written the old way: every envelope sealed v1.
	t.Setenv("POWEUR_TEST_DRIVE_CLASSICAL_SEALS", "1")
	doc := filepath.Join(t.TempDir(), "plan.txt")
	if err := os.WriteFile(doc, []byte("the plan"), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, aliceHome, "drive", "mkdir", "/Plans", "--json")
	runCLI(t, aliceHome, "drive", "put", doc, "/Plans/plan.txt", "--json")
	runCLI(t, aliceHome, "drive", "put", doc, "/Plans/plan.txt", "--json") // a superseded version too
	raw, _ := runCLI(t, aliceHome, "drive", "share", "add", "/Plans", bob, "--role", "read", "--no-offer", "--json")
	var share map[string]string
	if err := json.Unmarshal([]byte(raw), &share); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv("POWEUR_TEST_DRIVE_CLASSICAL_SEALS")
	if len(classicalWraps(t, cfg)) == 0 {
		t.Fatal("the legacy drive has no v1 wraps to upgrade; the test proves nothing")
	}

	raw, _ = runCLI(t, aliceHome, "drive", "rewrap", "--json")
	var res struct {
		Resealed int `json:"resealed"`
		Reissued int `json:"reissued"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Resealed < 3 || res.Reissued != 1 {
		t.Fatalf("rewrap: %s %v", raw, err)
	}
	// Resumable and idempotent: a second run finds nothing left.
	raw, _ = runCLI(t, aliceHome, "drive", "rewrap", "--json")
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Resealed != 0 || res.Reissued != 0 {
		t.Fatalf("second rewrap: %s %v", raw, err)
	}

	server.CollectDrives(context.Background())
	if left := classicalWraps(t, cfg); len(left) > 0 {
		t.Fatalf("v1 wraps left after re-wrap and collection:\n%s", strings.Join(left, "\n"))
	}

	// Keys were kept, so content was not re-encrypted and everyone still reads.
	out := filepath.Join(t.TempDir(), "owner.txt")
	runCLI(t, aliceHome, "drive", "get", "/Plans/plan.txt", out, "--json")
	if got, _ := os.ReadFile(out); string(got) != "the plan" {
		t.Fatalf("owner read after rewrap: %q", got)
	}
	out = filepath.Join(t.TempDir(), "member.txt")
	runCLI(t, bobHome, "drive", "get", "/"+share["node"]+"/plan.txt", out, "--drive", alice, "--json")
	if got, _ := os.ReadFile(out); string(got) != "the plan" {
		t.Fatalf("member read after rewrap: %q", got)
	}
}
