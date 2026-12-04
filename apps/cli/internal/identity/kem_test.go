package identity

import (
	"bytes"
	"errors"
	"os"
	"testing"

	idpkg "github.com/poweur/identity"
)

func TestLoadKEMSeed_DerivesFromSeed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	seed := bytes.Repeat([]byte{4}, SeedLen)
	if _, err := SaveSeed("a.test", seed); err != nil {
		t.Fatal(err)
	}
	keysDir := dir + "/.poweur/keys"
	got, created, err := LoadOrCreateKEMSeed(keysDir, "a.test")
	if err != nil || created {
		t.Fatalf("derive: created=%v err=%v", created, err)
	}
	_, want, _ := idpkg.DeriveKEMKey(seed)
	if !bytes.Equal(got, want) {
		t.Fatal("not the seed-derived kem key")
	}
	if _, err := os.Stat(KEMKeyPath(keysDir, "a.test")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a seed identity must not get a .kem file")
	}
}

func TestLoadOrCreateKEMSeed_LegacyIdentity(t *testing.T) {
	keysDir := t.TempDir()
	if _, err := LoadKEMSeed(keysDir, "old.test"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing key: %v", err)
	}
	first, created, err := LoadOrCreateKEMSeed(keysDir, "old.test")
	if err != nil || !created || len(first) != idpkg.XWingSeedSize {
		t.Fatalf("create: %v %v", created, err)
	}
	info, err := os.Stat(KEMKeyPath(keysDir, "old.test"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf(".kem file: %v", err)
	}
	again, created, err := LoadOrCreateKEMSeed(keysDir, "old.test")
	if err != nil || created || !bytes.Equal(first, again) {
		t.Fatal("second call must load the same key")
	}
}

func TestLoadKEMSeed_ExplicitFileWins(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	keysDir := dir + "/.poweur/keys"
	if _, err := SaveSeed("a.test", bytes.Repeat([]byte{4}, SeedLen)); err != nil {
		t.Fatal(err)
	}
	explicit := bytes.Repeat([]byte{9}, idpkg.XWingSeedSize)
	if err := os.WriteFile(KEMKeyPath(keysDir, "a.test"), []byte("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadKEMSeed(keysDir, "a.test")
	if err != nil || !bytes.Equal(got, explicit) {
		t.Fatalf("explicit .kem: %v", err)
	}
	if err := os.WriteFile(KEMKeyPath(keysDir, "a.test"), []byte("AAAA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKEMSeed(keysDir, "a.test"); err == nil {
		t.Fatal("short .kem accepted")
	}
}
