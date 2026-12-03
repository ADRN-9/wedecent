//go:build !windows

package trust

import (
	"os"
	"path/filepath"
	"testing"

	"wedecent.com/wedecent/internal/testutil"
)

func TestPairingRejectsSymlinkStateDirectory(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := RotatePairingSecret(link); err == nil {
		t.Fatal("expected symlink state directory rejection")
	}
}

func TestPairingRejectsInsecureStateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := RotatePairingSecret(dir); err == nil {
		t.Fatal("expected group/world-accessible state directory rejection")
	}
}

func TestConsumePairingSecretRejectsSymlinkAndHardlinkFiles(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		dir := testutil.PrivateStateDir(t)
		secret := "test-secret"
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte(HashSecret(secret)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "pairing-secret.sha256")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if ok, err := ConsumePairingSecret(dir, secret); err == nil || ok {
			t.Fatalf("symlink consume result=(%v,%v), want error", ok, err)
		}
		if _, err := RotatePairingSecret(dir); err == nil {
			t.Fatal("rotation unexpectedly replaced a symlink secret file")
		}
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("symlink target was modified: %v", err)
		}
	})
	t.Run("hardlink", func(t *testing.T) {
		dir := testutil.PrivateStateDir(t)
		secret := "test-secret"
		path := filepath.Join(dir, "pairing-secret.sha256")
		if err := os.WriteFile(path, []byte(HashSecret(secret)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(path, filepath.Join(dir, "outside-link")); err != nil {
			t.Skipf("hard links unavailable: %v", err)
		}
		if ok, err := ConsumePairingSecret(dir, secret); err == nil || ok {
			t.Fatalf("hardlink consume result=(%v,%v), want error", ok, err)
		}
		if _, err := RotatePairingSecret(dir); err == nil {
			t.Fatal("rotation unexpectedly replaced a hard-linked secret file")
		}
	})
}

func TestConsumePairingSecretBoundedReadBoundary(t *testing.T) {
	t.Run("128-bytes-accepted", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		secret := "boundary-secret"
		data := []byte(HashSecret(secret) + "\n")
		for len(data) < 128 {
			data = append(data, ' ')
		}
		path := filepath.Join(dir, "pairing-secret.sha256")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		ok, err := ConsumePairingSecret(dir, secret)
		if err != nil || !ok {
			t.Fatalf("128-byte redemption = (%v, %v), want (true, nil)", ok, err)
		}
	})
	t.Run("129-bytes-rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		secret := "boundary-secret"
		data := []byte(HashSecret(secret) + "\n")
		for len(data) < 129 {
			data = append(data, ' ')
		}
		path := filepath.Join(dir, "pairing-secret.sha256")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		ok, err := ConsumePairingSecret(dir, secret)
		if err == nil || ok {
			t.Fatalf("129-byte redemption = (%v, %v), want error", ok, err)
		}
		got, readErr := os.ReadFile(path)
		if readErr != nil || len(got) != 129 {
			t.Fatalf("oversized pairing record changed: length=%d err=%v", len(got), readErr)
		}
	})
}
