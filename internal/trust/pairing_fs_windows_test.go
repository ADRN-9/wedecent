//go:build windows

package trust

import (
	"wedecent.com/wedecent/internal/testutil"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPairingStateDirectoryHasRestrictedACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := RotatePairingSecret(dir); err != nil {
		t.Fatal(err)
	}
	h, err := openSecureStateDir(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := verifyWindowsDirectoryACL(h); err != nil {
		t.Fatalf("state directory ACL verification failed: %v", err)
	}
}

func TestPairingRejectsWindowsReparsePointStateDirectory(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symlink unavailable: %v", err)
	}
	if _, err := RotatePairingSecret(link); err == nil {
		t.Fatal("expected reparse-point state directory rejection")
	}
}

func TestPairingRejectsBroadWindowsStateDACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := openWindowsPath(dir, windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	_ = windows.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RotatePairingSecret(dir); err == nil {
		t.Fatal("expected broad Windows state DACL rejection")
	}
}

func TestPairingRejectsWindowsSecretAndLockReparsePoints(t *testing.T) {
	t.Run("secret", func(t *testing.T) {
		dir := testutil.PrivateStateDir(t)
		secret, err := RotatePairingSecret(dir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "pairing-secret.sha256")
		target := filepath.Join(dir, "secret-target")
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("file symlink unavailable: %v", err)
		}
		if ok, err := ConsumePairingSecret(dir, secret); err == nil || ok {
			t.Fatalf("secret reparse-point consume = (%v, %v), want error", ok, err)
		}
	})
	t.Run("lock", func(t *testing.T) {
		dir := testutil.PrivateStateDir(t)
		secret, err := RotatePairingSecret(dir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "pairing-secret.sha256.lock")
		target := filepath.Join(dir, "lock-target")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("file symlink unavailable: %v", err)
		}
		if ok, err := ConsumePairingSecret(dir, secret); err == nil || ok {
			t.Fatalf("lock reparse-point consume = (%v, %v), want error", ok, err)
		}
	})
}

func TestPairingRejectsWindowsSecretAndLockHardLinks(t *testing.T) {
	t.Run("secret", func(t *testing.T) {
		dir := testutil.PrivateStateDir(t)
		secret, err := RotatePairingSecret(dir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "pairing-secret.sha256")
		if err := os.Link(path, filepath.Join(dir, "secret-hardlink")); err != nil {
			t.Skipf("hard links unavailable: %v", err)
		}
		if ok, err := ConsumePairingSecret(dir, secret); err == nil || ok {
			t.Fatalf("secret hard-link consume = (%v, %v), want error", ok, err)
		}
	})
	t.Run("lock", func(t *testing.T) {
		dir := testutil.PrivateStateDir(t)
		secret, err := RotatePairingSecret(dir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "pairing-secret.sha256.lock")
		if err := os.Link(path, filepath.Join(dir, "lock-hardlink")); err != nil {
			t.Skipf("hard links unavailable: %v", err)
		}
		if ok, err := ConsumePairingSecret(dir, secret); err == nil || ok {
			t.Fatalf("lock hard-link consume = (%v, %v), want error", ok, err)
		}
	})
}

func TestWindowsStateDACLDoesNotAuthorizeTokenDefaultOwnerGroup(t *testing.T) {
	userSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1000")
	if err != nil {
		t.Fatal(err)
	}
	defaultOwnerGroup, err := windows.StringToSid("S-1-5-32-545")
	if err != nil {
		t.Fatal(err)
	}
	if !windowsStateACLPrincipalAllowed(userSID.String(), userSID) {
		t.Fatal("token user was not authorized by the DACL policy")
	}
	if !windowsStateACLPrincipalAllowed("SY", userSID) ||
		!windowsStateACLPrincipalAllowed("S-1-5-18", userSID) ||
		!windowsStateACLPrincipalAllowed("BA", userSID) ||
		!windowsStateACLPrincipalAllowed("S-1-5-32-544", userSID) {
		t.Fatal("fixed SYSTEM/Administrators principals were not authorized")
	}
	if windowsStateACLPrincipalAllowed(defaultOwnerGroup.String(), userSID) {
		t.Fatal("token default-owner group was implicitly authorized by the DACL policy")
	}
}

func TestWindowsStateOwnerAcceptsTokenUserAndDefaultOwner(t *testing.T) {
	userSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1000")
	if err != nil {
		t.Fatal(err)
	}
	administratorSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatal(err)
	}
	unrelatedSID, err := windows.StringToSid("S-1-5-21-2000-2000-2000-2000")
	if err != nil {
		t.Fatal(err)
	}
	if !windowsStateOwnerAllowed(userSID, userSID, administratorSID) {
		t.Fatal("process token user ownership was rejected")
	}
	if !windowsStateOwnerAllowed(administratorSID, userSID, administratorSID) {
		t.Fatal("elevated token default-owner ownership was rejected")
	}
	if windowsStateOwnerAllowed(unrelatedSID, userSID, administratorSID) {
		t.Fatal("unrelated owner SID was accepted")
	}
	if !windowsStateOwnerAllowed(administratorSID, userSID, unrelatedSID) {
		t.Fatal("fixed BUILTIN Administrators ownership was rejected")
	}
	if windowsStateOwnerAllowed(nil, userSID, administratorSID) {
		t.Fatal("missing owner SID was accepted")
	}
}
