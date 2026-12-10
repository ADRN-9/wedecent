//go:build windows

package trust

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"wedecent.com/wedecent/internal/testutil"
)

func TestPairingStateDirectoryHasRestrictedACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := RotatePairingSecret(dir); err != nil {
		t.Fatal(err)
	}
	h, err := openSecureStateDir(dir, false, nil)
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

func TestWindowsStateDACLRequiresExactRuntimeContract(t *testing.T) {
	serviceSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	valid := "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"
	if err := validateWindowsStateDACL(valid, serviceSID, true, true, []string{""}); err != nil {
		t.Fatalf("exact protected ACL rejected: %v", err)
	}
	invalid := []struct {
		name string
		sddl string
	}{
		{"unprotected", "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"missing system", "D:P(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"unexpected everyone", "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")(A;;FA;;;WD)"},
		{"duplicate system", "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-18)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"deny ACE", "D:P(D;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"broad mask", "D:P(A;;GA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"read-only mask", "D:P(A;;FR;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"inherited runtime ACE", "D:P(A;ID;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"object ACE", "D:P(A;;FA;00112233-4455-6677-8899-AABBCCDDEEFF;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"},
		{"installer SID", "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-1000-1000-1000-1000)"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateWindowsStateDACL(tt.sddl, serviceSID, true, true, []string{""}); err == nil {
				t.Fatal("invalid ACL was accepted")
			}
		})
	}
}

func TestWindowsStateDACLAcceptsAutoInheritedControlFlags(t *testing.T) {
	serviceSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	protected := "D:PAI(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"
	if err := validateWindowsStateDACL(protected, serviceSID, true, true, []string{""}); err != nil {
		t.Fatalf("protected auto-inherited ACL rejected: %v", err)
	}
	migration := "D:AI(A;ID;RC;;;OW)(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;" + serviceSID.String() + ")"
	if err := validateWindowsStateDACL(migration, serviceSID, false, false, []string{"", "ID"}); err != nil {
		t.Fatalf("auto-inherited migration ACL rejected: %v", err)
	}
	if err := validateWindowsStateDACL("D:PAR(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")", serviceSID, true, true, []string{""}); err == nil {
		t.Fatal("unexpected protected DACL control flags were accepted")
	}
}

func TestWindowsStateDACLAllowsOnlyInheritedMigrationShape(t *testing.T) {
	serviceSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	migration := "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;" + serviceSID.String() + ")"
	if err := validateWindowsStateDACL(migration, serviceSID, false, false, []string{"", "ID"}); err != nil {
		t.Fatalf("restricted inherited migration ACL rejected: %v", err)
	}
	if err := validateWindowsStateDACL(migration+"(A;ID;FA;;;WD)", serviceSID, false, false, []string{"", "ID"}); err == nil {
		t.Fatal("migration ACL with unexpected principal was accepted")
	}
}

func TestWindowsServiceProcessIdentityRejectsBuiltInAccounts(t *testing.T) {
	for _, sidText := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544"} {
		sid, err := windows.StringToSid(sidText)
		if err != nil {
			t.Fatal(err)
		}
		if windowsServiceProcessIdentityAllowed(sid) {
			t.Fatalf("built-in process identity %s was accepted", sidText)
		}
	}
	standard, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	if !windowsServiceProcessIdentityAllowed(standard) {
		t.Fatal("standard service account SID was rejected")
	}
	if windowsServiceProcessIdentityAllowed(nil) {
		t.Fatal("missing process identity was accepted")
	}
}

func TestPairingServiceSIDAuthorizationFailsClosed(t *testing.T) {
	if _, err := RotatePairingSecretForService(t.TempDir(), ""); err == nil {
		t.Fatal("missing service SID was accepted")
	}
	if err := rotatePairingSecretFileForService(t.TempDir(), "test-secret", "not-a-sid"); err == nil {
		t.Fatal("malformed service SID was accepted")
	}
}

func TestPairingServiceSIDRejectsInstallerIdentity(t *testing.T) {
	installerSID, err := currentWindowsUserSID()
	if err != nil {
		t.Fatal(err)
	}
	if err := rotatePairingSecretFileForService(t.TempDir(), "test-secret", installerSID.String()); err == nil {
		t.Fatal("installer identity was accepted as the dedicated service SID")
	}
}

func TestWindowsStateOwnerAllowsPlatformOrConfiguredService(t *testing.T) {
	installerSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1000")
	if err != nil {
		t.Fatal(err)
	}
	serviceSID, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	administrators, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		t.Fatal(err)
	}
	defaultOwnerGroup, err := windows.StringToSid("S-1-5-32-545")
	if err != nil {
		t.Fatal(err)
	}
	unrelatedSID, err := windows.StringToSid("S-1-5-21-2000-2000-2000-2000")
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []*windows.SID{administrators, system, serviceSID} {
		if !windowsStateOwnerAllowed(owner, serviceSID) {
			t.Fatalf("approved owner SID %v was rejected", owner)
		}
	}
	for _, owner := range []*windows.SID{installerSID, defaultOwnerGroup, unrelatedSID, nil} {
		if windowsStateOwnerAllowed(owner, serviceSID) {
			t.Fatalf("unapproved owner SID %v was accepted", owner)
		}
	}
	if windowsStateOwnerAllowed(serviceSID, installerSID) {
		t.Fatal("service SID was accepted when a different service identity was configured")
	}
}

type testGenericMapping struct {
	GenericRead    uint32
	GenericWrite   uint32
	GenericExecute uint32
	GenericAll     uint32
}

func windowsAccessCheck(token windows.Token, descriptor *windows.SECURITY_DESCRIPTOR, desired uint32) (bool, error) {
	proc := syscall.NewLazyDLL("advapi32.dll").NewProc("AccessCheck")
	mapping := testGenericMapping{
		GenericRead:    0x00120089,
		GenericWrite:   0x00120116,
		GenericExecute: 0x001200A0,
		GenericAll:     0x001F01FF,
	}
	privileges := make([]byte, 1024)
	privilegeLength := uint32(len(privileges))
	var granted uint32
	var accessStatus int32
	result, _, callErr := proc.Call(
		uintptr(unsafe.Pointer(descriptor)),
		uintptr(token),
		uintptr(desired),
		uintptr(unsafe.Pointer(&mapping)),
		uintptr(unsafe.Pointer(&privileges[0])),
		uintptr(unsafe.Pointer(&privilegeLength)),
		uintptr(unsafe.Pointer(&granted)),
		uintptr(unsafe.Pointer(&accessStatus)),
	)
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(token)
	runtime.KeepAlive(mapping)
	runtime.KeepAlive(privileges)
	if result == 0 {
		if callErr != syscall.Errno(0) {
			return false, callErr
		}
		return false, syscall.EINVAL
	}
	return accessStatus != 0 && granted&desired == desired, nil
}

type testSIDAndAttributes struct {
	Sid        *windows.SID
	Attributes uint32
}

func tokenWithoutBuiltinAdministrators(token windows.Token) (windows.Token, error) {
	adminSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return 0, err
	}
	disabled := testSIDAndAttributes{Sid: adminSID}
	var restricted windows.Token
	proc := syscall.NewLazyDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	result, _, callErr := proc.Call(
		uintptr(token),
		0,
		1,
		uintptr(unsafe.Pointer(&disabled)),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	runtime.KeepAlive(disabled)
	if result == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno == syscall.Errno(1300) {
			// The token has no BUILTIN Administrators group to disable.
			return token, nil
		}
		return 0, callErr
	}
	return restricted, nil
}

func TestWindowsEffectiveAccessDoesNotGrantDefaultOwnerGroupWriteDACL(t *testing.T) {
	var processToken windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &processToken); err != nil {
		t.Fatal(err)
	}
	defer processToken.Close()
	var token windows.Token
	if err := windows.DuplicateTokenEx(
		processToken,
		windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_IMPERSONATE,
		nil,
		windows.SecurityImpersonation,
		windows.TokenImpersonation,
		&token,
	); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	effectiveToken, err := tokenWithoutBuiltinAdministrators(token)
	if err != nil {
		t.Fatal(err)
	}
	if effectiveToken != token {
		defer effectiveToken.Close()
	}

	// BUILTIN\Users is a normal enabled group in an interactive token.
	// If it becomes the object owner, Windows implicitly grants WRITE_DAC.
	unconstrainedOwner, err := windows.SecurityDescriptorFromString("O:BUG:SYD:P(A;;FA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	granted, err := windowsAccessCheck(effectiveToken, unconstrainedOwner, windows.WRITE_DAC)
	if err != nil {
		t.Fatal(err)
	}
	if !granted {
		t.Fatal("control case: BUILTIN Users owner did not receive implicit WRITE_DAC")
	}

	// The same token must not gain WRITE_DAC when the installer fixes the
	// object owner to BUILTIN Administrators and does not grant Users access.
	fixedOwner, err := windows.SecurityDescriptorFromString("O:BAG:SYD:P(A;;FA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	granted, err = windowsAccessCheck(effectiveToken, fixedOwner, windows.WRITE_DAC)
	if err != nil {
		t.Fatal(err)
	}
	if granted {
		t.Fatal("default-owner group retained effective WRITE_DAC with fixed administrator ownership")
	}
}

func TestWindowsServicePairingRejectsEveryBuiltInIdentity(t *testing.T) {
	for _, sidText := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544"} {
		sid, err := windows.StringToSid(sidText)
		if err != nil {
			t.Fatal(err)
		}
		if windowsServiceProcessIdentityAllowed(sid) {
			t.Fatalf("prohibited service SID %s was accepted", sidText)
		}
		if err := validateWindowsStateDACL("D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+sidText+")", sid, true, true, []string{""}); err == nil {
			t.Fatalf("ACL validation accepted prohibited service SID %s", sidText)
		}
	}
}
