//go:build windows

package trust

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func newPrivateWindowsStoreTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	handle, err := openWindowsPath(
		dir,
		windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPrivateWindowsDirectoryACL(handle, nil); err != nil {
		_ = windows.CloseHandle(handle)
		t.Fatal(err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writePrivateWindowsStoreTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	handle, err := openWindowsPath(
		path,
		windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPrivateWindowsACL(handle, nil); err != nil {
		_ = windows.CloseHandle(handle)
		t.Fatal(err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceStoreFileReportsAmbiguousReplaceFailure(t *testing.T) {
	dir := newPrivateWindowsStoreTestDir(t)
	destination := filepath.Join(dir, "trusted-devices.json")
	source := filepath.Join(dir, ".trusted-devices-next")
	writePrivateWindowsStoreTestFile(t, destination, []byte("old-trust-data"))
	writePrivateWindowsStoreTestFile(t, source, []byte("new-trust-data"))

	originalCall := renameWindowsFileAtCall
	renameWindowsFileAtCall = func(_, _ windows.Handle, _ string, _ bool) error {
		return windows.ERROR_ACCESS_DENIED
	}
	defer func() { renameWindowsFileAtCall = originalCall }()

	err := replaceStoreFile(source, destination)
	if err == nil {
		t.Fatal("expected injected native rename failure")
	}
	var publicationErr *storePublicationError
	if !errors.As(err, &publicationErr) {
		t.Fatalf("replacement failure did not report publication state: %v", err)
	}
	if publicationErr.state != storePublicationUnknown {
		t.Fatalf("publication state = %d, want unknown", publicationErr.state)
	}
	// A failed native rename is treated as ambiguous; callers must reconcile
	// the actual destination instead of assuming the old file survived.
}

func TestReplaceStoreFilePublishesAndVerifiesDestinationACL(t *testing.T) {
	dir := newPrivateWindowsStoreTestDir(t)
	destination := filepath.Join(dir, "trusted-devices.json")
	source := filepath.Join(dir, ".trusted-devices-next")
	writePrivateWindowsStoreTestFile(t, destination, []byte("old-trust-data"))
	writePrivateWindowsStoreTestFile(t, source, []byte("new-trust-data"))

	if err := replaceStoreFile(source, destination); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-trust-data" {
		t.Fatalf("published trust store = %q", got)
	}
	handle, err := openWindowsPath(
		destination,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	if err := verifyWindowsACL(handle, nil); err != nil {
		t.Fatalf("published trust store ACL: %v", err)
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		t.Fatal(err)
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		t.Fatalf("published trust store has unsafe type/link count: %#v", info)
	}
}

func TestReplaceStoreFileRejectsDestinationHardLink(t *testing.T) {
	dir := newPrivateWindowsStoreTestDir(t)
	destination := filepath.Join(dir, "trusted-devices.json")
	source := filepath.Join(dir, ".trusted-devices-next")
	alias := filepath.Join(dir, "trusted-devices-alias.json")
	writePrivateWindowsStoreTestFile(t, destination, []byte("old-trust-data"))
	writePrivateWindowsStoreTestFile(t, source, []byte("new-trust-data"))

	newName, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		t.Fatal(err)
	}
	existingName, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		t.Fatal(err)
	}
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("CreateHardLinkW")
	result, _, callErr := proc.Call(
		uintptr(unsafe.Pointer(newName)),
		uintptr(unsafe.Pointer(existingName)),
		0,
	)
	runtime.KeepAlive(newName)
	runtime.KeepAlive(existingName)
	if result == 0 {
		t.Fatalf("CreateHardLinkW: %v", callErr)
	}

	if err := replaceStoreFile(source, destination); err == nil {
		t.Fatal("replacement accepted a multiply-linked destination")
	}
}


func setWindowsStoreTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("parse test DACL: %v", err)
	}
	handle, err := openWindowsPath(
		path,
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	securityInformation := windows.SECURITY_INFORMATION(
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION,
	)
	if err := windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		securityInformation,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(descriptor)
}

func TestReplaceStoreFileRejectsUnexpectedDestinationACL(t *testing.T) {
	dir := newPrivateWindowsStoreTestDir(t)
	source := filepath.Join(dir, ".trusted-devices-next")
	destination := filepath.Join(dir, "trusted-devices.json")
	writePrivateWindowsStoreTestFile(t, source, []byte("new"))
	writePrivateWindowsStoreTestFile(t, destination, []byte("old"))
	setWindowsStoreTestDACL(t, destination, "D:P(A;;FA;;;WD)")

	if err := replaceStoreFile(source, destination); err == nil {
		t.Fatal("expected replacement to reject an unexpected destination DACL")
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("destination changed despite preflight ACL rejection: %q", got)
	}
	got, err = os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("replacement source changed despite preflight ACL rejection: %q", got)
	}
}

func TestReplaceStoreFileRejectsReparseDestination(t *testing.T) {
	dir := newPrivateWindowsStoreTestDir(t)
	source := filepath.Join(dir, ".trusted-devices-next")
	destination := filepath.Join(dir, "trusted-devices.json")
	outside := filepath.Join(t.TempDir(), "outside.json")
	writePrivateWindowsStoreTestFile(t, source, []byte("new"))
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, destination); err != nil {
		t.Skipf("file symlinks unavailable: %v", err)
	}
	if err := replaceStoreFile(source, destination); err == nil {
		t.Fatal("expected replacement to reject a reparse-point destination")
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "outside" {
		t.Fatalf("outside target changed: got=%q err=%v", got, err)
	}
}
