//go:build windows

package trust

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentWindowsUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read process token user: %w", err)
	}
	return user.User.Sid, nil
}

func windowsServiceProcessIdentityAllowed(userSID *windows.SID) bool {
	if userSID == nil {
		return false
	}
	for _, sidText := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544"} {
		builtin, err := windows.StringToSid(sidText)
		if err == nil && userSID.Equals(builtin) {
			return false
		}
	}
	return true
}

func windowsStateOwnerAllowed(owner, _ *windows.SID) bool {
	if owner == nil {
		return false
	}
	// Persistent service state is never owned by the interactive installer
	// or service user. Only fixed platform principals may own it.
	administrators, _ := windows.StringToSid("S-1-5-32-544")
	system, _ := windows.StringToSid("S-1-5-18")
	return owner.Equals(administrators) || owner.Equals(system)
}

func windowsStateACLPrincipalAllowed(sid string, _ *windows.SID, serviceSID *windows.SID) bool {
	if serviceSID != nil && sid == serviceSID.String() {
		return true
	}
	return sid == "SY" || sid == "S-1-5-18" || sid == "BA" || sid == "S-1-5-32-544"
}

func verifyWindowsACL(handle windows.Handle, serviceSID *windows.SID) error {
	return verifyWindowsACLWithProtection(handle, serviceSID, true)
}

// Installer migration may encounter inherited, but otherwise restricted,
// state-file ACLs after the directory ACL migration. Only the installer may
// validate that transitional shape before replacing/reprotecting the file.
func verifyWindowsACLForInstallerMigration(handle windows.Handle, serviceSID *windows.SID) error {
	return verifyWindowsACLWithProtection(handle, serviceSID, false)
}

func verifyWindowsACLWithProtection(handle windows.Handle, serviceSID *windows.SID, requireProtected bool) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read state ACL: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read state owner: %w", err)
	}
	userSID, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	if !windowsServiceProcessIdentityAllowed(userSID) {
		return fmt.Errorf("state access process is running under a built-in or invalid Windows identity")
	}
	if !windowsStateOwnerAllowed(owner, nil) {
		return fmt.Errorf("state path owner SID %v is not BUILTIN\\Administrators or SYSTEM", owner)
	}
	if serviceSID == nil {
		// Runtime authorization is derived from the actual process token.
		// Installer calls pass the separately resolved service SID explicitly.
		serviceSID = userSID
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read state DACL protection: %w", err)
	}
	if requireProtected && control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("state file DACL must be protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("state path must have an explicit restrictive DACL")
	}
	sddl := sd.String()
	start := strings.Index(sddl, "D:")
	if start < 0 {
		return fmt.Errorf("state path DACL is missing")
	}
	aclText := sddl[start+2:]
	if end := strings.Index(aclText, "S:"); end >= 0 {
		aclText = aclText[:end]
	}
	// Ownership is checked separately. A token's default-owner group is
	// not automatically authorized for full control by this DACL.
	aceCount := 0
	for len(aclText) > 0 {
		open := strings.IndexByte(aclText, '(')
		if open < 0 {
			break
		}
		close := strings.IndexByte(aclText[open+1:], ')')
		if close < 0 {
			return fmt.Errorf("malformed state DACL")
		}
		ace := strings.Split(aclText[open+1:open+1+close], ";")
		if len(ace) != 6 || ace[0] != "A" {
			return fmt.Errorf("state DACL contains an unsupported or deny ACE")
		}
		sid := ace[5]
		aceCount++
		if !windowsStateACLPrincipalAllowed(sid, userSID, serviceSID) {
			return fmt.Errorf("state DACL grants access to unapproved principal SID %q (token user=%q)", sid, userSID.String())
		}
		aclText = aclText[open+2+close:]
	}
	if aceCount == 0 {
		return fmt.Errorf("state DACL has no allow entries")
	}
	return nil
}

func verifyWindowsDirectoryACL(handle windows.Handle) error {
	return verifyWindowsDirectoryACLForService(handle, nil)
}

func verifyWindowsDirectoryACLForService(handle windows.Handle, serviceSID *windows.SID) error {
	if err := verifyWindowsACL(handle, serviceSID); err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("state directory DACL must be protected from inherited ACL changes")
	}
	return nil
}

func applyPrivateWindowsACL(handle windows.Handle, serviceSID *windows.SID) error {
	if serviceSID == nil {
		var err error
		serviceSID, err = currentWindowsUserSID()
		if err != nil {
			return err
		}
	}
	administrators, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return err
	}
	system, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		return err
	}
	if serviceSID.Equals(administrators) || serviceSID.Equals(system) {
		return fmt.Errorf("service SID must identify a dedicated service account")
	}
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		administrators, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply Administrators-owned service-state ACL: %w", err)
	}
	return verifyWindowsACL(handle, serviceSID)
}

func openWindowsPath(path string, access uint32, creation uint32, flags uint32) (windows.Handle, error) {
	return openWindowsPathWithSecurity(path, access, creation, flags, nil)
}

func openWindowsPathWithSecurity(path string, access uint32, creation uint32, flags uint32, security *windows.SecurityAttributes) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	handle, err := windows.CreateFile(name, access|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, security, creation, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, fmt.Errorf("state path must not be a reparse point")
	}
	return handle, nil
}

func resolveWindowsStateDir(path string) (string, error) {
	// Keep the lexical absolute path. Do not resolve parents by name: the
	// traversal below opens each child relative to its already-open parent.
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func openWindowsRelativeDirectory(parent windows.Handle, name string, access uint32) (windows.Handle, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var objectName windows.NTUnicodeString
	windows.RtlInitUnicodeString(&objectName, name16)
	attributes := windows.OBJECT_ATTRIBUTES{
		RootDirectory: parent,
		ObjectName:    &objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var ioStatus windows.IO_STATUS_BLOCK
	var handle windows.Handle
	err = windows.NtCreateFile(
		&handle,
		access|windows.SYNCHRONIZE,
		&attributes,
		&ioStatus,
		nil,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN,
		windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open state path component relative to parent handle: %w", err)
	}
	return handle, nil
}

func openSecureStateDir(path string, create bool, serviceSID *windows.SID) (windows.Handle, error) {
	abs, err := resolveWindowsStateDir(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	volume := filepath.VolumeName(abs)
	if volume == "" || strings.HasPrefix(volume, `\\`) {
		return windows.InvalidHandle, fmt.Errorf("unsupported or network state-directory path")
	}
	rest := strings.TrimLeft(strings.TrimPrefix(abs, volume), `\\/`)
	parts := strings.Split(rest, string(filepath.Separator))
	rootPath := volume + string(filepath.Separator)
	parent, err := openWindowsPath(rootPath, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open state volume root: %w", err)
	}
	current := rootPath
	var final windows.Handle = windows.InvalidHandle
	created := false
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		nextPath := filepath.Join(current, part)
		isFinal := i == len(parts)-1
		if isFinal && create {
			if err := os.Mkdir(nextPath, 0o700); err == nil {
				created = true
			} else if !os.IsExist(err) {
				_ = windows.CloseHandle(parent)
				return windows.InvalidHandle, err
			}
		}
		access := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL)
		if isFinal {
			access |= windows.WRITE_DAC | windows.WRITE_OWNER
		}
		child, err := openWindowsRelativeDirectory(parent, part, access)
		if err != nil {
			_ = windows.CloseHandle(parent)
			return windows.InvalidHandle, err
		}
		info := windows.ByHandleFileInformation{}
		if err := windows.GetFileInformationByHandle(child, &info); err != nil {
			_ = windows.CloseHandle(child)
			_ = windows.CloseHandle(parent)
			return windows.InvalidHandle, err
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = windows.CloseHandle(child)
			_ = windows.CloseHandle(parent)
			return windows.InvalidHandle, fmt.Errorf("state path component is not a plain directory")
		}
		_ = windows.CloseHandle(parent)
		parent = child
		current = nextPath
		if isFinal {
			final = child
			break
		}
	}
	if final == windows.InvalidHandle {
		_ = windows.CloseHandle(parent)
		return windows.InvalidHandle, fmt.Errorf("state directory path is empty")
	}
	if created {
		if err := applyPrivateWindowsACL(final, serviceSID); err != nil {
			_ = windows.CloseHandle(final)
			return windows.InvalidHandle, err
		}
	} else if err := verifyWindowsACL(final, serviceSID); err != nil {
		_ = windows.CloseHandle(final)
		return windows.InvalidHandle, err
	}
	sd, err := windows.GetSecurityInfo(final, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(final)
		return windows.InvalidHandle, err
	}
	control, _, err := sd.Control()
	if err != nil {
		_ = windows.CloseHandle(final)
		return windows.InvalidHandle, err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		// Tighten only an already verified installer/service/SYSTEM/Administrators ACL.
		if err := applyPrivateWindowsACL(final, serviceSID); err != nil {
			_ = windows.CloseHandle(final)
			return windows.InvalidHandle, err
		}
	}
	if err := verifyWindowsDirectoryACLForService(final, serviceSID); err != nil {
		_ = windows.CloseHandle(final)
		return windows.InvalidHandle, err
	}
	return final, nil
}

func lockWindowsFile(path string, serviceSID *windows.SID) (func(), error) {
	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.FILE_READ_ATTRIBUTES)
	h, err := openWindowsPath(path, access|windows.WRITE_DAC|windows.WRITE_OWNER, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL)
	created := err == nil
	if err == windows.ERROR_FILE_EXISTS {
		existingAccess := access
		if serviceSID != nil {
			existingAccess |= windows.WRITE_DAC | windows.WRITE_OWNER
		}
		h, err = openWindowsPath(path, existingAccess, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL)
	}
	if err != nil {
		return nil, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("state lock is not a single-link regular file")
	}
	if created {
		if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
	} else if serviceSID != nil {
		if err := verifyWindowsACLForInstallerMigration(h, serviceSID); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
		if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
	}
	if err := verifyWindowsACL(h, serviceSID); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	var overlapped windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("lock state file: %w", err)
	}
	return func() {
		_ = windows.UnlockFileEx(h, 0, 1, 0, &overlapped)
		_ = windows.CloseHandle(h)
	}, nil
}
func rotatePairingSecretFile(dir string, secret string) error {
	return rotatePairingSecretFileWithSID(dir, secret, nil)
}

func rotatePairingSecretFileForService(dir, secret, serviceSIDText string) error {
	if strings.TrimSpace(serviceSIDText) == "" {
		return fmt.Errorf("service SID is required")
	}
	serviceSID, err := windows.StringToSid(serviceSIDText)
	if err != nil || serviceSID.String() != serviceSIDText {
		return fmt.Errorf("service SID is malformed")
	}
	administrators, _ := windows.StringToSid("S-1-5-32-544")
	system, _ := windows.StringToSid("S-1-5-18")
	if serviceSID.Equals(administrators) || serviceSID.Equals(system) {
		return fmt.Errorf("service SID must identify a dedicated service account")
	}
	return rotatePairingSecretFileWithSID(dir, secret, serviceSID)
}

func rotatePairingSecretFileWithSID(dir string, secret string, serviceSID *windows.SID) error {
	dir, err := resolveWindowsStateDir(dir)
	if err != nil {
		return err
	}
	dirHandle, err := openSecureStateDir(dir, true, serviceSID)
	if err != nil {
		return err
	}
	_ = windows.CloseHandle(dirHandle)
	unlock, err := lockWindowsFile(filepath.Join(dir, "pairing-secret.sha256.lock"), serviceSID)
	if err != nil {
		return err
	}
	defer unlock()

	if err := validateExistingWindowsPairingSecret(filepath.Join(dir, "pairing-secret.sha256"), serviceSID); err != nil {
		return err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".pairing-secret-"+hex.EncodeToString(nonce[:]))
	h, err := openWindowsPath(tmp, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC|windows.WRITE_OWNER, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return err
	}
	if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
		_ = windows.CloseHandle(h)
		_ = os.Remove(tmp)
		return err
	}
	data := []byte(HashSecret(secret) + "\n")
	n, err := windows.Write(h, data)
	if err == nil && n != len(data) {
		err = fmt.Errorf("short pairing secret write")
	}
	if err == nil {
		err = windows.FlushFileBuffers(h)
	}
	closeErr := windows.CloseHandle(h)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	dst, err := windows.UTF16PtrFromString(filepath.Join(dir, "pairing-secret.sha256"))
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	src, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func consumePairingSecretFile(dir string, secret string) (bool, error) {
	dir, err := resolveWindowsStateDir(dir)
	if err != nil {
		return false, err
	}
	dirHandle, err := openSecureStateDir(dir, false, nil)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(dirHandle)
	unlock, err := lockWindowsFile(filepath.Join(dir, "pairing-secret.sha256.lock"), nil)
	if err != nil {
		return false, err
	}
	defer unlock()

	path := filepath.Join(dir, "pairing-secret.sha256")
	h, err := openWindowsPath(path, windows.GENERIC_READ|windows.FILE_READ_ATTRIBUTES, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL)
	if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return false, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("pairing secret state is not a regular file")
	}
	if err := verifyWindowsACL(h, nil); err != nil {
		_ = windows.CloseHandle(h)
		return false, err
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if size == 0 || size > 128 {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("pairing secret state has invalid size")
	}
	f := os.NewFile(uintptr(h), path)
	data, readErr := io.ReadAll(io.LimitReader(f, 129))
	_ = f.Close()
	if readErr != nil {
		return false, readErr
	}
	if len(data) > 128 {
		return false, fmt.Errorf("pairing secret state has invalid size")
	}
	if !SecretMatches(strings.TrimSpace(string(data)), secret) {
		return false, nil
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, err
	}
	tombstone := filepath.Join(dir, ".pairing-consumed-"+hex.EncodeToString(nonce[:]))
	src, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	dst, err := windows.UTF16PtrFromString(tombstone)
	if err != nil {
		return false, err
	}
	if err := windows.MoveFileEx(src, dst, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return false, fmt.Errorf("consume pairing secret: %w", err)
	}
	_ = os.Remove(tombstone)
	return true, nil
}

func validateExistingWindowsPairingSecret(path string, serviceSID *windows.SID) error {
	h, err := openWindowsPath(path, windows.GENERIC_READ|windows.FILE_READ_ATTRIBUTES, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL)
	if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks != 1 || size == 0 || size > 128 {
		return fmt.Errorf("existing pairing secret state must be a single-link regular file")
	}
	if serviceSID != nil {
		return verifyWindowsACLForInstallerMigration(h, serviceSID)
	}
	return verifyWindowsACL(h, nil)
}
