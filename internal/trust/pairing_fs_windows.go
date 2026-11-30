//go:build windows

package trust

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsTokenOwner struct {
	Owner *windows.SID
}

func currentWindowsSIDs() (*windows.SID, *windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("read process token user: %w", err)
	}
	buffer := make([]byte, 1024)
	var returned uint32
	if err := windows.GetTokenInformation(token, windows.TokenOwner, &buffer[0], uint32(len(buffer)), &returned); err != nil {
		return nil, nil, fmt.Errorf("read process token owner: %w", err)
	}
	if returned < uint32(unsafe.Sizeof(windowsTokenOwner{})) {
		return nil, nil, fmt.Errorf("process token owner information is truncated")
	}
	owner := (*windowsTokenOwner)(unsafe.Pointer(&buffer[0])).Owner
	if owner == nil {
		return nil, nil, fmt.Errorf("process token owner SID is missing")
	}
	ownerSID, err := windows.StringToSid(owner.String())
	runtime.KeepAlive(buffer)
	if err != nil {
		return nil, nil, fmt.Errorf("copy process token owner SID: %w", err)
	}
	return user.User.Sid, ownerSID, nil
}

func windowsStateOwnerAllowed(owner, userSID, tokenOwnerSID *windows.SID) bool {
	if owner == nil {
		return false
	}
	if userSID != nil && owner.Equals(userSID) {
		return true
	}
	if tokenOwnerSID != nil && owner.Equals(tokenOwnerSID) {
		return true
	}
	// Fixed platform principals may own state, but ownership never grants
	// access: the DACL is independently restricted below.
	administrators, _ := windows.StringToSid("S-1-5-32-544")
	system, _ := windows.StringToSid("S-1-5-18")
	return owner.Equals(administrators) || owner.Equals(system)
}

func windowsStateACLPrincipalAllowed(sid string, userSID *windows.SID) bool {
	if userSID != nil && sid == userSID.String() {
		return true
	}
	return sid == "SY" || sid == "S-1-5-18" || sid == "BA" || sid == "S-1-5-32-544"
}

func verifyWindowsACL(handle windows.Handle) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read state ACL: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read state owner: %w", err)
	}
	userSID, tokenOwnerSID, err := currentWindowsSIDs()
	if err != nil {
		return err
	}
	if !windowsStateOwnerAllowed(owner, userSID, tokenOwnerSID) {
		return fmt.Errorf("state path owner SID %v matches neither process token user nor token owner", owner)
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
		if !windowsStateACLPrincipalAllowed(sid, userSID) {
			return fmt.Errorf("state DACL grants access to unapproved principal SID %q (token user=%q token owner=%q)", sid, userSID.String(), tokenOwnerSID.String())
		}
		aclText = aclText[open+2+close:]
	}
	if aceCount == 0 {
		return fmt.Errorf("state DACL has no allow entries")
	}
	return nil
}

func verifyWindowsDirectoryACL(handle windows.Handle) error {
	if err := verifyWindowsACL(handle); err != nil {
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

func applyPrivateWindowsACL(handle windows.Handle) error {
	userSID, _, err := currentWindowsSIDs()
	if err != nil {
		return err
	}
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply private state DACL: %w", err)
	}
	return verifyWindowsACL(handle)
}

func openWindowsPath(path string, access uint32, creation uint32, flags uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	handle, err := windows.CreateFile(name, access|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, creation, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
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
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", fmt.Errorf("resolve state directory parent: %w", err)
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}

func openSecureStateDir(path string, create bool) (windows.Handle, error) {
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
	current := volume + string(filepath.Separator)
	var final windows.Handle = windows.InvalidHandle
	created := false
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		isFinal := i == len(parts)-1
		if isFinal && create {
			if err := os.Mkdir(current, 0o700); err == nil {
				created = true
			} else if !os.IsExist(err) {
				return windows.InvalidHandle, err
			}
		}
		access := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL)
		if isFinal {
			access |= windows.WRITE_DAC
		}
		h, err := openWindowsPath(current, access, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
		if err != nil {
			return windows.InvalidHandle, err
		}
		info := windows.ByHandleFileInformation{}
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			_ = windows.CloseHandle(h)
			return windows.InvalidHandle, err
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = windows.CloseHandle(h)
			return windows.InvalidHandle, fmt.Errorf("state path component is not a directory")
		}
		if isFinal {
			final = h
			break
		}
		_ = windows.CloseHandle(h)
	}
	if final == windows.InvalidHandle {
		return windows.InvalidHandle, fmt.Errorf("state directory path is empty")
	}
	if created {
		if err := applyPrivateWindowsACL(final); err != nil {
			_ = windows.CloseHandle(final)
			return windows.InvalidHandle, err
		}
	} else if err := verifyWindowsACL(final); err != nil {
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
		// Tighten only an already verified current-user/SYSTEM/Administrators ACL.
		if err := applyPrivateWindowsACL(final); err != nil {
			_ = windows.CloseHandle(final)
			return windows.InvalidHandle, err
		}
	}
	if err := verifyWindowsDirectoryACL(final); err != nil {
		_ = windows.CloseHandle(final)
		return windows.InvalidHandle, err
	}
	return final, nil
}

func lockWindowsFile(path string) (func(), error) {
	h, err := openWindowsPath(path, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return nil, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("state lock is not a regular file")
	}
	if err := verifyWindowsACL(h); err != nil {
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
	dir, err := resolveWindowsStateDir(dir)
	if err != nil {
		return err
	}
	dirHandle, err := openSecureStateDir(dir, true)
	if err != nil {
		return err
	}
	_ = windows.CloseHandle(dirHandle)
	unlock, err := lockWindowsFile(filepath.Join(dir, "pairing-secret.sha256.lock"))
	if err != nil {
		return err
	}
	defer unlock()

	if err := validateExistingWindowsPairingSecret(filepath.Join(dir, "pairing-secret.sha256")); err != nil {
		return err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".pairing-secret-"+hex.EncodeToString(nonce[:]))
	h, err := openWindowsPath(tmp, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return err
	}
	if err := applyPrivateWindowsACL(h); err != nil {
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
	dirHandle, err := openSecureStateDir(dir, false)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(dirHandle)
	unlock, err := lockWindowsFile(filepath.Join(dir, "pairing-secret.sha256.lock"))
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
	if err := verifyWindowsACL(h); err != nil {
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

func validateExistingWindowsPairingSecret(path string) error {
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
	return verifyWindowsACL(h)
}
