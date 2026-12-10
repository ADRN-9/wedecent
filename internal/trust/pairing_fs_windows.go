//go:build windows

package trust

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

func rotatePairingSecretForCurrentProcess(dir string) (string, error) {
	userSID, err := currentWindowsUserSID()
	if err != nil {
		return "", err
	}
	if !windowsServiceProcessIdentityAllowed(userSID) {
		return "", fmt.Errorf("pairing secret rotation requires a dedicated non-built-in process identity")
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	// This compatibility path binds the DACL to the actual current token SID.
	// Installer/service provisioning must use RotatePairingSecretForService.
	if err := rotatePairingSecretFile(dir, secret); err != nil {
		return "", err
	}
	return secret, nil
}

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
		if err != nil || userSID.Equals(builtin) {
			return false
		}
	}
	return true
}

func windowsStateOwnerAllowed(owner, serviceSID *windows.SID) bool {
	if owner == nil {
		return false
	}
	administrators, _ := windows.StringToSid("S-1-5-32-544")
	system, _ := windows.StringToSid("S-1-5-18")
	return owner.Equals(administrators) || owner.Equals(system) ||
		(serviceSID != nil && owner.Equals(serviceSID))
}

func verifyWindowsACL(handle windows.Handle, serviceSID *windows.SID) error {
	return verifyWindowsACLWithFlags(handle, serviceSID, true, []string{""})
}

// Installer migration accepts only explicit or inherited copies of the exact
// service-state ACE set. It does not authorize additional principals.
func verifyWindowsACLForInstallerMigration(handle windows.Handle, serviceSID *windows.SID) error {
	return verifyWindowsACLWithFlags(handle, serviceSID, false, []string{"", "ID"})
}

func verifyWindowsACLWithFlags(handle windows.Handle, serviceSID *windows.SID, requireProtected bool, allowedACEFlags []string) error {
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
	if serviceSID == nil {
		// Runtime authorization always follows the actual process token.
		serviceSID = userSID
	}
	if !windowsServiceProcessIdentityAllowed(serviceSID) {
		return fmt.Errorf("service SID must identify a dedicated standard local account")
	}
	if !windowsStateOwnerAllowed(owner, serviceSID) {
		return fmt.Errorf("state path owner SID %v is neither a platform principal nor the configured service SID", owner)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read state DACL protection: %w", err)
	}
	protected := control&windows.SE_DACL_PROTECTED != 0
	if requireProtected && !protected {
		return fmt.Errorf("state file DACL must be protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("state path must have an explicit restrictive DACL")
	}
	return validateWindowsStateDACL(sd.String(), serviceSID, protected, requireProtected, allowedACEFlags)
}

func validateWindowsStateDACL(sddl string, serviceSID *windows.SID, protected, requireProtected bool, allowedACEFlags []string) error {
	if !windowsServiceProcessIdentityAllowed(serviceSID) {
		return fmt.Errorf("service SID is missing or is a prohibited built-in principal")
	}
	if requireProtected && !protected {
		return fmt.Errorf("state DACL must be protected")
	}
	start := strings.Index(sddl, "D:")
	if start < 0 {
		return fmt.Errorf("state path DACL is missing")
	}
	aclText := sddl[start+2:]
	if end := strings.Index(aclText, "S:"); end >= 0 {
		aclText = aclText[:end]
	}
	firstACE := strings.IndexByte(aclText, '(')
	if firstACE < 0 {
		return fmt.Errorf("state DACL has no allow entries")
	}
	controlFlags := aclText[:firstACE]
	if protected {
		if controlFlags != "P" && controlFlags != "PAI" {
			return fmt.Errorf("protected state DACL has unsupported control flags %q", controlFlags)
		}
	} else if controlFlags != "" && controlFlags != "AI" {
		return fmt.Errorf("unprotected state DACL has unsupported control flags %q", controlFlags)
	}
	aclText = aclText[firstACE:]
	administrators, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return err
	}
	system, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		return err
	}
	ownerRights, err := windows.StringToSid("S-1-3-4")
	if err != nil {
		return err
	}
	expected := map[string]bool{
		administrators.String(): true,
		system.String():         true,
		serviceSID.String():     true,
	}
	if len(expected) != 3 {
		return fmt.Errorf("service SID collides with a platform ACL principal")
	}
	seen := make(map[string]bool, 3)
	seenOwnerRights := false
	for len(aclText) > 0 {
		if aclText[0] != '(' {
			return fmt.Errorf("state DACL contains malformed trailing data")
		}
		close := strings.IndexByte(aclText[1:], ')')
		if close < 0 {
			return fmt.Errorf("malformed state DACL ACE")
		}
		aceText := aclText[1 : close+1]
		ace := strings.Split(aceText, ";")
		if len(ace) != 6 || ace[0] != "A" || ace[3] != "" || ace[4] != "" {
			return fmt.Errorf("state DACL contains a non-canonical or unauthorized ACE")
		}
		flagAllowed := false
		for _, flag := range allowedACEFlags {
			if ace[1] == flag {
				flagAllowed = true
				break
			}
		}
		if !flagAllowed {
			return fmt.Errorf("state DACL ACE has unauthorized inheritance flags %q", ace[1])
		}
		sid, err := windowsSIDFromSDDLPrincipal(ace[5])
		if err != nil {
			return fmt.Errorf("state DACL contains malformed principal SID %q: %w", ace[5], err)
		}
		sidText := sid.String()
		if sid.Equals(ownerRights) && ace[2] == "RC" {
			if seenOwnerRights {
				return fmt.Errorf("state DACL contains duplicate OWNER RIGHTS ACE")
			}
			seenOwnerRights = true
		} else if ace[2] == "FA" && expected[sidText] {
			if seen[sidText] {
				return fmt.Errorf("state DACL contains duplicate principal SID %q", sidText)
			}
			seen[sidText] = true
		} else {
			return fmt.Errorf("state DACL contains a non-canonical or unauthorized ACE")
		}
		aclText = aclText[close+2:]
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("state DACL must contain exactly SYSTEM, Administrators and the configured service SID")
	}
	if requireProtected && !seenOwnerRights {
		return fmt.Errorf("protected state DACL is missing the OWNER RIGHTS read-control ACE")
	}
	return nil
}

func windowsSIDFromSDDLPrincipal(principal string) (*windows.SID, error) {
	switch principal {
	case "SY":
		principal = "S-1-5-18"
	case "BA":
		principal = "S-1-5-32-544"
	case "OW":
		principal = "S-1-3-4"
	case "BU":
		principal = "S-1-5-32-545"
	case "AU":
		principal = "S-1-5-11"
	case "WD":
		principal = "S-1-1-0"
	}
	return windows.StringToSid(principal)
}

func verifyWindowsDirectoryACL(handle windows.Handle) error {
	return verifyWindowsDirectoryACLForService(handle, nil)
}

func verifyWindowsDirectoryACLForService(handle windows.Handle, serviceSID *windows.SID) error {
	return verifyWindowsACLWithFlags(handle, serviceSID, true, []string{"OICI"})
}

func currentProcessIsAdministrator() (bool, error) {
	admins, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return false, err
	}
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return false, fmt.Errorf("read process group membership: %w", err)
	}
	for _, group := range groups.AllGroups() {
		if group.Sid != nil && group.Sid.Equals(admins) &&
			group.Attributes&windows.SE_GROUP_ENABLED != 0 &&
			group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			return true, nil
		}
	}
	return false, nil
}

func privateWindowsFileSecurityAttributes(serviceSID *windows.SID) (*windows.SecurityAttributes, error) {
	if serviceSID == nil {
		var err error
		serviceSID, err = currentWindowsUserSID()
		if err != nil {
			return nil, err
		}
	}
	if !windowsServiceProcessIdentityAllowed(serviceSID) {
		return nil, fmt.Errorf("service SID must identify a dedicated standard local account")
	}
	sddl := "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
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
	if !windowsServiceProcessIdentityAllowed(serviceSID) {
		return fmt.Errorf("service SID must identify a dedicated standard local account")
	}
	sddl := "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	securityInformation := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	isAdministrator, err := currentProcessIsAdministrator()
	if err != nil {
		return err
	}
	if isAdministrator {
		securityInformation |= windows.OWNER_SECURITY_INFORMATION
		owner = administrators
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		securityInformation, owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply protected service-state ACL: %w", err)
	}
	return verifyWindowsACL(handle, serviceSID)
}

func applyPrivateWindowsDirectoryACL(handle windows.Handle, serviceSID *windows.SID) error {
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
	if !windowsServiceProcessIdentityAllowed(serviceSID) {
		return fmt.Errorf("service SID must identify a dedicated standard local account")
	}
	sddl := "D:P(A;OICI;RC;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + serviceSID.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	securityInformation := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	isAdministrator, err := currentProcessIsAdministrator()
	if err != nil {
		return err
	}
	if isAdministrator {
		securityInformation |= windows.OWNER_SECURITY_INFORMATION
		owner = administrators
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		securityInformation, owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply protected service-state directory ACL: %w", err)
	}
	return verifyWindowsDirectoryACLForService(handle, serviceSID)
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

func openWindowsRelativeFileWithDisposition(
	parent windows.Handle,
	name string,
	access uint32,
	disposition uint32,
	security *windows.SECURITY_DESCRIPTOR,
) (windows.Handle, bool, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, false, err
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
		security,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0,
		0,
	)
	runtime.KeepAlive(name16)
	runtime.KeepAlive(&objectName)
	runtime.KeepAlive(&attributes)
	runtime.KeepAlive(&ioStatus)
	runtime.KeepAlive(security)
	if err != nil {
		return windows.InvalidHandle, false, fmt.Errorf("open state file relative to directory handle: %w", err)
	}
	return handle, ioStatus.Information == 2, nil
}

func openWindowsRelativeFile(parent windows.Handle, name string, access uint32) (windows.Handle, error) {
	handle, _, err := openWindowsRelativeFileWithDisposition(
		parent, name, access, windows.FILE_OPEN, nil,
	)
	return handle, err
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
		access := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.FILE_TRAVERSE)
		if isFinal {
			// The returned directory handle is also the RootDirectory for
			// handle-relative file creation, locking and rename operations.
			access |= windows.FILE_LIST_DIRECTORY | windows.FILE_WRITE_DATA |
				windows.FILE_APPEND_DATA | windows.WRITE_DAC | windows.WRITE_OWNER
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
		if err := applyPrivateWindowsDirectoryACL(final, serviceSID); err != nil {
			_ = windows.CloseHandle(final)
			return windows.InvalidHandle, err
		}
	} else if err := verifyWindowsDirectoryACLForService(final, serviceSID); err != nil {
		_ = windows.CloseHandle(final)
		return windows.InvalidHandle, err
	}
	return final, nil
}

func markWindowsFileForDeletion(handle windows.Handle) error {
	type dispositionInformation struct {
		DeleteFile uint8
	}
	info := dispositionInformation{DeleteFile: 1}
	var ioStatus windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(
		handle,
		&ioStatus,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
		windows.FileDispositionInformation,
	); err != nil {
		return fmt.Errorf("mark state file for deletion: %w", err)
	}
	runtime.KeepAlive(&info)
	return nil
}

func lockWindowsFile(path string, serviceSID *windows.SID) (func(), error) {
	installerMigration := serviceSID != nil
	if serviceSID == nil {
		var err error
		serviceSID, err = currentWindowsUserSID()
		if err != nil {
			return nil, err
		}
	}
	security, err := privateWindowsFileSecurityAttributes(serviceSID)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.FILE_READ_ATTRIBUTES)
	h, err := openWindowsPathWithSecurity(
		path,
		access|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		security,
	)
	created := err == nil
	if err == windows.ERROR_FILE_EXISTS {
		existingAccess := access
		if installerMigration {
			existingAccess |= windows.WRITE_DAC | windows.WRITE_OWNER
		}
		h, err = openWindowsPath(
			path,
			existingAccess,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
		)
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (func(), error) {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fail(err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 {
		return fail(fmt.Errorf("state lock is not a single-link regular file"))
	}
	if created {
		if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
			return fail(err)
		}
	} else if err := verifyWindowsACL(h, serviceSID); err != nil {
		if !installerMigration {
			return fail(err)
		}
		if migrationErr := verifyWindowsACLForInstallerMigration(h, serviceSID); migrationErr != nil {
			return fail(fmt.Errorf("existing lock ACL is neither strict nor an accepted installer migration shape: %w", migrationErr))
		}
		if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
			return fail(fmt.Errorf("tighten inherited lock ACL: %w", err))
		}
	}
	if err := verifyWindowsACL(h, serviceSID); err != nil {
		return fail(err)
	}
	var overlapped windows.Overlapped
	var once sync.Once
	unlock := func() {
		once.Do(func() {
			_ = windows.UnlockFileEx(h, 0, 1, 0, &overlapped)
			_ = windows.CloseHandle(h)
		})
	}
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return unlock, nil
}

func lockWindowsFileAt(directory windows.Handle, name string, serviceSID *windows.SID) (func(), error) {
	installerMigration := serviceSID != nil
	if serviceSID == nil {
		var err error
		serviceSID, err = currentWindowsUserSID()
		if err != nil {
			return nil, err
		}
	}
	security, err := privateWindowsFileSecurityAttributes(serviceSID)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.FILE_READ_ATTRIBUTES)
	h, created, err := openWindowsRelativeFileWithDisposition(
		directory,
		name,
		access|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.FILE_OPEN_IF,
		security.SecurityDescriptor,
	)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (func(), error) {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fail(err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 {
		return fail(fmt.Errorf("state lock is not a single-link regular file"))
	}
	if created {
		if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
			return fail(err)
		}
	} else if err := verifyWindowsACL(h, serviceSID); err != nil {
		if !installerMigration {
			return fail(err)
		}
		if migrationErr := verifyWindowsACLForInstallerMigration(h, serviceSID); migrationErr != nil {
			return fail(fmt.Errorf("existing lock ACL is neither strict nor an accepted installer migration shape: %w", migrationErr))
		}
		if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
			return fail(fmt.Errorf("tighten inherited lock ACL: %w", err))
		}
	}
	if err := verifyWindowsACL(h, serviceSID); err != nil {
		return fail(err)
	}
	var overlapped windows.Overlapped
	var once sync.Once
	unlock := func() {
		once.Do(func() {
			_ = windows.UnlockFileEx(h, 0, 1, 0, &overlapped)
			_ = windows.CloseHandle(h)
		})
	}
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return unlock, nil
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
	if !windowsServiceProcessIdentityAllowed(serviceSID) {
		return fmt.Errorf("service SID must identify a dedicated standard local account")
	}
	installerSID, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	if installerSID.Equals(serviceSID) {
		return fmt.Errorf("service SID must be distinct from the installer process identity")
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
	defer windows.CloseHandle(dirHandle)
	parentBefore := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(dirHandle, &parentBefore); err != nil {
		return err
	}

	unlock, err := lockWindowsFileAt(dirHandle, "pairing-secret.sha256.lock", serviceSID)
	if err != nil {
		return err
	}
	defer unlock()

	if err := validateExistingWindowsPairingSecretAt(dirHandle, "pairing-secret.sha256", serviceSID); err != nil {
		return err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpName := ".pairing-secret-" + hex.EncodeToString(nonce[:])
	h, created, err := openWindowsRelativeFileWithDisposition(
		dirHandle,
		tmpName,
		windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.DELETE,
		windows.FILE_CREATE,
		nil,
	)
	if err != nil {
		return err
	}
	if !created {
		_ = windows.CloseHandle(h)
		return fmt.Errorf("temporary pairing secret name unexpectedly already exists")
	}
	cleanupTemp := func() {
		_ = markWindowsFileForDeletion(h)
		_ = windows.CloseHandle(h)
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		cleanupTemp()
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 {
		cleanupTemp()
		return fmt.Errorf("temporary pairing secret is not a single-link regular file")
	}
	if err := applyPrivateWindowsACL(h, serviceSID); err != nil {
		cleanupTemp()
		return err
	}
	if err := verifyWindowsACL(h, serviceSID); err != nil {
		cleanupTemp()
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
	if err != nil {
		cleanupTemp()
		return err
	}
	if err := renameWindowsFileAtCall(h, dirHandle, "pairing-secret.sha256", true); err != nil {
		// Rename failure is ambiguous. Do not delete by the old name: the
		// handle may already refer to the published destination.
		_ = windows.CloseHandle(h)
		return fmt.Errorf("publish pairing secret with state unknown: %w", err)
	}
	if err := windows.CloseHandle(h); err != nil {
		return err
	}

	parentAfter := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(dirHandle, &parentAfter); err != nil {
		return fmt.Errorf("pairing secret is visible but state directory identity verification failed: %w", err)
	}
	if parentBefore.VolumeSerialNumber != parentAfter.VolumeSerialNumber ||
		parentBefore.FileIndexHigh != parentAfter.FileIndexHigh ||
		parentBefore.FileIndexLow != parentAfter.FileIndexLow {
		return fmt.Errorf("pairing secret is visible but state directory identity changed")
	}
	published, err := openWindowsRelativeFile(
		dirHandle,
		"pairing-secret.sha256",
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
	)
	if err != nil {
		return fmt.Errorf("pairing secret is visible but cannot be reopened: %w", err)
	}
	defer windows.CloseHandle(published)
	publishedInfo := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(published, &publishedInfo); err != nil {
		return err
	}
	if publishedInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		publishedInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		publishedInfo.NumberOfLinks != 1 {
		return fmt.Errorf("published pairing secret has an invalid file type or link count")
	}
	return verifyWindowsACL(published, serviceSID)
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
	parentBefore := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(dirHandle, &parentBefore); err != nil {
		return false, err
	}
	unlock, err := lockWindowsFileAt(dirHandle, "pairing-secret.sha256.lock", nil)
	if err != nil {
		return false, err
	}
	defer unlock()

	h, err := openWindowsRelativeFile(
		dirHandle,
		"pairing-secret.sha256",
		windows.GENERIC_READ|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.DELETE,
	)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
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
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("pairing secret state is not a single-link regular file")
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
	data := make([]byte, size)
	n, readErr := windows.Read(h, data)
	if readErr != nil {
		_ = windows.CloseHandle(h)
		return false, readErr
	}
	if n != len(data) {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("short pairing secret read")
	}
	if !SecretMatches(strings.TrimSpace(string(data)), secret) {
		_ = windows.CloseHandle(h)
		return false, nil
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = windows.CloseHandle(h)
		return false, err
	}
	tombstone := ".pairing-consumed-" + hex.EncodeToString(nonce[:])
	if err := renameWindowsFileAtCall(h, dirHandle, tombstone, false); err != nil {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("consume pairing secret with state unknown: %w", err)
	}
	parentAfter := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(dirHandle, &parentAfter); err != nil {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("pairing secret was consumed but directory verification failed: %w", err)
	}
	if parentBefore.VolumeSerialNumber != parentAfter.VolumeSerialNumber ||
		parentBefore.FileIndexHigh != parentAfter.FileIndexHigh ||
		parentBefore.FileIndexLow != parentAfter.FileIndexLow {
		_ = windows.CloseHandle(h)
		return false, fmt.Errorf("pairing secret was consumed but state directory identity changed")
	}
	if err := markWindowsFileForDeletion(h); err != nil {
		_ = windows.CloseHandle(h)
		return true, fmt.Errorf("pairing secret was consumed but tombstone cleanup failed: %w", err)
	}
	if err := windows.CloseHandle(h); err != nil {
		return true, fmt.Errorf("pairing secret was consumed but tombstone close failed: %w", err)
	}
	return true, nil
}

func validateExistingWindowsPairingSecretAt(dirHandle windows.Handle, name string, serviceSID *windows.SID) error {
	h, err := openWindowsRelativeFile(
		dirHandle,
		name,
		windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
	)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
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
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 || size == 0 || size > 128 {
		return fmt.Errorf("existing pairing secret state must be a single-link regular file")
	}
	if serviceSID != nil {
		return verifyWindowsACLForInstallerMigration(h, serviceSID)
	}
	return verifyWindowsACL(h, nil)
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
