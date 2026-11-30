//go:build windows

package scmbroker

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procProtectedGetFileType = kernel32.NewProc("GetFileType")
var procProtectedGetFinalPath = kernel32.NewProc("GetFinalPathNameByHandleW")
var procProtectedGetDriveType = kernel32.NewProc("GetDriveTypeW")

// Admit only ordinary absolute drive paths, without normalization or aliases.
func protectedPathComponents(path string) ([]string, error) {
	if len(path) < 3 || !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) || path[1] != ':' || path[2] != '\\' || strings.ContainsAny(path[3:], "/:<>\"|?*") || filepath.Clean(path) != path {
		return nil, errors.New("unsupported or ambiguous protected path")
	}
	parts := []string{path[:3]}
	if len(path) == 3 {
		return parts, nil
	}
	for _, component := range strings.Split(path[3:], "\\") {
		if component == "" || component == "." || component == ".." || strings.TrimRight(component, " .") != component {
			return nil, errors.New("ambiguous protected path component")
		}
		for _, c := range component {
			if c < 32 || c == 127 {
				return nil, errors.New("invalid protected path character")
			}
		}
		stem := strings.ToUpper(strings.TrimRight(strings.SplitN(component, ".", 2)[0], " "))
		if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$" || reservedNumberedDevice(stem) {
			return nil, errors.New("reserved protected path component")
		}
		parts = append(parts, filepath.Join(parts[len(parts)-1], component))
	}
	return parts, nil
}

func reservedNumberedDevice(stem string) bool {
	if !strings.HasPrefix(stem, "COM") && !strings.HasPrefix(stem, "LPT") {
		return false
	}
	switch stem[3:] {
	case "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
		return true
	}
	return false
}

type protectedIdentity struct {
	volume, high, low uint32
	attributes        uint32
	sizeHigh, sizeLow uint32
	writeTime         windows.Filetime
}

func protectedIdentityFromInfo(kind uintptr, info windows.ByHandleFileInformation, directory bool) (protectedIdentity, error) {
	if kind != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || info.FileIndexHigh == 0 && info.FileIndexLow == 0 {
		return protectedIdentity{}, errors.New("unexpected filesystem object type or unavailable file identity")
	}
	return protectedIdentity{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, info.FileAttributes, info.FileSizeHigh, info.FileSizeLow, info.LastWriteTime}, nil
}

func protectedFileIdentity(handle windows.Handle, directory bool) (protectedIdentity, error) {
	kind, _, _ := procProtectedGetFileType.Call(uintptr(handle))
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return protectedIdentity{}, err
	}
	return protectedIdentityFromInfo(kind, info, directory)
}

func normalizedProtectedHandlePath(handle windows.Handle) (string, error) {
	buffer := make([]uint16, 32768)
	n, _, callErr := procProtectedGetFinalPath.Call(uintptr(handle), uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), 0)
	if n == 0 || n >= uintptr(len(buffer)) {
		return "", fmt.Errorf("resolve protected handle path: %w", callErr)
	}
	actual := windows.UTF16ToString(buffer[:n])
	if !strings.HasPrefix(actual, `\\?\`) {
		return "", errors.New("unsupported normalized handle namespace")
	}
	return strings.TrimPrefix(actual, `\\?\`), nil
}

func verifyProtectedHandlePath(path string, handle windows.Handle) error {
	actual, err := normalizedProtectedHandlePath(handle)
	if err != nil {
		return err
	}
	// Require exact component case, including on case-sensitive directories.
	// Drive letters are case-insensitive in the DOS namespace.
	if len(actual) < 3 || len(path) < 3 || !strings.EqualFold(actual[:2], path[:2]) || actual[2:] != path[2:] {
		return errors.New("protected path differs from normalized handle path")
	}
	return nil
}

type protectedObservation struct {
	path       string
	handle     windows.Handle
	directory  bool
	identity   protectedIdentity
	descriptor string
}

func (p *protectedExecutable) revalidate() error {
	for _, item := range p.observations {
		if err := item.revalidate(); err != nil {
			return err
		}
	}
	return nil
}

func (item protectedObservation) revalidate() error {
	identity, err := protectedFileIdentity(item.handle, item.directory)
	if err != nil {
		return err
	}
	if err := sameProtectedIdentity(item.identity, identity); err != nil {
		return err
	}
	if err := verifyProtectedHandlePath(item.path, item.handle); err != nil {
		return err
	}
	descriptor, err := securityDescriptorStringForHandle(item.handle)
	if err != nil {
		return err
	}
	if descriptor != item.descriptor {
		return errors.New("protected object security metadata changed")
	}
	second, err := openProtectedObject(item.path, item.directory)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(second)
	observed, err := protectedFileIdentity(second, item.directory)
	if err != nil {
		return err
	}
	if err := sameProtectedIdentity(item.identity, observed); err != nil {
		return err
	}
	if err := verifyProtectedHandlePath(item.path, second); err != nil {
		return err
	}
	secondDescriptor, err := securityDescriptorStringForHandle(second)
	if err != nil {
		return err
	}
	if secondDescriptor != item.descriptor {
		return errors.New("reopened protected object security metadata differs")
	}
	return nil
}

func openProtectedPath(path, policyRoot string) (*protectedExecutable, error) {
	parts, err := protectedPathComponents(path)
	if err != nil || len(parts) < 2 {
		return nil, errors.New("invalid protected file path")
	}
	root, err := windows.UTF16PtrFromString(parts[0])
	if err != nil {
		return nil, err
	}
	kind, _, _ := procProtectedGetDriveType.Call(uintptr(unsafe.Pointer(root)))
	if kind != 3 { // DRIVE_FIXED
		return nil, errors.New("protected path requires a local fixed drive")
	}
	protected := &protectedExecutable{}
	cleanup := func(err error) (*protectedExecutable, error) {
		_ = protected.Close()
		return nil, err
	}
	var volume uint32
	for i, item := range parts {
		dir := i < len(parts)-1
		handle, err := openProtectedObject(item, dir)
		if err != nil {
			return cleanup(err)
		}
		if dir {
			protected.ancestors = append(protected.ancestors, handle)
		} else {
			protected.handle = handle
		}
		identity, err := protectedFileIdentity(handle, dir)
		if err != nil {
			return cleanup(err)
		}
		if i == 0 {
			volume = identity.volume
		} else if identity.volume != volume {
			return cleanup(errors.New("protected path crosses filesystem volumes"))
		}
		if err := verifyProtectedHandlePath(item, handle); err != nil {
			return cleanup(err)
		}
		descriptor, err := securityDescriptorStringForHandle(handle)
		if err != nil {
			return cleanup(err)
		}
		if policyRoot != "" && (strings.EqualFold(item, policyRoot) || !dir) {
			err = validatePublisherPolicySDDL(descriptor, dir)
		} else {
			err = validateProtectedExecutablePathSDDL(descriptor)
		}
		if err != nil {
			return cleanup(err)
		}
		protected.observations = append(protected.observations, protectedObservation{item, handle, dir, identity, descriptor})
	}
	if err := protected.revalidate(); err != nil {
		return cleanup(err)
	}
	return protected, nil
}

func openProtectedObject(path string, directory bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	} else {
		access |= windows.GENERIC_READ
	}
	handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, fmt.Errorf("open protected object: %w", err)
	}
	return handle, nil
}

func sameProtectedIdentity(before, after protectedIdentity) error {
	if before != after {
		return errors.New("protected filesystem identity or metadata changed")
	}
	return nil
}

func verifyFileIdentityAtPath(path string, handle windows.Handle, expected protectedIdentity) error {
	actual, err := protectedFileIdentity(handle, false)
	if err != nil {
		return err
	}
	if err := sameProtectedIdentity(expected, actual); err != nil {
		return err
	}
	if err := verifyProtectedHandlePath(path, handle); err != nil {
		return err
	}
	second, err := openProtectedObject(path, false)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(second)
	observed, err := protectedFileIdentity(second, false)
	if err != nil {
		return err
	}
	if err := verifyProtectedHandlePath(path, second); err != nil {
		return err
	}
	return sameProtectedIdentity(expected, observed)
}
