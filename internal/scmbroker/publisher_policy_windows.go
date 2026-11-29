//go:build windows

package scmbroker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	seFileObject             = 1
	ownerSecurityInformation = 0x1
	daclSecurityInformation  = 0x4
	sddlRevision1            = 1
)

var (
	advapiPublisherPolicy        = syscall.NewLazyDLL("advapi32.dll")
	procGetSecurityInfo          = advapiPublisherPolicy.NewProc("GetSecurityInfo")
	procConvertSDToStringSD      = advapiPublisherPolicy.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	kernelPublisherPolicy        = syscall.NewLazyDLL("kernel32.dll")
	procLocalFreePublisherPolicy = kernelPublisherPolicy.NewProc("LocalFree")
)

type publisherPolicy struct {
	Schema          uint32 `json:"schema"`
	PublisherSHA256 string `json:"publisher_sha256"`
}

var publisherSHA256Pattern = regexp.MustCompile(`^[A-F0-9]{64}$`)
var sddlACEPattern = regexp.MustCompile(`\((A|D);([^;]*);([^;]*);([^;]*);([^;]*);([^)]+)\)`)

func loadPublisherPolicy() (publisherPolicy, error) {
	var zero publisherPolicy
	programFiles, err := programFilesPath()
	if err != nil {
		return zero, err
	}
	productRoot := filepath.Join(programFiles, "WeDecent")
	root := filepath.Join(productRoot, "broker")
	path := filepath.Join(root, "publisher-policy.json")
	volumeRoot := filepath.VolumeName(programFiles) + string(filepath.Separator)
	items := []struct {
		path      string
		dir       bool
		policyACL bool
	}{{volumeRoot, true, false}, {programFiles, true, false}, {productRoot, true, false}, {root, true, true}, {path, false, true}}

	var heldDirectories []windows.Handle
	defer func() {
		for _, handle := range heldDirectories {
			_ = windows.CloseHandle(handle)
		}
	}()
	var policyFile windows.Handle
	defer func() {
		if policyFile != 0 && policyFile != windows.InvalidHandle {
			_ = windows.CloseHandle(policyFile)
		}
	}()
	for _, item := range items {
		name, err := windows.UTF16PtrFromString(item.path)
		if err != nil {
			return zero, err
		}
		access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
		flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
		if item.dir {
			flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		} else {
			access = windows.GENERIC_READ | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES
		}
		handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
		if err != nil {
			return zero, fmt.Errorf("open protected publisher path without replacement sharing: %w", err)
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
			_ = windows.CloseHandle(handle)
			return zero, fmt.Errorf("inspect protected publisher path handle: %w", err)
		}
		isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || isDirectory != item.dir {
			_ = windows.CloseHandle(handle)
			return zero, errors.New("publisher policy path has an unexpected type or reparse point")
		}
		if item.policyACL {
			if err := verifyPublisherPolicyHandleACL(handle, item.dir); err != nil {
				_ = windows.CloseHandle(handle)
				return zero, err
			}
		} else if err := verifyProtectedExecutablePathACL(handle); err != nil {
			_ = windows.CloseHandle(handle)
			return zero, fmt.Errorf("publisher policy ancestor ACL: %w", err)
		}
		if item.dir {
			heldDirectories = append(heldDirectories, handle)
		} else {
			policyFile = handle
		}
	}

	file := os.NewFile(uintptr(policyFile), path)
	if file == nil {
		return zero, errors.New("wrap protected publisher policy handle")
	}
	policyFile = 0
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > 4096 {
		return zero, errors.New("publisher policy is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return zero, errors.New("publisher policy could not be read within size limit")
	}
	return decodePublisherPolicy(data)
}

func decodePublisherPolicy(data []byte) (publisherPolicy, error) {
	var zero publisherPolicy
	if err := rejectDuplicateKeys(data); err != nil {
		return zero, fmt.Errorf("publisher policy has duplicate or malformed JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var policy publisherPolicy
	if err := decoder.Decode(&policy); err != nil {
		return zero, fmt.Errorf("publisher policy schema: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return zero, errors.New("publisher policy contains trailing data")
	}
	if policy.Schema != 1 || !publisherSHA256Pattern.MatchString(policy.PublisherSHA256) {
		return zero, errors.New("publisher policy schema or signer SHA-256 fingerprint is invalid")
	}
	return policy, nil
}

func securityDescriptorStringForHandle(handle windows.Handle) (string, error) {
	var owner, dacl, descriptor uintptr
	result, _, _ := procGetSecurityInfo.Call(
		uintptr(handle), seFileObject, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0,
		uintptr(unsafe.Pointer(&descriptor)),
	)
	if result != 0 {
		return "", fmt.Errorf("read filesystem handle owner/DACL: %w", syscall.Errno(result))
	}
	defer procLocalFreePublisherPolicy.Call(descriptor)
	var sddl *uint16
	var length uint32
	ok, _, callErr := procConvertSDToStringSD.Call(
		descriptor, sddlRevision1, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&sddl)), uintptr(unsafe.Pointer(&length)),
	)
	if ok == 0 {
		return "", fmt.Errorf("convert filesystem handle ACL: %w", callErr)
	}
	defer procLocalFreePublisherPolicy.Call(uintptr(unsafe.Pointer(sddl)))
	return windows.UTF16PtrToString(sddl), nil
}

func verifyProtectedExecutablePathACL(handle windows.Handle) error {
	actual, err := securityDescriptorStringForHandle(handle)
	if err != nil {
		return err
	}
	return validateProtectedExecutablePathSDDL(actual)
}

func validateProtectedExecutablePathSDDL(actual string) error {
	ownerText := ""
	if strings.HasPrefix(actual, "O:") {
		ownerText = strings.TrimPrefix(actual, "O:")
		for _, marker := range []string{"G:", "D:", "S:"} {
			if index := strings.Index(ownerText, marker); index >= 0 {
				ownerText = ownerText[:index]
			}
		}
	}
	trustedOwners := map[string]bool{
		"SY": true, "BA": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
	}
	if !trustedOwners[strings.ToUpper(ownerText)] {
		return fmt.Errorf("executable path owner is not trusted: %s", ownerText)
	}
	daclIndex := strings.Index(actual, "D:")
	if daclIndex < 0 {
		return errors.New("executable path has no DACL")
	}
	aces := sddlACEPattern.FindAllStringSubmatch(actual[daclIndex:], -1)
	if len(aces) == 0 || strings.Count(actual[daclIndex:], "(") != len(aces) {
		return errors.New("executable path has an empty or unparseable DACL")
	}
	privilegedPrincipals := map[string]bool{
		"SY": true, "BA": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
	}
	for _, match := range aces {
		if match[1] != "A" {
			continue
		}
		trustee := strings.ToUpper(match[6])
		if trustee == "CO" && strings.Contains(strings.ToUpper(match[2]), "IO") {
			continue
		}
		mask := strings.ToUpper(match[3])
		write := sddlMaskHasWrite(mask)
		if write && !privilegedPrincipals[trustee] {
			return fmt.Errorf("executable path grants write-capable access to untrusted principal %s", trustee)
		}
	}
	return nil
}

func sddlMaskHasWrite(mask string) bool {
	if numeric, err := strconv.ParseUint(mask, 0, 32); err == nil {
		const writeBits = uint64(0x40000000 | 0x10000000 | 0x00010000 | 0x00040000 | 0x00080000 | 0x00000002 | 0x00000004 | 0x00000010 | 0x00000040 | 0x00000100)
		return numeric&writeBits != 0
	}
	if len(mask)%2 != 0 {
		return true
	}
	for i := 0; i < len(mask); i += 2 {
		switch mask[i : i+2] {
		case "GA", "FA", "GW", "FW", "WD", "WO", "SD", "DC", "CC", "DT", "WP", "AD", "WE", "WA":
			return true
		}
	}
	return false
}

func verifyPublisherPolicyHandleACL(handle windows.Handle, directory bool) error {
	actual, err := securityDescriptorStringForHandle(handle)
	if err != nil {
		return err
	}
	serviceSID, err := brokerServiceSID("WeDecentSCMBroker")
	if err != nil {
		return err
	}
	expected := "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;" + serviceSID + ")"
	if directory {
		expected = "O:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GR;;;" + serviceSID + ")"
	}
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("publisher policy handle ACL is not the exact protected allow-list: %s", actual)
	}
	return nil
}
