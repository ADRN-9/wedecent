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
	procGetSecurityInfo           = advapiPublisherPolicy.NewProc("GetSecurityInfo")
	procConvertSDToStringSD      = advapiPublisherPolicy.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	kernelPublisherPolicy        = syscall.NewLazyDLL("kernel32.dll")
	procLocalFreePublisherPolicy = kernelPublisherPolicy.NewProc("LocalFree")
)

type publisherPolicy struct {
	Schema              uint32 `json:"schema"`
	PublisherSHA256 string `json:"publisher_sha256"`
}

var publisherThumbprintPattern = regexp.MustCompile(`^[A-F0-9]{64}//go:build windows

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
	procGetSecurityInfo           = advapiPublisherPolicy.NewProc("GetSecurityInfo")
	procConvertSDToStringSD      = advapiPublisherPolicy.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	kernelPublisherPolicy        = syscall.NewLazyDLL("kernel32.dll")
	procLocalFreePublisherPolicy = kernelPublisherPolicy.NewProc("LocalFree")
)

type publisherPolicy struct {
	Schema              uint32 `json:"schema"`
	PublisherSHA256 string `json:"publisher_sha256"`
}

var publisherThumbprintPattern = regexp.MustCompile()

// loadPublisherPolicy reads the single production publisher pin from a
// machine-protected location. The installer must provision this file and its
// ACLs from an independently authenticated release-publisher certificate.
func loadPublisherPolicy() (publisherPolicy, error) {
	var zero publisherPolicy
	programData, err := programDataPath()
	if err != nil {
		return zero, err
	}
	productRoot := filepath.Join(programData, "WeDecent")
	root := filepath.Join(productRoot, "broker")
	path := filepath.Join(root, "publisher-policy.json")
	items := []struct {
		path string
		dir  bool
	}{{productRoot, true}, {root, true}, {path, false}}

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
		if err := verifyPublisherPolicyHandleACL(handle, item.dir); err != nil {
			_ = windows.CloseHandle(handle)
			return zero, err
		}
		if !item.dir {
			policyFile = handle
		} else {
			_ = windows.CloseHandle(handle)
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
	if policy.Schema != 1 || !publisherThumbprintPattern.MatchString(policy.PublisherSHA256) {
		return zero, errors.New("publisher policy schema or signer SHA-256 fingerprint is invalid")
	}
	return policy, nil
}

var sddlACEPattern = regexp.MustCompile(`\\((A|D);([^;]*);([^;]*);([^;]*);([^;]*);([^)]+)\\)`)

func verifyProtectedExecutablePathACL(handle windows.Handle) error {
	var owner, dacl, descriptor uintptr
	result, _, _ := procGetSecurityInfo.Call(
		uintptr(handle), seFileObject, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0,
		uintptr(unsafe.Pointer(&descriptor)),
	)
	if result != 0 {
		return fmt.Errorf("read executable path handle owner/DACL: %w", syscall.Errno(result))
	}
	defer procLocalFreePublisherPolicy.Call(descriptor)
	var sddl *uint16
	var length uint32
	ok, _, callErr := procConvertSDToStringSD.Call(
		descriptor, sddlRevision1, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&sddl)), uintptr(unsafe.Pointer(&length)),
	)
	if ok == 0 {
		return fmt.Errorf("convert executable path ACL: %w", callErr)
	}
	defer procLocalFreePublisherPolicy.Call(uintptr(unsafe.Pointer(sddl)))
	actual := windows.UTF16PtrToString(sddl)
	ownerText := ""
	if strings.HasPrefix(actual, "O:") {
		ownerText = strings.SplitN(strings.TrimPrefix(actual, "O:"), "G:", 2)[0]
	}
	trustedOwners := map[string]bool{
		"SY": true, "BA": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
	}
	if !trustedOwners[strings.ToUpper(ownerText)] {
		return fmt.Errorf("executable path owner is not trusted: %s", ownerText)
	}
	for _, match := range sddlACEPattern.FindAllStringSubmatch(actual, -1) {
		if match[1] != "A" {
			continue
		}
		trustee := strings.ToUpper(match[6])
		if trustee != "BU" && trustee != "AU" && trustee != "WD" {
			continue
		}
		mask := strings.ToUpper(match[3])
		write := mask == "GA" || mask == "FA" || mask == "GW" || mask == "FW" ||
			mask == "WD" || mask == "WO" || mask == "DC" || mask == "WP" ||
			mask == "AD" || mask == "WE" || mask == "WA"
		if numeric, err := strconv.ParseUint(mask, 0, 32); err == nil {
			const writeBits = uint64(0x40000000 | 0x10000000 | 0x00010000 | 0x00040000 | 0x00080000 | 0x00000002 | 0x00000004 | 0x00000010 | 0x00000100)
			write = numeric&writeBits != 0
		}
		if write {
			return fmt.Errorf("executable path grants write-capable access to untrusted principal %s", trustee)
		}
	}
	return nil
}

func verifyPublisherPolicyHandleACL(handle windows.Handle, directory bool) error {
	var owner, dacl, descriptor uintptr
	result, _, _ := procGetSecurityInfo.Call(
		uintptr(handle),
		seFileObject,
		ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&owner)),
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&descriptor)),
	)
	if result != 0 {
		return fmt.Errorf("read publisher policy handle owner/DACL: %w", syscall.Errno(result))
	}
	defer procLocalFreePublisherPolicy.Call(descriptor)

	var sddl *uint16
	var length uint32
	ok, _, callErr := procConvertSDToStringSD.Call(
		descriptor,
		sddlRevision1,
		ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&sddl)),
		uintptr(unsafe.Pointer(&length)),
	)
	if ok == 0 {
		return fmt.Errorf("convert publisher policy handle ACL: %w", callErr)
	}
	defer procLocalFreePublisherPolicy.Call(uintptr(unsafe.Pointer(sddl)))
	actual := windows.UTF16PtrToString(sddl)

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
