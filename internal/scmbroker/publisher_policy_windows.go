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
	protected, err := openProtectedPath(path, root)
	if err != nil {
		return zero, err
	}
	defer protected.Close()
	before, err := protectedFileIdentity(protected.handle, false)
	if err != nil {
		return zero, err
	}
	file := os.NewFile(uintptr(protected.handle), path)
	if file == nil {
		return zero, errors.New("wrap protected publisher policy handle")
	}
	protected.handle = 0
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > 4096 {
		return zero, errors.New("publisher policy is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return zero, errors.New("publisher policy could not be read within size limit")
	}
	if err := verifyFileIdentityAtPath(path, windows.Handle(file.Fd()), before); err != nil {
		return zero, err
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
	if len(aces) == 0 || !validFileDACLShape(actual[daclIndex:]) {
		return errors.New("executable path has an empty or unparseable DACL")
	}
	privilegedPrincipals := map[string]bool{
		"SY": true, "BA": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
	}
	for _, match := range aces {
		if !validACEFlags(match[2]) {
			return errors.New("unsupported ACL flags")
		}
		write, err := parseSDDLAccessRights(strings.ToUpper(match[3]))
		if err != nil {
			return err
		}
		if match[4] != "" || match[5] != "" {
			return errors.New("unsupported object-specific ACL")
		}
		if match[1] != "A" {
			continue
		}
		trustee := strings.ToUpper(match[6])
		if trustee == "CO" && strings.Contains(strings.ToUpper(match[2]), "IO") {
			continue
		}
		if write && !privilegedPrincipals[trustee] {
			return fmt.Errorf("executable path grants write-capable access to untrusted principal %s", trustee)
		}
	}
	return nil
}

// Interpret only known file/standard/generic access bits. Unknown bits and
// symbolic rights are rejected even on deny ACEs or trusted principals.
func parseSDDLAccessRights(mask string) (bool, error) {
	const knownBits = uint64(0xF11F01FF)
	const writeBits = uint64(0x510D0156)
	if strings.HasPrefix(mask, "0X") {
		if len(mask) < 3 || len(mask) > 10 {
			return false, errors.New("invalid numeric ACL rights")
		}
		for _, c := range mask[2:] {
			if !strings.ContainsRune("0123456789ABCDEF", c) {
				return false, errors.New("malformed numeric ACL rights")
			}
		}
		numeric, err := strconv.ParseUint(mask[2:], 16, 32)
		if err != nil || numeric & ^knownBits != 0 {
			return false, errors.New("unsupported numeric ACL rights")
		}
		return numeric&writeBits != 0, nil
	}
	if mask == "" || len(mask)%2 != 0 {
		return false, errors.New("empty or truncated symbolic ACL rights")
	}
	write := false
	seen := make(map[string]bool)
	for i := 0; i < len(mask); i += 2 {
		right := mask[i : i+2]
		if seen[right] {
			return false, errors.New("duplicate symbolic ACL right")
		}
		seen[right] = true
		switch right {
		case "GA", "FA", "GW", "FW", "WD", "WO", "SD", "DC", "CC", "DT", "WP", "AD", "WE", "WA":
			write = true
		case "GR", "GX", "FR", "FX", "RC", "LC", "SW", "RP", "LO", "CR":
			// SW and CR map to write-EA/write-attributes bits for file objects.
			if right == "SW" || right == "CR" {
				write = true
			}
		default:
			return false, fmt.Errorf("unsupported symbolic ACL right %q", right)
		}
	}
	return write, nil
}

func sddlMaskHasWrite(mask string) bool {
	write, err := parseSDDLAccessRights(strings.ToUpper(mask))
	return err != nil || write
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

func validFileDACLShape(dacl string) bool {
	body := strings.TrimPrefix(dacl, "D:")
	i := strings.IndexByte(body, '(')
	if i < 0 {
		return false
	}
	flags := body[:i]
	for flags != "" {
		switch {
		case strings.HasPrefix(flags, "AI"), strings.HasPrefix(flags, "AR"):
			flags = flags[2:]
		case strings.HasPrefix(flags, "P"):
			flags = flags[1:]
		default:
			return false
		}
	}
	return sddlACEPattern.ReplaceAllString(body[i:], "") == ""
}

func validACEFlags(flags string) bool {
	if len(flags)%2 != 0 {
		return false
	}
	seen := make(map[string]bool)
	for i := 0; i < len(flags); i += 2 {
		flag := flags[i:i+2]
		if seen[flag] {
			return false
		}
		seen[flag] = true
		switch flag {
		case "OI", "CI", "NP", "IO", "ID":
		default:
			return false
		}
	}
	return true
}
