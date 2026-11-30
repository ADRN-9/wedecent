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
	if err := protected.revalidate(); err != nil {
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
	if handle == 0 || handle == windows.InvalidHandle {
		return "", errors.New("invalid filesystem security metadata handle")
	}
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
	if owner == 0 || dacl == 0 || descriptor == 0 {
		return "", errors.New("missing filesystem security metadata")
	}
	var sddl *uint16
	var length uint32
	ok, _, callErr := procConvertSDToStringSD.Call(
		descriptor, sddlRevision1, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&sddl)), uintptr(unsafe.Pointer(&length)),
	)
	if ok == 0 || sddl == nil || length == 0 {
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
	prefix := actual[:daclIndex]
	if prefix != "O:"+ownerText {
		if !strings.HasPrefix(prefix, "O:"+ownerText+"G:") || !validTrustee(strings.TrimPrefix(prefix, "O:"+ownerText+"G:")) {
			return errors.New("invalid descriptor owner or group structure")
		}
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
		if !validTrustee(match[6]) {
			return errors.New("invalid ACL trustee")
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

// SDDL rights encode access bits, which must be interpreted for file objects.
var fileSDDLRights = map[string]uint32{
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8,
	"RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
	"SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000,
	"GA": 0x10000000, "GX": 0x20000000, "GW": 0x40000000, "GR": 0x80000000,
	"FA": 0x1f01ff, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200a0,
}

func parseFileAccessMask(mask string) (uint32, error) {
	const knownBits = uint64(0xF11F01FF)
	if strings.HasPrefix(mask, "0X") {
		if len(mask) < 3 || len(mask) > 10 {
			return 0, errors.New("invalid numeric ACL rights")
		}
		for _, c := range mask[2:] {
			if !strings.ContainsRune("0123456789ABCDEF", c) {
				return 0, errors.New("malformed numeric ACL rights")
			}
		}
		numeric, err := strconv.ParseUint(mask[2:], 16, 32)
		if err != nil || numeric&^knownBits != 0 {
			return 0, errors.New("unsupported numeric ACL rights")
		}
		return uint32(numeric), nil
	}
	if mask == "" || len(mask)%2 != 0 {
		return 0, errors.New("empty or truncated symbolic ACL rights")
	}
	var result uint32
	seen := make(map[string]bool)
	for i := 0; i < len(mask); i += 2 {
		right := mask[i : i+2]
		bits, ok := fileSDDLRights[right]
		if !ok || seen[right] {
			return 0, fmt.Errorf("unsupported or duplicate symbolic ACL right %q", right)
		}
		seen[right] = true
		result |= bits
	}
	return result, nil
}

func parseSDDLAccessRights(mask string) (bool, error) {
	bits, err := parseFileAccessMask(mask)
	// GENERIC_WRITE/ALL, ACCESS_SYSTEM_SECURITY, DELETE, WRITE_DAC,
	// WRITE_OWNER, WRITE_DATA, APPEND_DATA, WRITE_EA, DELETE_CHILD,
	// and WRITE_ATTRIBUTES. Generic read/execute cannot mutate a file.
	return bits&0x510D0156 != 0, err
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
	return validatePublisherPolicySDDL(actual, directory)
}

func validatePublisherPolicySDDL(actual string, directory bool) error {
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
	seen := make(map[string]bool)
	for flags != "" {
		var flag string
		switch {
		case strings.HasPrefix(flags, "AI"), strings.HasPrefix(flags, "AR"):
			flag = flags[:2]
			flags = flags[2:]
		case strings.HasPrefix(flags, "P"):
			flag = flags[:1]
			flags = flags[1:]
		default:
			return false
		}
		if seen[flag] {
			return false
		}
		seen[flag] = true
	}
	return sddlACEPattern.ReplaceAllString(body[i:], "") == ""
}

func validACEFlags(flags string) bool {
	if len(flags)%2 != 0 {
		return false
	}
	seen := make(map[string]bool)
	for i := 0; i < len(flags); i += 2 {
		flag := flags[i : i+2]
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
	return !(seen["IO"] || seen["NP"]) || seen["OI"] || seen["CI"]
}

func validTrustee(value string) bool {
	if value == "" || strings.ContainsAny(value, " :;()\t\r\n") {
		return false
	}
	if strings.HasPrefix(value, "S-") {
		sid, err := windows.StringToSid(value)
		return err == nil && sid.String() == value
	}
	if len(value) != 2 {
		return false
	}
	// Resolve aliases through the native descriptor parser, not a permissive
	// guess about unknown two-character trustee names.
	_, err := windows.SecurityDescriptorFromString("D:(A;;GR;;;" + value + ")")
	return err == nil
}
