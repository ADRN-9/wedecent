//go:build windows

package scmbroker

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestDecodePublisherPolicyAcceptsCanonicalSHA256(t *testing.T) {
	const pin = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	got, err := decodePublisherPolicy([]byte(`{"schema":1,"publisher_sha256":"` + pin + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Schema != 1 || got.PublisherSHA256 != pin {
		t.Fatalf("unexpected policy: %#v", got)
	}
}

func TestDecodePublisherPolicyRejectsUnsafeShapes(t *testing.T) {
	const pin = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	cases := []string{
		`{"schema":1,"publisher_sha256":"` + strings.ToLower(pin) + `"}`,
		`{"schema":1,"publisher_sha256":"` + pin + `","extra":true}`,
		`{"schema":1,"schema":1,"publisher_sha256":"` + pin + `"}`,
		`{"schema":1,"Schema":2,"publisher_sha256":"` + pin + `"}`,
		`{"schema":2,"publisher_sha256":"` + pin + `"}`,
		`{"schema":1,"publisher_sha256":"0123456789ABCDEF"}`,
		`{"schema":1,"publisher_sha256":"` + pin + `"} {}`,
	}
	for _, input := range cases {
		t.Run(input, func(t *testing.T) {
			if _, err := decodePublisherPolicy([]byte(input)); err == nil {
				t.Fatal("invalid publisher policy was accepted")
			}
		})
	}
}

func TestVerifyAuthenticodePublisherRejectsRelativeAndMissingFiles(t *testing.T) {
	if _, err := verifyAuthenticodePublisher("wd-agent.exe"); err == nil {
		t.Fatal("relative executable path was accepted")
	}
	missing := filepath.Join(t.TempDir(), "missing.exe")
	if _, err := verifyAuthenticodePublisher(missing); err == nil {
		t.Fatal("missing executable was accepted")
	}
}

func TestProcessImagePathRejectsInvalidHandle(t *testing.T) {
	if _, err := processImagePath(windows.Handle(0)); err == nil {
		t.Fatal("invalid process handle produced an image path")
	}
}

func TestPublisherPolicyFailsClosedWhenNotProvisioned(t *testing.T) {
	t.Setenv("ProgramFiles", filepath.Join(t.TempDir(), "spoofed"))
	if _, err := loadPublisherPolicy(); err == nil {
		t.Fatal("missing publisher policy was accepted")
	}
}

func TestPublisherPolicyRequiresUppercaseSHA256Fingerprint(t *testing.T) {
	if !publisherSHA256Pattern.MatchString(strings.Repeat("A", 64)) {
		t.Fatal("canonical SHA-256 fingerprint was rejected")
	}
	if publisherSHA256Pattern.MatchString(strings.Repeat("a", 64)) {
		t.Fatal("lowercase fingerprint was accepted")
	}
}

func TestInstallServiceRejectsUnprotectedExecutablePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wd-scm-broker.exe")
	if err := InstallService(path); err == nil {
		t.Fatal("broker service accepted an executable outside Program Files")
	}
}

func TestProtectedExecutablePathSDDLRejectsWritableAndUntrustedACLs(t *testing.T) {
	trustedOwner := "O:SYG:SYD:P"
	cases := []struct {
		name    string
		sddl    string
		wantErr bool
	}{
		{name: "protected read-only user ACE", sddl: trustedOwner + "(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"},
		{name: "inherit-only creator owner", sddl: trustedOwner + "(A;OICI;FA;;;SY)(A;CIIO;GA;;;CO)"},
		{name: "users write", sddl: trustedOwner + "(A;OICI;FA;;;SY)(A;OICI;0x120116;;;BU)", wantErr: true},
		{name: "unreviewed principal", sddl: trustedOwner + "(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)", wantErr: true},
		{name: "untrusted owner", sddl: "O:BUG:SYD:P(A;OICI;FA;;;SY)", wantErr: true},
		{name: "null DACL", sddl: "O:SYG:SYD:NO_ACCESS_CONTROL", wantErr: true},
		{name: "missing DACL", sddl: "O:SYG:SY", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateProtectedExecutablePathSDDL(tc.sddl)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateProtectedExecutablePathSDDL() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestSDDLMaskDetectsDirectoryMutationRights(t *testing.T) {
	cases := []struct {
		mask string
		want bool
	}{
		{mask: "DCLCRPCR", want: true},
		{mask: "CCLCRP", want: true},
		{mask: "0x120116", want: true},
		{mask: "0x1200a9", want: false},
		{mask: "GXGR", want: false},
	}
	for _, tc := range cases {
		if got := sddlMaskHasWrite(tc.mask); got != tc.want {
			t.Errorf("sddlMaskHasWrite(%q) = %v, want %v", tc.mask, got, tc.want)
		}
	}
}

func TestACLUnknownRightsFailClosed(t *testing.T) {
	for _, mask := range []string{"ZZ", "GRZZ", "G", "", "0x", "0x100000000", "0x02000000", "0x12+0", "GRGR"} {
		for _, ace := range []string{"(A;;" + mask + ";;;BU)", "(D;;" + mask + ";;;BU)", "(A;;" + mask + ";;;SY)", "(A;CIIO;" + mask + ";;;CO)"} {
			if err := validateProtectedExecutablePathSDDL("O:SYG:SYD:P(A;;FA;;;SY)" + ace); err == nil {
				t.Fatalf("accepted invalid rights: %s", ace)
			}
		}
	}
}

func TestProtectedPathComponentsRelocated(t *testing.T) {
	got, err := protectedPathComponents(`D:\Relocated\Apps\Program Files\WeDecent\wd-agent.exe`)
	want := []string{`D:\`, `D:\Relocated`, `D:\Relocated\Apps`, `D:\Relocated\Apps\Program Files`, `D:\Relocated\Apps\Program Files\WeDecent`, `D:\Relocated\Apps\Program Files\WeDecent\wd-agent.exe`}
	if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("unexpected traversal: %v %v", got, err)
	}
	for _, path := range []string{`C:relative.exe`, `C:\a\..\b.exe`, `C:\a.\b.exe`, `C:\a\\b.exe`, `C:\a\b.exe:stream`, `\\server\share\a.exe`, `\\?\C:\a.exe`, `C:/a.exe`, `C:\NUL.exe`} {
		if _, err := protectedPathComponents(path); err == nil {
			t.Fatalf("accepted ambiguous path %q", path)
		}
	}
}

func TestProtectedObjectIdentityRejectsUnexpectedTypes(t *testing.T) {
	info := windows.ByHandleFileInformation{FileIndexLow: 7}
	before, err := protectedIdentityFromInfo(1, info, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, attrs := range []uint32{windows.FILE_ATTRIBUTE_DIRECTORY, windows.FILE_ATTRIBUTE_REPARSE_POINT} {
		bad := info
		bad.FileAttributes = attrs
		if _, err := protectedIdentityFromInfo(1, bad, false); err == nil {
			t.Fatal("accepted unexpected filesystem attributes")
		}
	}
	if _, err := protectedIdentityFromInfo(3, info, false); err == nil {
		t.Fatal("accepted pipe object")
	}
	info.FileIndexLow++
	after, err := protectedIdentityFromInfo(1, info, false)
	if err != nil || sameProtectedIdentity(before, after) == nil {
		t.Fatal("accepted changed identity")
	}
	if _, err := protectedFileIdentity(windows.InvalidHandle, false); err == nil {
		t.Fatal("accepted unavailable metadata")
	}
}

func TestProtectedNativeHandlePathMismatch(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.exe")
	second := filepath.Join(dir, "second.exe")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	handle, err := openProtectedObject(first, false)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	identity, err := protectedFileIdentity(handle, false)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := normalizedProtectedHandlePath(handle)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyFileIdentityAtPath(canonical, handle, identity); err != nil {
		t.Fatal(err)
	}
	if err := verifyFileIdentityAtPath(second, handle, identity); err == nil {
		t.Fatal("accepted mismatched path and file handle")
	}
}

func TestFileSDDLMaskEquivalence(t *testing.T) {
	cases := []struct {
		symbol string
		bits   uint32
		write  bool
	}{
		{"CC", 1, false}, {"DC", 2, true}, {"LC", 4, true}, {"SW", 8, false},
		{"RP", 16, true}, {"WP", 32, false}, {"DT", 64, true}, {"LO", 128, false}, {"CR", 256, true},
		{"SD", 0x10000, true}, {"RC", 0x20000, false}, {"WD", 0x40000, true}, {"WO", 0x80000, true},
		{"GA", 0x10000000, true}, {"GX", 0x20000000, false}, {"GW", 0x40000000, true}, {"GR", 0x80000000, false},
		{"FA", 0x1f01ff, true}, {"FR", 0x120089, false}, {"FW", 0x120116, true}, {"FX", 0x1200a0, false},
	}
	for _, tc := range cases {
		t.Run(tc.symbol, func(t *testing.T) {
			for _, value := range []string{tc.symbol, fmt.Sprintf("0X%X", tc.bits)} {
				bits, err := parseFileAccessMask(value)
				if err != nil || bits != tc.bits || sddlMaskHasWrite(value) != tc.write {
					t.Fatalf("wrong file access interpretation: %s %x %v", value, bits, err)
				}
			}
			for _, value := range []string{tc.symbol, fmt.Sprintf("0x%x", tc.bits)} {
				mask := nativeFixtureACEMask(t, "D:(A;;"+value+";;;BU)")
				if mask != tc.bits || sddlMaskHasWrite(fmt.Sprintf("0X%X", mask)) != tc.write {
					t.Fatalf("native ACE mask mismatch: %s: %#x, want %#x", value, mask, tc.bits)
				}
			}
		})
	}
}

func TestMalformedProtectedDescriptor(t *testing.T) {
	for _, descriptor := range []string{
		"O:SYD:PP(A;;GR;;;BU)", "O:SYD:P(A;IO;GR;;;BU)",
		"O:SYD:P(A;NP;GR;;;BU)", "O:SYD:P(A;;GR;;;INVALID)",
		"O:SYG:INVALIDD:P(A;;GR;;;BU)", "O:SYD:P(A;;GR;;;S-1-5-)",
		"O:SYD:P(A;;GR;;;BU)junk", "O:SYD:P(OA;;GR;;;BU)",
	} {
		if validateProtectedExecutablePathSDDL(descriptor) == nil {
			t.Fatalf("accepted malformed descriptor %q", descriptor)
		}
	}
}

func TestProtectedObservationRejectsChangedMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	handle, err := openProtectedObject(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	canonical, err := normalizedProtectedHandlePath(handle)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := protectedFileIdentity(handle, false)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := securityDescriptorStringForHandle(handle)
	if err != nil {
		t.Fatal(err)
	}
	observation := protectedObservation{canonical, handle, false, identity, descriptor}
	if err := observation.revalidate(); err != nil {
		t.Fatal(err)
	}
	observation.descriptor += "changed"
	if observation.revalidate() == nil {
		t.Fatal("accepted inconsistent security metadata")
	}
	observation.descriptor = descriptor
	observation.identity.low++
	if observation.revalidate() == nil {
		t.Fatal("accepted inconsistent identity")
	}
	observation.handle = windows.InvalidHandle
	if observation.revalidate() == nil {
		t.Fatal("accepted unavailable object metadata")
	}
}

// nativeFixtureACEMask reads one ordinary allow ACE from an OS-parsed descriptor.
func nativeFixtureACEMask(t *testing.T, input string) uint32 {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(input)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.KeepAlive(sd)
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		t.Fatalf("fixture DACL unavailable: %v", err)
	}
	var info [3]uint32
	getInfo := advapiPublisherPolicy.NewProc("GetAclInformation")
	ok, _, callErr := getInfo.Call(uintptr(unsafe.Pointer(acl)), uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Sizeof(info)), 2)
	if ok == 0 || info[0] != 1 || info[1] < 28 || info[1] > 65535 {
		t.Fatalf("invalid fixture ACL size information: %v %v", info, callErr)
	}
	var ace *byte
	getACE := advapiPublisherPolicy.NewProc("GetAce")
	ok, _, callErr = getACE.Call(uintptr(unsafe.Pointer(acl)), 0, uintptr(unsafe.Pointer(&ace)))
	base, address := uintptr(unsafe.Pointer(acl)), uintptr(unsafe.Pointer(ace))
	if ok == 0 || address < base || address-base < 8 || address-base > uintptr(info[1])-4 {
		t.Fatalf("invalid fixture ACE pointer: %v", callErr)
	}
	remaining := int(info[1]) - int(address-base)
	header := unsafe.Slice(ace, 4)
	size := int(binary.LittleEndian.Uint16(header[2:]))
	if header[0] != 0 || header[1] != 0 || size < 20 || size > remaining || size%4 != 0 {
		t.Fatal("unexpected fixture ACE structure")
	}
	data := unsafe.Slice(ace, size)
	if data[8] != 1 || data[9] > 15 || 16+4*int(data[9]) != size {
		t.Fatal("invalid fixture ACE SID")
	}
	return binary.LittleEndian.Uint32(data[4:8])
}

func TestPublisherPolicyNativeRoundTrip(t *testing.T) {
	sid, err := brokerServiceSID("WeDecentSCMBroker")
	if err != nil {
		t.Fatal(err)
	}
	for _, directory := range []bool{false, true} {
		flags := ""
		if directory {
			flags = "OICI"
		}
		input := "O:BAD:P(A;" + flags + ";GA;;;SY)(A;" + flags + ";GA;;;BA)(A;" + flags + ";GR;;;" + sid + ")"
		sd, err := windows.SecurityDescriptorFromString(input)
		if err != nil {
			t.Fatal(err)
		}
		serialized := sd.String()
		if err := validatePublisherPolicySDDL(serialized, directory); err != nil {
			t.Fatalf("native serialization differs from strict policy: %q: %v", serialized, err)
		}
		for _, bad := range []string{strings.Replace(input, ";GR;;;", ";GW;;;", 1), input + "(A;;GR;;;BU)", strings.Replace(input, "O:BA", "O:BU", 1)} {
			if validatePublisherPolicySDDL(bad, directory) == nil {
				t.Fatal("accepted unauthorized publisher policy")
			}
		}
	}
}

func TestProtectedReservedDeviceNames(t *testing.T) {
	for _, name := range []string{"COMA", "LPTX", "COM10", "LPTdocs"} {
		if _, err := protectedPathComponents(filepath.Join(`C:\Relocated`, name, "wd-agent.exe")); err != nil {
			t.Fatalf("rejected ordinary directory %q: %v", name, err)
		}
	}
	for _, name := range []string{"COM1", "LPT9", "COM¹", "LPT²", "COM³.txt", "NUL.txt", "COM1 .txt"} {
		if _, err := protectedPathComponents(filepath.Join(`C:\Relocated`, name, "wd-agent.exe")); err == nil {
			t.Fatalf("accepted reserved directory %q", name)
		}
	}
}

func TestProtectedConflictingWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(writer)
	if handle, err := openProtectedObject(path, false); err == nil {
		windows.CloseHandle(handle)
		t.Fatal("admitted file with conflicting writer")
	}
}

func TestProtectedIntermediateReparsePoint(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symlink creation unavailable: %v", err)
	}
	handle, err := openProtectedObject(link, true)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	if _, err := protectedFileIdentity(handle, true); err == nil {
		t.Fatal("admitted intermediate directory reparse point")
	}
}

func TestProtectedACLMetadataUnavailable(t *testing.T) {
	for _, handle := range []windows.Handle{0, windows.InvalidHandle} {
		if _, err := securityDescriptorStringForHandle(handle); err == nil {
			t.Fatalf("accepted unavailable native ACL metadata for handle %v", handle)
		}
	}
}
