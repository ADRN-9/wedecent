//go:build windows

package scmbroker

import (
	"path/filepath"
	"strings"
	"testing"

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
