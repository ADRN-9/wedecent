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
	t.Setenv("ProgramData", filepath.Join(t.TempDir(), "spoofed"))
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
