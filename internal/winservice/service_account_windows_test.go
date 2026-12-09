//go:build windows

package winservice

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestQualifyAccountForLookup(t *testing.T) {
	tests := []struct {
		name     string
		account  string
		computer string
		want     string
	}{
		{
			name:     "local shorthand",
			account:  `.\WeDecentSvc`,
			computer: "TESTHOST",
			want:     `TESTHOST\WeDecentSvc`,
		},
		{
			name:     "qualified account",
			account:  `DOMAIN\WeDecentSvc`,
			computer: "TESTHOST",
			want:     `DOMAIN\WeDecentSvc`,
		},
		{
			name:     "trims whitespace",
			account:  `  .\WeDecentSvc  `,
			computer: "TESTHOST",
			want:     `TESTHOST\WeDecentSvc`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := qualifyAccountForLookup(tt.account, tt.computer); got != tt.want {
				t.Fatalf("qualifyAccountForLookup(%q, %q) = %q, want %q",
					tt.account, tt.computer, got, tt.want)
			}
		})
	}
}

func TestVerifyServiceSIDRequiresExactRuntimeIdentity(t *testing.T) {
	configured, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	other, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1200")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyServiceSID(configured.String(), configured); err != nil {
		t.Fatalf("matching service identity rejected: %v", err)
	}
	if err := verifyServiceSID(configured.String(), other); err == nil {
		t.Fatal("substituted service identity was accepted")
	}
	if err := verifyServiceSID("malformed", configured); err == nil {
		t.Fatal("malformed configured SID was accepted")
	}
	if err := verifyServiceSID("", configured); err == nil {
		t.Fatal("missing configured SID was accepted")
	}
	system, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyServiceSID(system.String(), system); err == nil {
		t.Fatal("LocalSystem was accepted as the dedicated service identity")
	}
}

func TestResolveAccountSIDRejectsGroupPrincipals(t *testing.T) {
	if _, err := ResolveAccountSID("Everyone"); err == nil {
		t.Fatal("well-known group was accepted as a service account")
	}
}
