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

func TestDedicatedServiceAccountIdentityPolicy(t *testing.T) {
	standard, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1100")
	if err != nil {
		t.Fatal(err)
	}
	installer, err := windows.StringToSid("S-1-5-21-1000-1000-1000-1000")
	if err != nil {
		t.Fatal(err)
	}
	admins, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatal(err)
	}
	backupOperators, err := windows.StringToSid("S-1-5-32-551")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		sid            *windows.SID
		domain         string
		groupsResolved bool
		groups         []*windows.SID
		installer      *windows.SID
		wantErr        bool
	}{
		{name: "standard local account", sid: standard, domain: "TESTHOST", groupsResolved: true, installer: installer},
		{name: "local Administrators member", sid: standard, domain: "TESTHOST", groupsResolved: true, groups: []*windows.SID{admins}, installer: installer, wantErr: true},
		{name: "Backup Operators member", sid: standard, domain: "TESTHOST", groupsResolved: true, groups: []*windows.SID{backupOperators}, installer: installer, wantErr: true},
		{name: "unresolved groups", sid: standard, domain: "TESTHOST", groupsResolved: false, installer: installer, wantErr: true},
		{name: "domain account", sid: standard, domain: "CORP", groupsResolved: true, installer: installer, wantErr: true},
		{name: "installer identity", sid: installer, domain: "TESTHOST", groupsResolved: true, installer: installer, wantErr: true},
		{name: "missing identity", sid: nil, domain: "TESTHOST", groupsResolved: true, installer: installer, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDedicatedServiceAccountIdentity(tc.sid, tc.domain, "TESTHOST", tc.groupsResolved, tc.groups, tc.installer)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validation error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestServiceTokenPolicyRejectsProhibitedGroups(t *testing.T) {
	for _, sidText := range []string{"S-1-5-32-544", "S-1-5-32-551", "S-1-5-32-549", "S-1-5-32-578"} {
		sid, err := windows.StringToSid(sidText)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateServiceTokenPolicy([]*windows.SID{sid}, nil); err == nil {
			t.Fatalf("prohibited group %s was accepted", sidText)
		}
	}
}

func TestServiceTokenPolicyRejectsProhibitedPrivileges(t *testing.T) {
	name, err := windows.UTF16PtrFromString("SeBackupPrivilege")
	if err != nil {
		t.Fatal(err)
	}
	var backup windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &backup); err != nil {
		t.Fatal(err)
	}
	if err := validateServiceTokenPolicy(nil, []windows.LUIDAndAttributes{{Luid: backup}}); err == nil {
		t.Fatal("SeBackupPrivilege was accepted")
	}
}

func TestServiceTokenPolicyAllowsSCMServiceLaunchPrivileges(t *testing.T) {
	for _, privilegeName := range []string{"SeAssignPrimaryTokenPrivilege", "SeImpersonatePrivilege", "SeIncreaseQuotaPrivilege"} {
		name, err := windows.UTF16PtrFromString(privilegeName)
		if err != nil {
			t.Fatal(err)
		}
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
			t.Fatal(err)
		}
		if err := validateServiceTokenPolicy(nil, []windows.LUIDAndAttributes{{Luid: luid}}); err != nil {
			t.Fatalf("broker launch privilege %s was rejected: %v", privilegeName, err)
		}
	}
}

func TestDedicatedServiceAccountRejectsAllProhibitedBuiltIns(t *testing.T) {
	for _, sidText := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544"} {
		sid, err := windows.StringToSid(sidText)
		if err != nil {
			t.Fatal(err)
		}
		if serviceProcessIdentityAllowed(sid) {
			t.Fatalf("prohibited service identity %s was accepted", sidText)
		}
		if err := verifyServiceSID(sidText, sid); err == nil {
			t.Fatalf("SCM runtime accepted prohibited service identity %s", sidText)
		}
	}
}

func TestLocalAccountLookupName(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		wantErr bool
	}{
		{name: "shorthand", input: ".\\WeDecentSvc", want: "WeDecentSvc"},
		{name: "qualified local", input: "TESTHOST\\WeDecentSvc", want: "WeDecentSvc"},
		{name: "unqualified local", input: "WeDecentSvc", want: "WeDecentSvc"},
		{name: "remote domain", input: "CORP\\WeDecentSvc", wantErr: true},
		{name: "UPN", input: "svc@example.test", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := localAccountLookupName(tc.input, "TESTHOST")
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("localAccountLookupName() = (%q, %v), want (%q, error=%v)", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
