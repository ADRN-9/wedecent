//go:build windows

package scmbroker

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestBrokerUsesDedicatedVirtualServiceAccount(t *testing.T) {
	if brokerServiceAccount != `NT SERVICE\WeDecentSCMBroker` {
		t.Fatalf("broker service account = %q", brokerServiceAccount)
	}
	if strings.EqualFold(brokerServiceAccount, "NT AUTHORITY\\LocalService") {
		t.Fatal("broker must not share the LocalService identity")
	}
}

func TestBrokerServiceSIDIsStableAndFixed(t *testing.T) {
	got, err := brokerServiceSID("WeDecentSCMBroker")
	if err != nil {
		t.Fatal(err)
	}
	const want = "S-1-5-80-967815454-2107788201-2399119272-786999881-3336038536"
	if got != want {
		t.Fatalf("broker service SID = %q, want %q", got, want)
	}
	if _, err := brokerServiceSID("attacker-controlled-service"); err == nil {
		t.Fatal("unexpected service name was accepted")
	}
}

func TestBrokerAuthenticationRejectsInvalidPipeHandle(t *testing.T) {
	authorized, err := authenticateClient(windows.InvalidHandle, 1)
	if err == nil {
		t.Fatal("invalid pipe handle unexpectedly authenticated")
	}
	if authorized {
		t.Fatal("invalid pipe handle was authorized")
	}
}

func TestBrokerPipePathIsLocalNamedPipe(t *testing.T) {
	if pipePath != `\\.\pipe\WeDecent.SCM.v1` {
		t.Fatalf("pipe path = %q", pipePath)
	}
}

func TestSameTokenUserSIDRejectsCrossUserIdentity(t *testing.T) {
	userA, err := windows.StringToSid("S-1-5-21-111-222-333-1001")
	if err != nil {
		t.Fatal(err)
	}
	userB, err := windows.StringToSid("S-1-5-21-111-222-333-1002")
	if err != nil {
		t.Fatal(err)
	}
	type sidAndAttributes struct {
		SID        uintptr
		Attributes uint32
	}
	a := sidAndAttributes{SID: uintptr(unsafe.Pointer(userA))}
	b := sidAndAttributes{SID: uintptr(unsafe.Pointer(userB))}
	if sameTokenUserSID((*byte)(unsafe.Pointer(&a)), (*byte)(unsafe.Pointer(&b))) {
		t.Fatal("different user SIDs were treated as equal")
	}
	if !sameTokenUserSID((*byte)(unsafe.Pointer(&a)), (*byte)(unsafe.Pointer(&a))) {
		t.Fatal("identical user SIDs were treated as different")
	}
}

func TestVerifyBrokerServiceSIDRejectsInteractiveProcess(t *testing.T) {
	sid, err := brokerServiceSID("WeDecentSCMBroker")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyBrokerServiceSID(sid); err == nil {
		t.Fatal("interactive test process unexpectedly had the broker service SID")
	}
}

func TestProcessImagePathUsesOpenProcessHandle(t *testing.T) {
	process, _, _ := procGetCurrentProcess.Call()
	path, err := processImagePath(windows.Handle(process))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(path, string(os.PathSeparator)) {
		t.Fatalf("process image path is not absolute: %q", path)
	}
}

func TestTokenIdentityBindsUserLogonAndSession(t *testing.T) {
	base := tokenIdentity{
		UserSID:          "S-1-5-21-111-222-333-1001",
		AuthenticationID: 0x1122334455667788,
		SessionID:        7,
		LogonSID:         "S-1-5-5-123-456",
	}
	if !sameTokenIdentity(base, base) {
		t.Fatal("identical caller token identities did not match")
	}
	cases := []tokenIdentity{
		{UserSID: "S-1-5-21-111-222-333-1002", AuthenticationID: base.AuthenticationID, SessionID: base.SessionID, LogonSID: base.LogonSID},
		{UserSID: base.UserSID, AuthenticationID: base.AuthenticationID + 1, SessionID: base.SessionID, LogonSID: base.LogonSID},
		{UserSID: base.UserSID, AuthenticationID: base.AuthenticationID, SessionID: base.SessionID + 1, LogonSID: base.LogonSID},
		{UserSID: base.UserSID, AuthenticationID: base.AuthenticationID, SessionID: base.SessionID, LogonSID: "S-1-5-5-789-123"},
	}
	for i, other := range cases {
		if sameTokenIdentity(base, other) {
			t.Fatalf("caller token identity mismatch %d was accepted", i)
		}
	}
}

func TestSameClientPIDRejectsZeroAndPIDReuse(t *testing.T) {
	if !sameClientPID(42, 42) {
		t.Fatal("same named-pipe client PID was rejected")
	}
	if sameClientPID(0, 42) || sameClientPID(43, 42) {
		t.Fatal("zero or changed named-pipe client PID was accepted")
	}
}

func TestBrokerClientExecutableRoleRejectsUnapprovedPath(t *testing.T) {
	if _, err := openInstalledProductExecutable(`C:\\Temp\\wd-agent.exe`, "wd-agent.exe"); err == nil {
		t.Fatal("unapproved executable path was accepted")
	}
}

func TestReadTokenIdentityCurrentProcess(t *testing.T) {
	process, _, _ := procGetCurrentProcess.Call()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.Handle(process), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	identity, err := readTokenIdentity(token)
	if err != nil {
		t.Fatal(err)
	}
	if identity.UserSID == "" || identity.AuthenticationID == 0 || identity.LogonSID == "" {
		t.Fatalf("incomplete current-process token identity: %#v", identity)
	}
}

func TestTokenTypeValidation(t *testing.T) {
	if !validTokenType(1, 0, 1) || !validTokenType(2, 2, 2) {
		t.Fatal("valid token types rejected")
	}
	if validTokenType(1, 0, 2) || validTokenType(2, 1, 2) || validTokenType(3, 0, 3) {
		t.Fatal("unexpected token type or impersonation level accepted")
	}
}

func TestEnabledGroupAttributes(t *testing.T) {
	if !enabledGroupAttributes(4) || enabledGroupAttributes(0) || enabledGroupAttributes(16) || enabledGroupAttributes(20) {
		t.Fatal("invalid group membership classification")
	}
}

func TestPrimaryTokenGroupQuery(t *testing.T) {
	process, _, _ := procGetCurrentProcess.Call()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.Handle(process), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if err := requireTokenType(token, 1); err != nil {
		t.Fatal(err)
	}
	if present, err := tokenGroupMembership(token, tokenGroups, "S-1-5-21-111-222-333-999999"); err != nil || present {
		t.Fatalf("unexpected group result: present=%v err=%v", present, err)
	}
	if present, err := tokenHasRestrictedSID(token, "S-1-5-21-111-222-333-999999"); err != nil || present {
		t.Fatalf("unexpected restricted group result: present=%v err=%v", present, err)
	}
}

func TestTokenNativeBufferValidation(t *testing.T) {
	for _, n := range []uint32{0, 9} {
		if validTokenReturnedLength(n, 8) {
			t.Fatal("invalid returned length accepted")
		}
	}
	if _, err := tokenDWORD([]byte{1}); err == nil {
		t.Fatal("truncated DWORD accepted")
	}
	if _, _, _, err := tokenStats(make([]byte, 55)); err == nil {
		t.Fatal("truncated statistics accepted")
	}
	if _, err := parseTokenGroups([]byte{255, 255, 255, 255}); err == nil {
		t.Fatal("oversized group count accepted")
	}
	size := unsafe.Sizeof(sidAndAttributes{})
	data := make([]byte, size+12)
	entry := (*sidAndAttributes)(unsafe.Pointer(&data[0]))
	entry.SID = uintptr(unsafe.Pointer(&data[0])) + size
	entry.Attributes = 0x20
	raw := data[size:]
	raw[0], raw[1], raw[7] = 1, 1, 16
	binary.LittleEndian.PutUint32(raw[8:], 0x3000)
	if got, err := tokenIntegrityRID(data); err != nil || got != 0x3000 {
		t.Fatalf("valid integrity SID rejected: %x %v", got, err)
	}
	raw[0] = 2
	if _, err := tokenIntegrityRID(data); err == nil {
		t.Fatal("invalid revision accepted")
	}
	raw[0], raw[1] = 1, 2
	if _, err := tokenIntegrityRID(data); err == nil {
		t.Fatal("truncated subauthority accepted")
	}
	entry.SID = 1
	if _, _, err := tokenSIDRecord(data); err == nil {
		t.Fatal("out-of-buffer SID accepted")
	}
	if _, _, err := tokenSIDRecord(data[:size-1]); err == nil {
		t.Fatal("truncated SID record accepted")
	}
}

func TestDuplicateLogonSIDRejected(t *testing.T) {
	entries := []parsedTokenGroup{
		{"S-1-5-5-1-2", seGroupLogonID | 4},
		{"S-1-5-5-3-4", seGroupLogonID | 4},
	}
	if _, err := tokenLogonSID(entries); err == nil {
		t.Fatal("ambiguous logon SID accepted")
	}
	if _, err := tokenLogonSID(entries[:1]); err != nil {
		t.Fatal(err)
	}
}
