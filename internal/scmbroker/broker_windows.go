//go:build windows

package scmbroker

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipePath                = `\\.\pipe\WeDecent.SCM.v1`
	pipeAccessDuplex        = 0x00000003
	fileFlagFirstPipe       = 0x00080000
	pipeTypeByte            = 0
	pipeReadModeByte        = 0
	pipeNowait              = 1 // PIPE_NOWAIT; used with bounded cancellation polling.
	pipeRejectRemoteClients = 0x00000008
	tokenElevation          = 20
	tokenElevationType      = 18
	tokenIntegrityLevel     = 25
	tokenIsAppContainer     = 29
	tokenUser               = 1
	tokenGroups             = 2
	tokenStatistics         = 10
	tokenRestrictedSids     = 11
	tokenSessionID          = 12
	seGroupLogonID          = 0xC0000000
)

var (
	kernel32                        = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProcess           = kernel32.NewProc("GetCurrentProcess")
	procCreateNamedPipe             = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe            = kernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe         = kernel32.NewProc("DisconnectNamedPipe")
	procGetNamedPipeClientProcessID = kernel32.NewProc("GetNamedPipeClientProcessId")
	advapi32                        = syscall.NewLazyDLL("advapi32.dll")
	procImpersonateNamedPipeClient  = advapi32.NewProc("ImpersonateNamedPipeClient")
	procRevertToSelf                = advapi32.NewProc("RevertToSelf")
	procOpenThreadToken             = advapi32.NewProc("OpenThreadToken")
	procGetTokenInformation         = advapi32.NewProc("GetTokenInformation")
	procOpenProcessToken            = advapi32.NewProc("OpenProcessToken")
	procIsTokenRestricted           = advapi32.NewProc("IsTokenRestricted")
	procEqualSid                    = advapi32.NewProc("EqualSid")
	procGetSidSubAuthorityCount     = advapi32.NewProc("GetSidSubAuthorityCount")
	procGetSidSubAuthority          = advapi32.NewProc("GetSidSubAuthority")
)

type tokenElevationInfo struct {
	TokenIsElevated uint32
}

// Run owns the broker pipe. It deliberately dispatches no requests until
// publisher and complete token authorization have been independently reviewed.
func Run() error {
	return RunContext(context.Background())
}

// RunContext serves only the authenticated, read-only broker foundation.
// Cancellation stops accepting new connections; no request dispatch is enabled.
func RunContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("SCM broker: nil context")
	}
	if ctx.Err() != nil {
		return nil
	}
	serviceSID, err := brokerServiceSID("WeDecentSCMBroker")
	if err != nil {
		return err
	}
	if err := verifyBrokerServiceSID(serviceSID); err != nil {
		return err
	}
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + serviceSID + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("construct broker pipe DACL: %w", err)
	}
	security := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	name, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return fmt.Errorf("encode broker pipe path: %w", err)
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		handle, _, callErr := procCreateNamedPipe.Call(
			uintptr(unsafe.Pointer(name)),
			pipeAccessDuplex|fileFlagFirstPipe,
			pipeTypeByte|pipeReadModeByte|pipeNowait|pipeRejectRemoteClients,
			1,
			MaxResponseBytes,
			MaxRequestBytes,
			0,
			uintptr(unsafe.Pointer(security)),
		)
		if handle == uintptr(windows.InvalidHandle) {
			return fmt.Errorf("create SCM broker pipe: %w", callErr)
		}

		pipe := windows.Handle(handle)
		err := connectPipe(ctx, pipe)
		if err == nil && ctx.Err() == nil {
			err = servePipe(pipe)
		}
		_ = windows.CloseHandle(pipe)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func connectPipe(ctx context.Context, pipe windows.Handle) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		connected, _, callErr := procConnectNamedPipe.Call(uintptr(pipe), 0)
		if connected != 0 || errors.Is(callErr, windows.ERROR_PIPE_CONNECTED) {
			return nil
		}
		if !errors.Is(callErr, syscall.Errno(535)) { // ERROR_PIPE_LISTENING
			return fmt.Errorf("connect broker pipe: %w", callErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func servePipe(pipe windows.Handle) error {

	var pid uint32
	ok, _, callErr := procGetNamedPipeClientProcessID.Call(
		uintptr(pipe),
		uintptr(unsafe.Pointer(&pid)),
	)
	if ok == 0 || pid == 0 {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(pipe))
		return fmt.Errorf("get pipe client process ID: %w", callErr)
	}

	authorized, err := authenticateClient(pipe, pid)
	if err != nil || !authorized {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(pipe))
		// Fail closed without letting an unauthorized connection stop the service.
		return nil
	}

	_, _, _ = procDisconnectNamedPipe.Call(uintptr(pipe))
	// No IPC operation is dispatched in this foundation.
	return nil
}

func authenticateClient(pipe windows.Handle, pid uint32) (bool, error) {
	return withImpersonation(
		requireUnimpersonatedThread,
		func() error {
			result, _, callErr := procImpersonateNamedPipeClient.Call(uintptr(pipe))
			if result == 0 {
				return fmt.Errorf("impersonate pipe client: %w", callErr)
			}
			return nil
		},
		func() error {
			result, _, callErr := procRevertToSelf.Call()
			if result == 0 {
				return fmt.Errorf("revert impersonation: %w", callErr)
			}
			return nil
		},
		func() (bool, error) {
			var clientToken windows.Token
			thread, threadErr := windows.GetCurrentThread()
			if threadErr != nil {
				return false, fmt.Errorf("get impersonating thread: %w", threadErr)
			}
			result, _, callErr := procOpenThreadToken.Call(
				uintptr(thread),
				uintptr(windows.TOKEN_QUERY),
				1,
				uintptr(unsafe.Pointer(&clientToken)),
			)
			if result == 0 {
				return false, fmt.Errorf("open impersonation token: %w", callErr)
			}
			defer clientToken.Close()

			var elevation tokenElevationInfo
			var returned uint32
			result, _, callErr = procGetTokenInformation.Call(
				uintptr(clientToken),
				tokenElevation,
				uintptr(unsafe.Pointer(&elevation)),
				unsafe.Sizeof(elevation),
				uintptr(unsafe.Pointer(&returned)),
			)
			if result == 0 {
				return false, fmt.Errorf("query token elevation: %w", callErr)
			}
			if elevation.TokenIsElevated != 1 {
				return false, nil
			}
			if err := validateAdministratorHighIntegrityToken(clientToken, 2); err != nil {
				return false, err
			}

			// Bind the impersonation token to the kernel-reported client process
			// and the protected, installed executable role.
			process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
			if err != nil {
				return false, fmt.Errorf("open pipe client process: %w", err)
			}
			defer windows.CloseHandle(process)

			var processToken windows.Token
			if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &processToken); err != nil {
				return false, fmt.Errorf("open client process token: %w", err)
			}
			defer processToken.Close()

			// Re-query the PID as a consistency check, not proof against PID reuse.
			var confirmedPID uint32
			result, _, callErr = procGetNamedPipeClientProcessID.Call(
				uintptr(pipe), uintptr(unsafe.Pointer(&confirmedPID)),
			)
			if result == 0 || !sameClientPID(confirmedPID, pid) {
				return false, errors.New("named-pipe client process identity changed during authentication")
			}
			if err := requireTokenType(clientToken, 2); err != nil {
				return false, err
			}
			if err := requireTokenType(processToken, 1); err != nil {
				return false, err
			}
			clientIdentity, err := readTokenIdentity(clientToken)
			if err != nil {
				return false, fmt.Errorf("read impersonation token identity: %w", err)
			}
			processIdentity, err := readTokenIdentity(processToken)
			if err != nil {
				return false, fmt.Errorf("read client process token identity: %w", err)
			}
			if clientIdentity.SessionID == 0 || clientIdentity.AuthenticationID == 0 || !sameTokenIdentity(clientIdentity, processIdentity) {
				return false, errors.New("pipe token user, logon session, or Windows session does not match client process token")
			}
			if err := validateAdministratorHighIntegrityToken(processToken, 1); err != nil {
				return false, fmt.Errorf("client process token is not an eligible elevated administrator token: %w", err)
			}
			imagePath, err := processImagePath(process)
			if err != nil {
				return false, err
			}
			imageFile, err := openInstalledProductExecutable(imagePath, "wd-agent.exe")
			if err != nil {
				return false, err
			}
			defer imageFile.Close()
			publisherSHA256, err := verifyAuthenticodePublisherHandle(imagePath, imageFile.handle)
			if err != nil {
				return false, fmt.Errorf("pipe client executable failed Authenticode verification: %w", err)
			}
			policy, err := loadPublisherPolicy()
			if err != nil {
				return false, fmt.Errorf("load protected publisher policy: %w", err)
			}
			if publisherSHA256 != policy.PublisherSHA256 {
				return false, errors.New("pipe client signer is not the provisioned WeDecent publisher")
			}

			if err := requireLiveProcess(process); err != nil {
				return false, err
			}
			// The verified file is not proof of the mapped process image.
			// The current policy authenticates only the executable publisher.
			// Additional IPC-specific authorization remains intentionally denied.
			return false, nil
		},
	)
}

func sameClientPID(actual, expected uint32) bool {
	return actual != 0 && actual == expected
}

type tokenIdentity struct {
	UserSID          string
	AuthenticationID uint64
	SessionID        uint32
	LogonSID         string
}

func sameTokenIdentity(a, b tokenIdentity) bool {
	return a == b
}

type tokenStatisticsInfo struct {
	TokenID          uint64
	AuthenticationID uint64
	ExpirationTime   int64
	TokenType        uint32
	Impersonation    uint32
	DynamicCharged   uint32
	DynamicAvailable uint32
	GroupCount       uint32
	PrivilegeCount   uint32
	ModifiedID       uint64
}

type sidAndAttributes struct {
	SID        uintptr
	Attributes uint32
}

// tokenGroupMembership reads TOKEN_GROUPS for either primary or impersonation
// tokens. Restricted SID entries are a separate access-check list, not enabled
// ordinary groups. Their attributes are not used to establish enabled membership.
func tokenGroupMembership(token windows.Token, class uint32, expectedSID string) (bool, error) {
	groups, err := tokenInformation(token, class)
	if err != nil {
		return false, err
	}
	return inspectTokenGroups(groups, class, expectedSID)
}

func inspectTokenGroups(groups []byte, class uint32, expectedSID string) (bool, error) {
	if (class != tokenGroups && class != tokenRestrictedSids) || expectedSID == "" || len(groups) < 4 {
		return false, errors.New("invalid token group query or truncated group list")
	}
	count := *(*uint32)(unsafe.Pointer(&groups[0]))
	if count == 0 {
		return false, nil
	}
	var header struct {
		Count uint32
		First sidAndAttributes
	}
	offset := unsafe.Offsetof(header.First)
	entrySize := unsafe.Sizeof(sidAndAttributes{})
	if uintptr(len(groups)) < offset || uint64(count)*uint64(entrySize) > uint64(len(groups))-uint64(offset) {
		return false, errors.New("token group count exceeds returned buffer")
	}
	base := uintptr(unsafe.Pointer(&groups[0]))
	entriesEnd := offset + uintptr(count)*entrySize
	found := false
	for i := uint32(0); i < count; i++ {
		entry := (*sidAndAttributes)(unsafe.Pointer(&groups[offset+uintptr(i)*entrySize]))
		if entry.SID < base || entry.SID-base < entriesEnd || entry.SID-base > uintptr(len(groups))-8 {
			return false, errors.New("token group SID is outside returned buffer")
		}
		sidOffset := entry.SID - base
		sidBytes := groups[sidOffset:]
		if sidBytes[0] != 1 || sidBytes[1] > 15 || len(sidBytes) < 8+4*int(sidBytes[1]) {
			return false, errors.New("malformed token group SID")
		}
		value := (*windows.SID)(unsafe.Pointer(&sidBytes[0])).String()
		if value == "" {
			return false, errors.New("unreadable token group SID")
		}
		if value != expectedSID {
			continue
		}
		if found {
			return false, errors.New("duplicate expected token group SID")
		}
		if class == tokenGroups && !enabledGroupAttributes(entry.Attributes) {
			return false, errors.New("expected token group is disabled or deny-only")
		}
		found = true
	}
	return found, nil
}

func enabledGroupAttributes(attributes uint32) bool {
	return attributes&0x4 != 0 && attributes&0x10 == 0 // SE_GROUP_ENABLED / SE_GROUP_USE_FOR_DENY_ONLY
}

func tokenHasRestrictedSID(token windows.Token, expectedSID string) (bool, error) {
	return tokenGroupMembership(token, tokenRestrictedSids, expectedSID)
}

// OpenAsSelf queries the thread token using the broker process security context.
// Only ERROR_NO_TOKEN establishes that the current thread is not impersonating.
func requireUnimpersonatedThread() error {
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return err
	}
	var token windows.Token
	ok, _, callErr := procOpenThreadToken.Call(uintptr(thread), uintptr(windows.TOKEN_QUERY), 1, uintptr(unsafe.Pointer(&token)))
	if ok != 0 {
		_ = token.Close()
		return errors.New("unexpected thread impersonation token")
	}
	if errors.Is(callErr, syscall.Errno(1008)) { // ERROR_NO_TOKEN
		return nil
	}
	return fmt.Errorf("query thread security context: %w", callErr)
}

func tokenInformation(token windows.Token, class uint32) ([]byte, error) {
	var needed uint32
	result, _, callErr := procGetTokenInformation.Call(
		uintptr(token), uintptr(class), 0, 0, uintptr(unsafe.Pointer(&needed)),
	)
	if result != 0 || needed == 0 || needed > 1<<20 {
		if result != 0 {
			return nil, errors.New("unexpected empty token information")
		}
		return nil, fmt.Errorf("query token information size: %w", callErr)
	}
	buffer := make([]byte, needed)
	result, _, callErr = procGetTokenInformation.Call(
		uintptr(token), uintptr(class), uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)), uintptr(unsafe.Pointer(&needed)),
	)
	if result == 0 || needed > uint32(len(buffer)) {
		return nil, fmt.Errorf("read token information: %w", callErr)
	}
	return buffer[:needed], nil
}

func readTokenIdentity(token windows.Token) (tokenIdentity, error) {
	var identity tokenIdentity
	user, err := tokenInformation(token, tokenUser)
	if err != nil {
		return identity, err
	}
	if len(user) < int(unsafe.Sizeof(sidAndAttributes{})) {
		return identity, errors.New("token user record is truncated")
	}
	userRecord := (*sidAndAttributes)(unsafe.Pointer(&user[0]))
	if userRecord.SID == 0 {
		return identity, errors.New("token user SID is missing")
	}
	identity.UserSID = (*windows.SID)(unsafe.Pointer(userRecord.SID)).String()
	if identity.UserSID == "" {
		return tokenIdentity{}, errors.New("format token user SID failed")
	}

	stats, err := tokenInformation(token, tokenStatistics)
	if err != nil {
		return tokenIdentity{}, err
	}
	if len(stats) < int(unsafe.Sizeof(tokenStatisticsInfo{})) {
		return tokenIdentity{}, errors.New("token statistics are truncated")
	}
	identity.AuthenticationID = (*tokenStatisticsInfo)(unsafe.Pointer(&stats[0])).AuthenticationID

	session, err := tokenInformation(token, tokenSessionID)
	if err != nil {
		return tokenIdentity{}, err
	}
	if len(session) < 4 {
		return tokenIdentity{}, errors.New("token session ID is truncated")
	}
	identity.SessionID = *(*uint32)(unsafe.Pointer(&session[0]))

	groups, err := tokenInformation(token, tokenGroups)
	if err != nil {
		return tokenIdentity{}, err
	}
	if len(groups) < 4 {
		return tokenIdentity{}, errors.New("token groups are truncated")
	}
	count := *(*uint32)(unsafe.Pointer(&groups[0]))
	var groupsHeader struct {
		Count uint32
		First sidAndAttributes
	}
	offset := unsafe.Offsetof(groupsHeader.First)
	entrySize := unsafe.Sizeof(sidAndAttributes{})
	if uintptr(len(groups)) < offset || uint64(count)*uint64(entrySize) > uint64(len(groups))-uint64(offset) {
		return tokenIdentity{}, errors.New("token group count exceeds returned buffer")
	}
	for i := uint32(0); i < count; i++ {
		entry := (*sidAndAttributes)(unsafe.Pointer(&groups[offset+uintptr(i)*entrySize]))
		if entry.SID != 0 && entry.Attributes&seGroupLogonID == seGroupLogonID {
			identity.LogonSID = (*windows.SID)(unsafe.Pointer(entry.SID)).String()
			if identity.LogonSID == "" {
				return tokenIdentity{}, errors.New("format token logon SID failed")
			}
			break
		}
	}
	if identity.LogonSID == "" {
		return tokenIdentity{}, errors.New("token has no logon SID")
	}
	return identity, nil
}

// protectedExecutable retains the image and every protected ancestor handle
// until publisher verification has completed.
type protectedExecutable struct {
	handle    windows.Handle
	ancestors []windows.Handle
}

func (p *protectedExecutable) Close() error {
	if p == nil {
		return nil
	}
	var firstErr error
	if p.handle != 0 && p.handle != windows.InvalidHandle {
		if err := windows.CloseHandle(p.handle); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, handle := range p.ancestors {
		if err := windows.CloseHandle(handle); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func openInstalledProductExecutable(imagePath, executableName string) (*protectedExecutable, error) {
	programFiles, err := programFilesPath()
	if err != nil {
		return nil, err
	}
	if filepath.Base(executableName) != executableName || (executableName != "wd-agent.exe" && executableName != "wd-scm-broker.exe") {
		return nil, errors.New("unapproved WeDecent executable role")
	}
	expected := filepath.Join(programFiles, "WeDecent", executableName)
	actual, err := filepath.Abs(imagePath)
	if err != nil {
		return nil, fmt.Errorf("canonicalize pipe client image path: %w", err)
	}
	if !strings.EqualFold(filepath.Clean(actual), filepath.Clean(expected)) {
		return nil, errors.New("image is not the approved installed WeDecent executable role")
	}
	protected := &protectedExecutable{}
	cleanup := func(cause error) (*protectedExecutable, error) {
		_ = protected.Close()
		return nil, cause
	}
	volumeRoot := filepath.VolumeName(programFiles) + string(filepath.Separator)
	for _, ancestor := range []string{volumeRoot, programFiles, filepath.Join(programFiles, "WeDecent")} {
		name, err := windows.UTF16PtrFromString(ancestor)
		if err != nil {
			return cleanup(err)
		}
		flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS)
		handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
		if err != nil {
			return cleanup(fmt.Errorf("open protected client image ancestor: %w", err))
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
			_ = windows.CloseHandle(handle)
			return cleanup(fmt.Errorf("inspect protected client image ancestor: %w", err))
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = windows.CloseHandle(handle)
			return cleanup(errors.New("client image ancestor is a reparse point or not a directory"))
		}
		if err := verifyProtectedExecutablePathACL(handle); err != nil {
			_ = windows.CloseHandle(handle)
			return cleanup(fmt.Errorf("client image ancestor ACL: %w", err))
		}
		protected.ancestors = append(protected.ancestors, handle)
	}
	name, err := windows.UTF16PtrFromString(expected)
	if err != nil {
		return cleanup(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return cleanup(fmt.Errorf("open installed WeDecent executable without replacement sharing: %w", err))
	}
	protected.handle = handle
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return cleanup(fmt.Errorf("inspect installed WeDecent executable: %w", err))
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return cleanup(errors.New("installed WeDecent executable is not a regular non-reparse file"))
	}
	if err := verifyProtectedExecutablePathACL(handle); err != nil {
		return cleanup(fmt.Errorf("installed executable ACL: %w", err))
	}
	return protected, nil
}

// sameTokenUserSID compares the SID pointers in TOKEN_USER records.
func sameTokenUserSID(a, b *byte) bool {
	type sidAndAttributes struct {
		SID        uintptr
		Attributes uint32
	}
	x := (*sidAndAttributes)(unsafe.Pointer(a))
	y := (*sidAndAttributes)(unsafe.Pointer(b))
	if x.SID == 0 || y.SID == 0 {
		return false
	}
	result, _, _ := procEqualSid.Call(x.SID, y.SID)
	return result != 0
}

// validateAdministratorHighIntegrityToken checks the specified client token.
// Ordinary membership and restricting SID membership are evaluated separately.
func validateAdministratorHighIntegrityToken(token windows.Token, expectedType uint32) error {
	if err := requireTokenType(token, expectedType); err != nil {
		return err
	}
	const adminSID = "S-1-5-32-544"
	member, err := tokenGroupMembership(token, tokenGroups, adminSID)
	if err != nil {
		return err
	}
	if !member {
		return errors.New("client token is not an enabled administrator")
	}
	// Reject restricted client tokens rather than infer full administrator
	// authority from their ordinary groups.
	restrictedGroups, err := tokenInformation(token, tokenRestrictedSids)
	if err != nil {
		return err
	}
	if len(restrictedGroups) < 4 || *(*uint32)(unsafe.Pointer(&restrictedGroups[0])) != 0 {
		return errors.New("restricted or malformed client token")
	}

	var elevationType uint32
	var returned uint32
	result, _, callErr = procGetTokenInformation.Call(
		uintptr(token),
		tokenElevationType,
		uintptr(unsafe.Pointer(&elevationType)),
		unsafe.Sizeof(elevationType),
		uintptr(unsafe.Pointer(&returned)),
	)
	if result == 0 {
		return fmt.Errorf("query token elevation type: %w", callErr)
	}
	if elevationType != 2 { // TokenElevationTypeFull
		return errors.New("client token is not fully elevated")
	}

	var appContainer uint32
	result, _, callErr = procGetTokenInformation.Call(
		uintptr(token),
		tokenIsAppContainer,
		uintptr(unsafe.Pointer(&appContainer)),
		unsafe.Sizeof(appContainer),
		uintptr(unsafe.Pointer(&returned)),
	)
	if result == 0 {
		return fmt.Errorf("query AppContainer token state: %w", callErr)
	}
	if appContainer != 0 {
		return errors.New("AppContainer clients are not authorized")
	}

	var integrity [256]byte
	result, _, callErr = procGetTokenInformation.Call(
		uintptr(token),
		tokenIntegrityLevel,
		uintptr(unsafe.Pointer(&integrity[0])),
		uintptr(len(integrity)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if result == 0 {
		return fmt.Errorf("query token integrity level: %w", callErr)
	}
	type sidAndAttributes struct {
		SID        uintptr
		Attributes uint32
	}
	label := (*sidAndAttributes)(unsafe.Pointer(&integrity[0]))
	if label.SID == 0 {
		return errors.New("client token has no integrity SID")
	}
	count, _, _ := procGetSidSubAuthorityCount.Call(label.SID)
	if count == 0 || *(*byte)(unsafe.Pointer(count)) == 0 {
		return errors.New("client token integrity SID is malformed")
	}
	rid, _, _ := procGetSidSubAuthority.Call(label.SID, uintptr(*(*byte)(unsafe.Pointer(count))-1))
	if rid == 0 || *(*uint32)(unsafe.Pointer(rid)) < 0x3000 { // SECURITY_MANDATORY_HIGH_RID
		return errors.New("client token integrity is below High")
	}
	return nil
}

// brokerServiceSID derives the Windows service SID for the fixed broker service
// name. Installation must enable SERVICE_SID_TYPE_RESTRICTED so the service token
// carries this SID in its restricted SID list.
func brokerServiceSID(serviceName string) (string, error) {
	if serviceName != "WeDecentSCMBroker" {
		return "", errors.New("SCM broker: unexpected service name")
	}
	units := utf16.Encode([]rune(strings.ToUpper(serviceName)))
	input := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(input[i*2:], unit)
	}
	digest := sha1.Sum(input)
	var sid strings.Builder
	sid.WriteString("S-1-5-80")
	for i := 0; i < 5; i++ {
		value := binary.LittleEndian.Uint32(digest[i*4 : i*4+4])
		fmt.Fprintf(&sid, "-%d", value)
	}
	return sid.String(), nil
}

// verifyBrokerServiceSID refuses to start the privileged broker outside its
// dedicated service identity. SCM configuration alone is not sufficient.
func verifyBrokerServiceSID(serviceSID string) error {
	// Validate startup on a known clean OS thread before inspecting the process token.
	runtime.LockOSThread()
	requireCleanThreadOrExit(requireUnimpersonatedThread)
	runtime.UnlockOSThread()
	expected, err := brokerServiceSID("WeDecentSCMBroker")
	if err != nil || expected != serviceSID {
		return errors.New("unexpected broker service SID")
	}
	process, _, _ := procGetCurrentProcess.Call()
	var token windows.Token
	ok, _, callErr := procOpenProcessToken.Call(process, uintptr(windows.TOKEN_QUERY), uintptr(unsafe.Pointer(&token)))
	if ok == 0 {
		return fmt.Errorf("open broker process token: %w", callErr)
	}
	defer token.Close()
	if err := requireTokenType(token, 1); err != nil {
		return err
	}
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	if user.User.Sid == nil || user.User.Sid.String() != serviceSID {
		return errors.New("broker token user is not the dedicated virtual account")
	}
	member, err := tokenGroupMembership(token, tokenGroups, serviceSID)
	if err != nil {
		return err
	}
	if !member {
		return errors.New("SCM broker must run with its enabled dedicated service SID")
	}
	restricted, _, callErr := procIsTokenRestricted.Call(uintptr(token))
	if restricted == 0 {
		return fmt.Errorf("SCM broker token is not restricted by the service SID policy: %w", callErr)
	}
	present, err := tokenHasRestrictedSID(token, serviceSID)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("SCM broker restricted SID list does not contain its dedicated service SID")
	}
	return nil
}

func requireTokenType(token windows.Token, expected uint32) error {
	data, err := tokenInformation(token, tokenStatistics)
	if err != nil {
		return err
	}
	if len(data) < int(unsafe.Sizeof(tokenStatisticsInfo{})) {
		return errors.New("token statistics are truncated")
	}
	stats := (*tokenStatisticsInfo)(unsafe.Pointer(&data[0]))
	if !validTokenType(stats.TokenType, stats.Impersonation, expected) {
		return errors.New("unsupported token type or impersonation level")
	}
	return nil
}

func requireLiveProcess(process windows.Handle) error {
	status, err := windows.WaitForSingleObject(process, 0)
	if err != nil || status != 258 { // WAIT_TIMEOUT means the process is still running.
		return errors.New("client process terminated or its lifetime is unverifiable")
	}
	return nil
}

func validTokenType(actual, level, expected uint32) bool {
	return (expected == 1 || expected == 2) && actual == expected && (expected != 2 || level == 2)
}
