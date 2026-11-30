//go:build windows

package scmbroker

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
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
)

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
	if handle == uintptr(windows.InvalidHandle) || handle == 0 {
		return fmt.Errorf("create SCM broker pipe: %w", callErr)
	}

	pipe := windows.Handle(handle)
	defer windows.CloseHandle(pipe)
	return runPipeSessions(ctx, pipe)
}

// Retain the first pipe instance across sessions, with at most one client
// being processed. Never release the namespace between ordinary rejections.
func runPipeSessions(ctx context.Context, pipe windows.Handle) error {
	diagnostics := pipeDiagnostics{}
	return runPipeSessionLoop(ctx, func() error {
		return connectPipe(ctx, pipe)
	}, func() error {
		return servePipeWithDiagnostics(ctx, pipe, diagnostics.record)
	}, func() error {
		return disconnectPipe(pipe)
	})
}

func runPipeSessionLoop(ctx context.Context, connect, serve, disconnect func() error) error {
	for ctx.Err() == nil {
		if err := connect(); err != nil {
			// Only our own cancellation result is benign. Never discard a
			// native failure just because cancellation happened concurrently.
			if err == ctx.Err() {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return disconnect()
		}
		if err := serve(); err != nil {
			return err
		}
		if err := waitPipeRetry(ctx); err != nil {
			return nil
		}
	}
	return nil
}

// One fixed-size diagnostic budget per broker instance. No client-derived
// identity, error text, or token material is written to logs.
type pipeDiagnostics struct {
	next time.Time
}

func (d *pipeDiagnostics) record(reason string) {
	now := time.Now()
	if now.Before(d.next) {
		return
	}
	d.next = now.Add(time.Minute)
	log.Printf("SCM broker: %s", reason)
}

const pipeRetryDelay = 100 * time.Millisecond

func waitPipeRetry(ctx context.Context) error {
	timer := time.NewTimer(pipeRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func connectPipe(ctx context.Context, pipe windows.Handle) error {
	return pollPipeConnection(ctx, func() (bool, error) {
		result, _, callErr := procConnectNamedPipe.Call(uintptr(pipe), 0)
		return result != 0, callErr
	}, func() error {
		return disconnectPipe(pipe)
	})
}

func pollPipeConnection(ctx context.Context, connect func() (bool, error), disconnect func() error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ready, err := connect()
		switch {
		case ready:
			// In PIPE_NOWAIT, success can mean listening has begun, not
			// that a client is connected. Require ERROR_PIPE_CONNECTED.
		case errors.Is(err, windows.ERROR_PIPE_CONNECTED):
			return nil
		case errors.Is(err, syscall.Errno(536)): // ERROR_PIPE_LISTENING
		case errors.Is(err, windows.ERROR_NO_DATA), errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED):
			if err := disconnect(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("connect broker pipe: %w", err)
		}
		if err := waitPipeRetry(ctx); err != nil {
			return err
		}
	}
}

func disconnectPipe(pipe windows.Handle) error {
	result, _, err := procDisconnectNamedPipe.Call(uintptr(pipe))
	if result != 0 || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return nil
	}
	return fmt.Errorf("disconnect broker pipe: %w", err)
}

func servePipe(pipe windows.Handle) error {
	return servePipeWithDiagnostics(context.Background(), pipe, func(string) {})
}

func servePipeWithDiagnostics(ctx context.Context, pipe windows.Handle, report func(string)) error {
	return servePipeSessionWithDiagnostics(ctx, func() (uint32, error) {
		var pid uint32
		ok, _, err := procGetNamedPipeClientProcessID.Call(
			uintptr(pipe), uintptr(unsafe.Pointer(&pid)),
		)
		if ok == 0 || pid == 0 {
			return 0, fmt.Errorf("get pipe client process ID: %w", err)
		}
		return pid, nil
	}, func(pid uint32) (bool, error) {
		return authenticateClientContext(ctx, pipe, pid)
	}, func() error {
		return disconnectPipe(pipe)
	}, report)
}

// PID lookup and authentication failures are scoped to the client. Failure
// to reset the server instance is fatal; impersonation cleanup retains its
// process-exit containment. No IPC operation is dispatched on any outcome.
func servePipeSession(clientPID func() (uint32, error), authenticate func(uint32) (bool, error), disconnect func() error) error {
	return servePipeSessionWithDiagnostics(context.Background(), clientPID, authenticate, disconnect, func(string) {})
}

func servePipeSessionWithDiagnostics(ctx context.Context, clientPID func() (uint32, error), authenticate func(uint32) (bool, error), disconnect func() error, report func(string)) (err error) {
	defer func() {
		err = disconnect()
		if err != nil {
			report("unsafe pipe reset")
		}
	}()
	if ctx.Err() != nil {
		return nil
	}
	pid, err := clientPID()
	if err != nil || pid == 0 {
		if errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) || errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			report("client disconnected")
		} else {
			report("client PID unavailable")
		}
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	authorized, err := authenticate(pid)
	if err != nil {
		report("client authentication failed")
	} else if !authorized {
		report("client authorization denied")
	}
	return nil
}

func authenticateClient(pipe windows.Handle, pid uint32) (bool, error) {
	return authenticateClientContext(context.Background(), pipe, pid)
}

// Cancellation is cooperative at safe boundaries only. Native trust-provider
// and filesystem calls may block; never abandon an impersonating OS thread.
func authenticateClientContext(ctx context.Context, pipe windows.Handle, pid uint32) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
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
			if err := ctx.Err(); err != nil {
				return false, err
			}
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

			elevation, err := queryTokenDWORD(clientToken, tokenElevation)
			if err != nil {
				return false, err
			}
			if elevation != 1 {
				return false, nil
			}
			if err := validateAdministratorHighIntegrityToken(clientToken, 2); err != nil {
				return false, err
			}

			// Bind the impersonation token to the kernel-reported client process
			// and the protected, installed executable role.
			if err := ctx.Err(); err != nil {
				return false, err
			}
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
			if err := ctx.Err(); err != nil {
				return false, err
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
			if err := ctx.Err(); err != nil {
				return false, err
			}
			publisherSHA256, err := verifyAuthenticodePublisherHandle(imagePath, imageFile.handle)
			if err != nil {
				return false, fmt.Errorf("pipe client executable failed Authenticode verification: %w", err)
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			policy, err := loadPublisherPolicy()
			if err != nil {
				return false, fmt.Errorf("load protected publisher policy: %w", err)
			}
			if publisherSHA256 != policy.PublisherSHA256 {
				return false, errors.New("pipe client signer is not the provisioned WeDecent publisher")
			}

			if err := ctx.Err(); err != nil {
				return false, err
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

// TOKEN_STATISTICS has a fixed 56-byte Windows ABI (LUID fields are two DWORDs).
func tokenStats(data []byte) (uint64, uint32, uint32, error) {
	if len(data) != 56 {
		return 0, 0, 0, errors.New("invalid token statistics length")
	}
	return binary.LittleEndian.Uint64(data[8:16]), binary.LittleEndian.Uint32(data[24:28]), binary.LittleEndian.Uint32(data[28:32]), nil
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

type parsedTokenGroup struct {
	sid        string
	attributes uint32
}

// Resolve the native pointer only as an offset into the retained Go buffer.
// Never dereference a pointer supplied by the token record directly.
func tokenSIDBytes(data []byte, pointer, minimum uintptr) ([]byte, error) {
	if len(data) < 8 {
		return nil, errors.New("truncated SID buffer")
	}
	base := uintptr(unsafe.Pointer(&data[0]))
	if pointer < base || pointer-base < minimum || pointer-base > uintptr(len(data))-8 || pointer%4 != 0 {
		return nil, errors.New("SID pointer outside aligned token payload")
	}
	raw := data[pointer-base:]
	if raw[0] != 1 || raw[1] > 15 || len(raw) < 8+4*int(raw[1]) {
		return nil, errors.New("malformed token SID")
	}
	return raw[:8+4*int(raw[1])], nil
}

func tokenSIDString(raw []byte) string {
	authority := uint64(0)
	for _, value := range raw[2:8] {
		authority = authority<<8 | uint64(value)
	}
	sid := fmt.Sprintf("S-1-%d", authority)
	for i := 8; i < len(raw); i += 4 {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(raw[i:i+4]))
	}
	return sid
}

func tokenSIDRecord(data []byte) ([]byte, uint32, error) {
	size := unsafe.Sizeof(sidAndAttributes{})
	if uintptr(len(data)) < size || uintptr(unsafe.Pointer(&data[0]))%unsafe.Alignof(sidAndAttributes{}) != 0 {
		return nil, 0, errors.New("truncated or unaligned SID record")
	}
	entry := (*sidAndAttributes)(unsafe.Pointer(&data[0]))
	raw, err := tokenSIDBytes(data, entry.SID, size)
	return raw, entry.Attributes, err
}

func parseTokenGroups(groups []byte) ([]parsedTokenGroup, error) {
	if len(groups) < 4 {
		return nil, errors.New("truncated token group list")
	}
	count := binary.LittleEndian.Uint32(groups[:4])
	if count == 0 {
		return nil, nil
	}
	var header struct {
		Count uint32
		First sidAndAttributes
	}
	offset := unsafe.Offsetof(header.First)
	entrySize := unsafe.Sizeof(sidAndAttributes{})
	if uintptr(len(groups)) < offset || uintptr(unsafe.Pointer(&groups[0]))%unsafe.Alignof(sidAndAttributes{}) != 0 || uint64(count)*uint64(entrySize) > uint64(len(groups))-uint64(offset) {
		return nil, errors.New("invalid token group layout")
	}
	entriesEnd := offset + uintptr(count)*entrySize
	seen := make(map[string]bool)
	parsed := make([]parsedTokenGroup, 0, count)
	for i := uint32(0); i < count; i++ {
		entry := (*sidAndAttributes)(unsafe.Pointer(&groups[offset+uintptr(i)*entrySize]))
		raw, err := tokenSIDBytes(groups, entry.SID, entriesEnd)
		if err != nil {
			return nil, err
		}
		value := tokenSIDString(raw)
		if seen[value] {
			return nil, errors.New("duplicate token group SID")
		}
		seen[value] = true
		parsed = append(parsed, parsedTokenGroup{value, entry.Attributes})
	}
	return parsed, nil
}

func inspectTokenGroups(groups []byte, class uint32, expectedSID string) (bool, error) {
	if (class != tokenGroups && class != tokenRestrictedSids) || expectedSID == "" {
		return false, errors.New("invalid token group query")
	}
	parsed, err := parseTokenGroups(groups)
	if err != nil {
		return false, err
	}
	for _, entry := range parsed {
		if entry.sid == expectedSID {
			if class == tokenGroups && !enabledGroupAttributes(entry.attributes) {
				return false, errors.New("expected token group is disabled or deny-only")
			}
			return true, nil
		}
	}
	return false, nil
}

func tokenLogonSID(groups []parsedTokenGroup) (string, error) {
	found := ""
	for _, entry := range groups {
		if entry.attributes&seGroupLogonID != seGroupLogonID {
			continue
		}
		if found != "" || !enabledGroupAttributes(entry.attributes) || !strings.HasPrefix(entry.sid, "S-1-5-5-") || strings.Count(entry.sid, "-") != 5 {
			return "", errors.New("invalid or ambiguous logon SID")
		}
		found = entry.sid
	}
	if found == "" {
		return "", errors.New("missing logon SID")
	}
	return found, nil
}

func tokenIntegrityRID(data []byte) (uint32, error) {
	raw, attributes, err := tokenSIDRecord(data)
	if err != nil {
		return 0, err
	}
	if len(raw) != 12 || raw[1] != 1 || tokenSIDString(raw[:8]) != "S-1-16" || attributes&0x20 == 0 {
		return 0, errors.New("invalid mandatory integrity SID")
	}
	return binary.LittleEndian.Uint32(raw[8:]), nil
}

func tokenDWORD(data []byte) (uint32, error) {
	if len(data) != 4 {
		return 0, errors.New("invalid token DWORD length")
	}
	return binary.LittleEndian.Uint32(data), nil
}

func queryTokenDWORD(token windows.Token, class uint32) (uint32, error) {
	data, err := tokenInformation(token, class)
	if err != nil {
		return 0, err
	}
	return tokenDWORD(data)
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

func validTokenReturnedLength(needed uint32, capacity int) bool {
	return needed > 0 && uint64(needed) <= uint64(capacity)
}

func tokenInformation(token windows.Token, class uint32) ([]byte, error) {
	var needed uint32
	result, _, callErr := procGetTokenInformation.Call(
		uintptr(token), uintptr(class), 0, 0, uintptr(unsafe.Pointer(&needed)),
	)
	if result != 0 || !errors.Is(callErr, syscall.Errno(122)) || needed == 0 || needed > 1<<20 {
		return nil, fmt.Errorf("invalid token information size response: %v", callErr)
	}
	// Heap-backed storage retains the native pointer targets until parsing ends.
	buffer := make([]byte, needed)
	returned := uint32(0)
	result, _, callErr = procGetTokenInformation.Call(
		uintptr(token), uintptr(class), uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)), uintptr(unsafe.Pointer(&returned)),
	)
	runtime.KeepAlive(buffer)
	if result != 1 || !validTokenReturnedLength(returned, len(buffer)) {
		return nil, fmt.Errorf("invalid token information response: %v", callErr)
	}
	return buffer[:returned], nil
}

func readTokenIdentity(token windows.Token) (tokenIdentity, error) {
	var identity tokenIdentity
	user, err := tokenInformation(token, tokenUser)
	if err != nil {
		return identity, err
	}
	raw, _, err := tokenSIDRecord(user)
	if err != nil {
		return identity, err
	}
	identity.UserSID = tokenSIDString(raw)
	stats, err := tokenInformation(token, tokenStatistics)
	if err != nil {
		return tokenIdentity{}, err
	}
	identity.AuthenticationID, _, _, err = tokenStats(stats)
	if err != nil {
		return tokenIdentity{}, err
	}
	identity.SessionID, err = queryTokenDWORD(token, tokenSessionID)
	if err != nil {
		return tokenIdentity{}, err
	}
	groups, err := tokenInformation(token, tokenGroups)
	if err != nil {
		return tokenIdentity{}, err
	}
	parsed, err := parseTokenGroups(groups)
	if err != nil {
		return tokenIdentity{}, err
	}
	identity.LogonSID, err = tokenLogonSID(parsed)
	if err != nil {
		return tokenIdentity{}, err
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
	parsedRestricted, err := parseTokenGroups(restrictedGroups)
	if err != nil || len(parsedRestricted) != 0 {
		return errors.New("restricted or malformed client token")
	}

	elevationType, err := queryTokenDWORD(token, tokenElevationType)
	if err != nil {
		return err
	}
	if elevationType != 2 {
		return errors.New("client token is not fully elevated")
	}
	appContainer, err := queryTokenDWORD(token, tokenIsAppContainer)
	if err != nil {
		return err
	}
	if appContainer != 0 {
		return errors.New("AppContainer clients are not authorized")
	}
	integrity, err := tokenInformation(token, tokenIntegrityLevel)
	if err != nil {
		return err
	}
	rid, err := tokenIntegrityRID(integrity)
	if err != nil {
		return err
	}
	if rid < 0x3000 {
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
	user, err := tokenInformation(token, tokenUser)
	if err != nil {
		return err
	}
	raw, _, err := tokenSIDRecord(user)
	if err != nil {
		return err
	}
	if tokenSIDString(raw) != serviceSID {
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
	_, actual, level, err := tokenStats(data)
	if err != nil {
		return err
	}
	if !validTokenType(actual, level, expected) {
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
