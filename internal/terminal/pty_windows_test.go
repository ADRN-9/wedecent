//go:build windows

package terminal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"wedecent.com/wedecent/internal/identity"
	"wedecent.com/wedecent/internal/testutil"
	"wedecent.com/wedecent/internal/trust"
)

type terminalTestGenericMapping struct {
	GenericRead    uint32
	GenericWrite   uint32
	GenericExecute uint32
	GenericAll     uint32
}

var (
	terminalTestFileMapping = terminalTestGenericMapping{
		GenericRead:    windows.FILE_GENERIC_READ,
		GenericWrite:   windows.FILE_GENERIC_WRITE,
		GenericExecute: windows.FILE_GENERIC_EXECUTE,
		GenericAll:     0x001F01FF,
	}
	terminalTestProcessMapping = terminalTestGenericMapping{
		GenericRead:    0x00020410,
		GenericWrite:   0x000203EA,
		GenericExecute: 0x00120000,
		GenericAll:     0x001F0FFF,
	}
)

func terminalTestAccessCheck(t *testing.T, token windows.Token, descriptor *windows.SECURITY_DESCRIPTOR, desired uint32, mapping terminalTestGenericMapping) (bool, error) {
	t.Helper()
	impersonation := terminalTestImpersonationToken(t, token)
	defer impersonation.Close()

	var tokenType uint32
	var returned uint32
	if err := windows.GetTokenInformation(
		impersonation,
		windows.TokenType,
		(*byte)(unsafe.Pointer(&tokenType)),
		uint32(unsafe.Sizeof(tokenType)),
		&returned,
	); err != nil {
		return false, fmt.Errorf("read AccessCheck token type: %w", err)
	}
	if tokenType != windows.TokenImpersonation {
		return false, fmt.Errorf("AccessCheck requires an impersonation token; got type %d", tokenType)
	}
	proc := syscall.NewLazyDLL("advapi32.dll").NewProc("AccessCheck")
	privileges := make([]byte, 1024)
	privilegeLength := uint32(len(privileges))
	var granted uint32
	var accessStatus int32
	result, _, callErr := proc.Call(
		uintptr(unsafe.Pointer(descriptor)),
		uintptr(impersonation),
		uintptr(desired),
		uintptr(unsafe.Pointer(&mapping)),
		uintptr(unsafe.Pointer(&privileges[0])),
		uintptr(unsafe.Pointer(&privilegeLength)),
		uintptr(unsafe.Pointer(&granted)),
		uintptr(unsafe.Pointer(&accessStatus)),
	)
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(token)
	runtime.KeepAlive(mapping)
	runtime.KeepAlive(privileges)
	if result == 0 {
		if callErr != syscall.Errno(0) {
			return false, callErr
		}
		return false, syscall.EINVAL
	}
	return accessStatus != 0 && granted&desired == desired, nil
}

func terminalTestImpersonationToken(t *testing.T, token windows.Token) windows.Token {
	t.Helper()
	var impersonation windows.Token
	if err := windows.DuplicateTokenEx(
		token,
		windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_IMPERSONATE,
		nil,
		windows.SecurityImpersonation,
		windows.TokenImpersonation,
		&impersonation,
	); err != nil {
		t.Fatal(err)
	}
	var tokenType uint32
	var returned uint32
	if err := windows.GetTokenInformation(
		impersonation,
		windows.TokenType,
		(*byte)(unsafe.Pointer(&tokenType)),
		uint32(unsafe.Sizeof(tokenType)),
		&returned,
	); err != nil {
		_ = impersonation.Close()
		t.Fatal(err)
	}
	if tokenType != windows.TokenImpersonation {
		_ = impersonation.Close()
		t.Fatalf("duplicated token type = %d, want impersonation token", tokenType)
	}
	return impersonation
}

func withTerminalThreadToken(token windows.Token, action func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, token); err != nil {
		return fmt.Errorf("set terminal test impersonation token: %w", err)
	}
	defer windows.RevertToSelf()
	return action()
}

func TestWindowsTerminalRestrictedTokenAccessChecks(t *testing.T) {
	token, serviceSID, terminalSID, err := createRestrictedTerminalToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()

	stateDescriptor, err := windows.SecurityDescriptorFromString(
		"O:" + serviceSID.String() + "G:SYD:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")",
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, access := range []uint32{
		windows.FILE_READ_DATA,
		windows.FILE_WRITE_DATA,
		windows.WRITE_DAC,
		windows.WRITE_OWNER,
	} {
		granted, err := terminalTestAccessCheck(t, token, stateDescriptor, access, terminalTestFileMapping)
		if err != nil {
			t.Fatal(err)
		}
		if granted {
			t.Fatalf("restricted terminal token received protected-state access 0x%x", access)
		}
	}

	brokerDescriptor, err := windows.SecurityDescriptorFromString(
		"O:" + serviceSID.String() + "G:SYD:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")",
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, access := range []uint32{
		0x0010, // PROCESS_VM_READ
		0x0020, // PROCESS_VM_WRITE
		0x0040, // PROCESS_DUP_HANDLE
		0x0400, // PROCESS_QUERY_INFORMATION
		windows.WRITE_DAC,
		windows.WRITE_OWNER,
	} {
		granted, err := terminalTestAccessCheck(t, token, brokerDescriptor, access, terminalTestProcessMapping)
		if err != nil {
			t.Fatal(err)
		}
		if granted {
			t.Fatalf("restricted terminal token received broker-process access 0x%x", access)
		}
	}

	profileDescriptor, err := windows.SecurityDescriptorFromString(
		"O:" + serviceSID.String() + "G:SYD:P(A;;FA;;;" + serviceSID.String() + ")(A;;FA;;;" + terminalSID.String() + ")",
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, access := range []uint32{
		windows.FILE_READ_DATA,
		windows.FILE_WRITE_DATA,
		windows.READ_CONTROL,
		windows.WRITE_DAC,
	} {
		granted, err := terminalTestAccessCheck(t, token, profileDescriptor, access, terminalTestFileMapping)
		if err != nil {
			t.Fatal(err)
		}
		if !granted {
			t.Fatalf("restricted terminal token cannot access its isolated profile: 0x%x", access)
		}
	}
}

func TestWindowsTerminalRestrictedTokenDefaultDACL(t *testing.T) {
	token, serviceSID, terminalSID, err := createRestrictedTerminalToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()

	impersonation := terminalTestImpersonationToken(t, token)
	defer impersonation.Close()

	err = withTerminalThreadToken(impersonation, func() error {
		job, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(job)
		descriptor, err := windows.GetSecurityInfo(job, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		control, body, err := securityDescriptorACEBody(descriptor)
		if err != nil {
			return err
		}
		if control != "" && control != "P" && control != "PAI" {
			return fmt.Errorf("unexpected terminal kernel-object DACL control flags %q", control)
		}
		expectedDescriptor, err := windows.SecurityDescriptorFromString(
			"D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" +
				serviceSID.String() + ")(A;;FA;;;" + terminalSID.String() + ")",
		)
		if err != nil {
			return err
		}
		_, expectedBody, err := securityDescriptorACEBody(expectedDescriptor)
		if err != nil {
			return err
		}
		if body != expectedBody {
			return errors.New("terminal process default DACL does not include its isolated terminal SID")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWindowsTerminalCannotOpenBrokerProcess(t *testing.T) {
	token, serviceSID, _, err := createRestrictedTerminalToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if err := protectCurrentBrokerProcess(serviceSID); err != nil {
		t.Fatal(err)
	}
	impersonation := terminalTestImpersonationToken(t, token)
	defer impersonation.Close()

	err = withTerminalThreadToken(impersonation, func() error {
		threadID, _, _ := procGetCurrentThreadID.Call()
		threadHandle, _, threadErr := procOpenThread.Call(0x0008|0x0010|0x0002|0x0040, 0, threadID)
		if threadHandle != 0 {
			_ = windows.CloseHandle(windows.Handle(threadHandle))
			return errors.New("restricted terminal token opened a broker thread")
		}
		if !errors.Is(threadErr, windows.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("OpenThread returned unexpected error: %w", threadErr)
		}
		handle, openErr := windows.OpenProcess(0x0010|0x0400, false, uint32(os.Getpid()))
		if openErr == nil {
			_ = windows.CloseHandle(handle)
			return errors.New("restricted terminal token opened the broker process")
		}
		if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("OpenProcess returned unexpected error: %w", openErr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWindowsTerminalCannotReadOrMutateServiceState(t *testing.T) {
	stateDir := testutil.PrivateStateDir(t)
	if _, err := identity.Ensure(stateDir, "terminal isolation test"); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(stateDir, "trusted-clients.json")
	store, err := trust.Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	peer := trust.Peer{
		ID:          "wd_aaaaaaaaaaaaaaaa",
		Name:        "trusted test peer",
		Fingerprint: "SHA256:" + strings.Repeat("A", 64),
	}
	if err := store.Put(peer); err != nil {
		t.Fatal(err)
	}
	secret, err := trust.RotatePairingSecret(stateDir)
	if err != nil {
		t.Fatal(err)
	}

	token, serviceSID, _, err := createRestrictedTerminalToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if err := protectCurrentBrokerProcess(serviceSID); err != nil {
		t.Fatal(err)
	}
	impersonation := terminalTestImpersonationToken(t, token)
	defer impersonation.Close()

	err = withTerminalThreadToken(impersonation, func() error {
		for _, path := range []string{
			filepath.Join(stateDir, "identity.key.dpapi"),
			filepath.Join(stateDir, "pairing-secret.sha256"),
			filepath.Join(stateDir, "pairing-secret.sha256.lock"),
			storePath,
		} {
			for _, access := range []uint32{
				windows.FILE_READ_DATA,
				windows.FILE_WRITE_DATA,
				windows.WRITE_DAC,
				windows.WRITE_OWNER,
			} {
				name, err := windows.UTF16PtrFromString(path)
				if err != nil {
					return err
				}
				handle, openErr := windows.CreateFile(
					name,
					access,
					windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
					nil,
					windows.OPEN_EXISTING,
					windows.FILE_ATTRIBUTE_NORMAL,
					0,
				)
				if openErr == nil {
					_ = windows.CloseHandle(handle)
					return fmt.Errorf("terminal token unexpectedly opened %s with access 0x%x", filepath.Base(path), access)
				}
				if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
					return fmt.Errorf("opening protected state %s returned unexpected error: %w", filepath.Base(path), openErr)
				}
			}
		}
		if _, err := identity.Ensure(stateDir, "terminal identity read attempt"); err == nil {
			return errors.New("terminal token recovered the broker identity")
		}
		if _, err := trust.Open(storePath); err == nil {
			return errors.New("terminal token opened trusted-client state")
		}
		if err := store.Put(trust.Peer{
			ID:          "wd_bbbbbbbbbbbbbbbb",
			Name:        "unauthorized terminal peer",
			Fingerprint: "SHA256:" + strings.Repeat("B", 64),
		}); err == nil {
			return errors.New("terminal token inserted a trusted client")
		}
		if _, deleted, err := store.DeletePeer(peer.ID); err == nil || deleted {
			return errors.New("terminal token revoked a trusted client")
		}
		if _, err := trust.RotatePairingSecret(stateDir); err == nil {
			return errors.New("terminal token rotated the pairing secret")
		}
		if _, err := trust.ConsumePairingSecret(stateDir, secret); err == nil {
			return errors.New("terminal token consumed the pairing secret")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWindowsConPTYRoundTripResizeAndExit(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = "C:\\Windows"
	}
	shell := filepath.Join(root, "System32", "cmd.exe")
	if _, err := os.Stat(shell); err != nil {
		t.Fatalf("stat cmd.exe: %v", err)
	}

	pty, err := Start(shell, 80, 24, "")
	if err != nil {
		t.Fatalf("start ConPTY: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = pty.Close()
		}
	}()

	if err := pty.Resize(100, 40); err != nil {
		t.Fatalf("resize ConPTY: %v", err)
	}

	const token = "WEDECENT_CONPTY_OK"
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		seen := make([]byte, 0, 8192)
		for len(seen) < 64<<10 {
			n, readErr := pty.Read(buf)
			if n > 0 {
				seen = append(seen, buf[:n]...)
				if bytes.Contains(seen, []byte(token)) {
					readDone <- nil
					return
				}
			}
			if readErr != nil {
				readDone <- fmt.Errorf("read ConPTY output before token: %w", readErr)
				return
			}
		}
		readDone <- errors.New("ConPTY output exceeded limit before token")
	}()

	commands := "@echo off\r" +
		"set WD_A=WEDECENT\r" +
		"set WD_B=CONPTY_OK\r" +
		"echo %WD_A%_%WD_B%\r" +
		"exit /b 0\r"
	if _, err := pty.Write([]byte(commands)); err != nil {
		t.Fatalf("write ConPTY input: %v", err)
	}

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		_ = pty.Close()
		closed = true
		t.Fatal("timed out waiting for ConPTY output")
	}

	waitDone := make(chan error, 1)
	go func() { waitDone <- pty.Wait() }()
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("wait for ConPTY shell: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = pty.Close()
		closed = true
		t.Fatal("timed out waiting for ConPTY shell exit")
	}

	if err := pty.Close(); err != nil {
		t.Fatalf("close ConPTY: %v", err)
	}
	closed = true
}

func TestWindowsConPTYCloseTerminatesDescendants(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = "C:\\Windows"
	}
	shell := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(shell); err != nil {
		t.Fatalf("stat powershell.exe: %v", err)
	}
	pidFile := filepath.Join(root, "Temp", fmt.Sprintf("wedecent-child-%d-%d.pid", os.Getpid(), time.Now().UnixNano()))
	defer os.Remove(pidFile)

	pty, err := Start(shell, 100, 30, "")
	if err != nil {
		t.Fatalf("start PowerShell ConPTY: %v", err)
	}
	commandPath := strings.ReplaceAll(pidFile, "'", "''")
	command := "$child = Start-Process -FilePath $env:ComSpec -ArgumentList '/c ping -n 60 127.0.0.1 > nul' -PassThru; " +
		"[IO.File]::WriteAllText('" + commandPath + "', [string]$child.Id)"
	if _, err := pty.Write([]byte(command + "\r\n")); err != nil {
		_ = pty.Close()
		t.Fatalf("write descendant command: %v", err)
	}

	var pid uint32
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, readErr := os.ReadFile(pidFile)
		if readErr == nil {
			parsed, parseErr := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
			if parseErr == nil && parsed != 0 {
				pid = uint32(parsed)
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pid == 0 {
		_ = pty.Close()
		t.Fatal("PowerShell did not create the descendant PID receipt")
	}
	if err := pty.Close(); err != nil {
		t.Fatalf("close terminal session: %v", err)
	}

	child, err := windows.OpenProcess(0x00100000, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return
		}
		t.Fatalf("open descendant after terminal close: %v", err)
	}
	defer windows.CloseHandle(child)
	result, err := windows.WaitForSingleObject(child, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if result != 0 {
		t.Fatalf("terminal descendant PID %d survived session close", pid)
	}
}
