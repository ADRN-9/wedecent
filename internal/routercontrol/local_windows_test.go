//go:build windows

package routercontrol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type routerAdminGenericMapping struct {
	GenericRead    uint32
	GenericWrite   uint32
	GenericExecute uint32
	GenericAll     uint32
}

func routerAdminTestImpersonationToken(t *testing.T, restricted bool) windows.Token {
	t.Helper()
	processToken := windows.Token(0)
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &processToken); err != nil {
		t.Fatal(err)
	}
	defer processToken.Close()

	source := processToken
	var restrictedToken windows.Token
	if restricted {
		usersSID, err := windows.StringToSid("S-1-5-32-545")
		if err != nil {
			t.Fatal(err)
		}
		authenticatedUsers, err := windows.StringToSid("S-1-5-11")
		if err != nil {
			t.Fatal(err)
		}
		restrictingSIDs := []windows.SIDAndAttributes{
			{Sid: usersSID, Attributes: windows.SE_GROUP_ENABLED},
			{Sid: authenticatedUsers, Attributes: windows.SE_GROUP_ENABLED},
		}
		proc := syscall.NewLazyDLL("advapi32.dll").NewProc("CreateRestrictedToken")
		result, _, callErr := proc.Call(
			uintptr(processToken),
			0,
			0,
			0,
			0,
			0,
			uintptr(len(restrictingSIDs)),
			uintptr(unsafe.Pointer(&restrictingSIDs[0])),
			uintptr(unsafe.Pointer(&restrictedToken)),
		)
		runtime.KeepAlive(restrictingSIDs)
		if result == 0 {
			if callErr != syscall.Errno(0) {
				t.Fatalf("CreateRestrictedToken: %v", callErr)
			}
			t.Fatal("CreateRestrictedToken failed")
		}
		defer restrictedToken.Close()
		source = restrictedToken
	}

	var impersonation windows.Token
	if err := windows.DuplicateTokenEx(
		source,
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
		t.Fatalf("test token type = %d, want impersonation token", tokenType)
	}
	t.Cleanup(func() { _ = impersonation.Close() })
	return impersonation
}

func routerAdminAccessCheck(token windows.Token, descriptor *windows.SECURITY_DESCRIPTOR, desired uint32) (bool, error) {
	var tokenType uint32
	var returned uint32
	if err := windows.GetTokenInformation(
		token,
		windows.TokenType,
		(*byte)(unsafe.Pointer(&tokenType)),
		uint32(unsafe.Sizeof(tokenType)),
		&returned,
	); err != nil {
		return false, fmt.Errorf("read AccessCheck token type: %w", err)
	}
	if tokenType != windows.TokenImpersonation {
		return false, fmt.Errorf("AccessCheck requires an impersonation token; got token type %d", tokenType)
	}

	proc := syscall.NewLazyDLL("advapi32.dll").NewProc("AccessCheck")
	mapping := routerAdminGenericMapping{}
	privileges := make([]byte, 1024)
	privilegeLength := uint32(len(privileges))
	var granted uint32
	var accessStatus int32
	result, _, callErr := proc.Call(
		uintptr(unsafe.Pointer(descriptor)),
		uintptr(token),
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

func withRouterAdminThreadToken(token windows.Token, action func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, token); err != nil {
		return fmt.Errorf("set router admin test impersonation token: %w", err)
	}
	defer windows.RevertToSelf()
	return action()
}

func TestWindowsRouterAdminPipeSecurityBoundary(t *testing.T) {
	if windowsRouterAdminPipe != `\\.\pipe\WeDecent.RouterAdmin.v1` {
		t.Fatalf("router admin pipe = %q", windowsRouterAdminPipe)
	}
	if windowsRouterAdminClientAccess != uint32(
		windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
	) {
		t.Fatalf("router admin client access mask = %#08x", windowsRouterAdminClientAccess)
	}
	if windowsRouterAdminClientAccess&windows.FILE_APPEND_DATA != 0 {
		t.Fatal("router admin client access includes FILE_APPEND_DATA/FILE_CREATE_PIPE_INSTANCE")
	}

	sddl, err := windowsRouterAdminSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	expectedClientACE := fmt.Sprintf("(A;;0x%08X;;;AU)", windowsRouterAdminClientAccess)
	if windowsRouterAdminClientSDDL != expectedClientACE ||
		!strings.Contains(sddl, expectedClientACE) ||
		strings.Count(sddl, ";;;AU)") != 1 {
		t.Fatalf("router admin SDDL client ACE does not exactly match the independently derived access mask %q: %q", expectedClientACE, sddl)
	}
	for _, principal := range []string{";;;SY)", ";;;BA)", ";;;AU)"} {
		if !strings.Contains(sddl, principal) {
			t.Fatalf("router admin SDDL missing %s: %q", principal, sddl)
		}
	}
	for _, forbidden := range []string{";;;WD)", ";;;AN)", ";;;WD;;;AU)", ";;;GW;;;AU)"} {
		if strings.Contains(sddl, forbidden) {
			t.Fatalf("router admin SDDL grants forbidden principal/right %s: %q", forbidden, sddl)
		}
	}

	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("parse router admin pipe SDDL: %v", err)
	}
	restricted := routerAdminTestImpersonationToken(t, true)
	for _, access := range []uint32{
		windows.FILE_READ_DATA,
		windows.FILE_WRITE_DATA,
		windows.FILE_READ_ATTRIBUTES,
		windows.SYNCHRONIZE,
	} {
		granted, err := routerAdminAccessCheck(restricted, descriptor, access)
		if err != nil {
			t.Fatal(err)
		}
		if !granted {
			t.Fatalf("authenticated client was denied required pipe access %#08x", access)
		}
	}
	for _, forbidden := range []uint32{
		windows.FILE_APPEND_DATA, // FILE_CREATE_PIPE_INSTANCE alias
		windows.WRITE_DAC,
		windows.WRITE_OWNER,
		windows.READ_CONTROL,
		windows.DELETE,
	} {
		granted, err := routerAdminAccessCheck(restricted, descriptor, forbidden)
		if err != nil {
			t.Fatal(err)
		}
		if granted {
			t.Fatalf("restricted terminal identity received forbidden router admin pipe right %#08x", forbidden)
		}
	}

	server := routerAdminTestImpersonationToken(t, false)
	granted, err = routerAdminAccessCheck(server, descriptor, windows.FILE_APPEND_DATA)
	if err != nil {
		t.Fatal(err)
	}
	if !granted {
		t.Fatal("legitimate broker identity cannot create router admin pipe instances")
	}
}

func TestWindowsRouterAdminPipeDuplexAndRestrictedInstanceCreation(t *testing.T) {
	listener, err := ListenLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	accept := func() net.Conn {
		t.Helper()
		type result struct {
			conn net.Conn
			err  error
		}
		done := make(chan result, 1)
		go func() {
			conn, err := listener.Accept()
			done <- result{conn: conn, err: err}
		}()
		select {
		case got := <-done:
			if got.err != nil {
				t.Fatal(got.err)
			}
			return got.conn
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil
		}
	}
	exchange := func(client, server net.Conn) {
		t.Helper()
		defer client.Close()
		defer server.Close()
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		_ = server.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Write([]byte("router-admin-request")); err != nil {
			t.Fatalf("client write: %v", err)
		}
		request := make([]byte, len("router-admin-request"))
		if _, err := io.ReadFull(server, request); err != nil {
			t.Fatalf("server read: %v", err)
		}
		if string(request) != "router-admin-request" {
			t.Fatalf("server received %q", request)
		}
		if _, err := server.Write([]byte("router-admin-response")); err != nil {
			t.Fatalf("server write: %v", err)
		}
		response := make([]byte, len("router-admin-response"))
		if _, err := io.ReadFull(client, response); err != nil {
			t.Fatalf("client read: %v", err)
		}
		if string(response) != "router-admin-response" {
			t.Fatalf("client received %q", response)
		}
	}

	client, err := DialLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := accept()
	exchange(client, server)

	restricted := routerAdminTestImpersonationToken(t, true)
	err = withRouterAdminThreadToken(restricted, func() error {
		name, err := windows.UTF16PtrFromString(windowsRouterAdminPipe)
		if err != nil {
			return err
		}
		handle, createErr := windows.CreateNamedPipe(
			name,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES,
			4096,
			4096,
			0,
			nil,
		)
		if createErr == nil {
			_ = windows.CloseHandle(handle)
			return errors.New("restricted terminal identity created another router admin pipe instance")
		}
		if !errors.Is(createErr, windows.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("CreateNamedPipe returned unexpected error: %w", createErr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// The server's own identity retains the instance-creation right, so a
	// subsequent accepted connection must still create and use another pipe.
	client, err = DialLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server = accept()
	exchange(client, server)
}
