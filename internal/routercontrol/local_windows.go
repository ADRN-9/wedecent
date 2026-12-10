//go:build windows

package routercontrol

import (
	"context"
	"fmt"
	"net"

	"golang.org/x/sys/windows"

	winio "github.com/Microsoft/go-winio"
)

const (
	windowsRouterAdminPipe = `\\\\.\\pipe\\WeDecent.RouterAdmin.v1`

	// FILE_APPEND_DATA aliases FILE_CREATE_PIPE_INSTANCE for named pipes.
	// Clients receive only the rights needed to exchange bytes and query pipe
	// attributes; only the broker identity may create additional instances.
	windowsRouterAdminClientAccess = uint32(
		windows.FILE_READ_DATA |
			windows.FILE_WRITE_DATA |
			windows.FILE_READ_ATTRIBUTES |
			windows.SYNCHRONIZE,
)

	windowsRouterAdminClientSDDL = `(A;;0x00100083;;;AU)`
)

func windowsRouterAdminSecurityDescriptor() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		if err != nil {
			return "", fmt.Errorf("routercontrol: read broker identity: %w", err)
		}
		return "", fmt.Errorf("routercontrol: broker process has no user SID")
	}
	serverSID := user.User.Sid.String()
	switch serverSID {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544":
		return "", fmt.Errorf("routercontrol: broker must run as a dedicated non-built-in identity")
	}
	return "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + serverSID + ")" +
		windowsRouterAdminClientSDDL, nil
}

func ListenLocal() (net.Listener, error) {
	sddl, err := windowsRouterAdminSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	listener, err := winio.ListenPipe(windowsRouterAdminPipe, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	})
	if err != nil {
		return nil, fmt.Errorf("routercontrol: listen local admin pipe: %w", err)
	}
	return listener, nil
}

func DialLocal(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := winio.DialPipeAccess(ctx, windowsRouterAdminPipe, windowsRouterAdminClientAccess)
	if err != nil {
		return nil, fmt.Errorf("routercontrol: dial local admin pipe: %w", err)
	}
	return conn, nil
}
