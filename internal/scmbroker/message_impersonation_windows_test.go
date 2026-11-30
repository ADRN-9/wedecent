//go:build windows

package scmbroker

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The fixed byte is a test-only marker, not a production request protocol.
func readImpersonationFixture(ctx context.Context, pipe windows.Handle) error {
	var data [2]byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var n uint32
		err := windows.ReadFile(pipe, data[:], &n, nil)
		if err == nil && n != 0 {
			if n != 1 || data[0] != 0x57 {
				return errors.New("invalid fixture message")
			}
			return ctx.Err()
		}
		if err != nil && !errors.Is(err, windows.ERROR_NO_DATA) {
			return err
		}
		if err := waitPipeRetry(ctx); err != nil {
			return err
		}
	}
}

func fixtureCallerIdentity(pipe windows.Handle, expected tokenIdentity) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_, err := withImpersonation(requireUnimpersonatedThread, func() error {
		ok, _, err := procImpersonateNamedPipeClient.Call(uintptr(pipe))
		if ok == 0 {
			return err
		}
		return nil
	}, func() error {
		ok, _, err := procRevertToSelf.Call()
		if ok == 0 {
			return err
		}
		return nil
	}, func() (bool, error) {
		thread, err := windows.GetCurrentThread()
		if err != nil {
			return false, err
		}
		var token windows.Token
		ok, _, err := procOpenThreadToken.Call(uintptr(thread), uintptr(windows.TOKEN_QUERY), 1, uintptr(unsafe.Pointer(&token)))
		if ok == 0 {
			return false, err
		}
		defer token.Close()
		if err := requireTokenType(token, 2); err != nil {
			return false, err
		}
		identity, identityErr := readTokenIdentity(token)
		if identityErr != nil {
			return false, identityErr
		}
		if !sameTokenIdentity(identity, expected) {
			return false, errors.New("unexpected fixture caller identity")
		}
		return false, nil
	})
	// The outer thread lock ensures this check occurs on the same OS thread.
	requireCleanThreadOrExit(requireUnimpersonatedThread)
	return err
}

func TestNativeMessageAssociatedImpersonation(t *testing.T) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	expected, err := readTokenIdentity(token)
	if err != nil {
		t.Fatal(err)
	}
	pipe, name := newLifecycleFixturePipe(t)
	defer windows.CloseHandle(pipe)
	for _, tc := range []struct {
		name       string
		message    []byte
		disconnect bool
		cancel     bool
		valid      bool
	}{
		{"first", []byte{0x57}, false, false, true},
		{"malformed", []byte{0x58}, false, false, false},
		{"incomplete", nil, false, false, false},
		{"disconnect", nil, true, false, false},
		{"cancelled", []byte{0x57}, false, true, false},
		{"next", []byte{0x57}, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready, _, callErr := procConnectNamedPipe.Call(uintptr(pipe), 0)
			if ready == 0 && !errors.Is(callErr, syscall.Errno(536)) {
				t.Fatal(callErr)
			}
			// SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION.
			client, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0x00120000, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if client != windows.InvalidHandle {
					windows.CloseHandle(client)
				}
				if err := disconnectPipe(pipe); err != nil {
					t.Fatal(err)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := connectPipe(ctx, pipe); err != nil {
				t.Fatal(err)
			}
			if len(tc.message) != 0 {
				var n uint32
				if err := windows.WriteFile(client, tc.message, &n, nil); err != nil || n != uint32(len(tc.message)) {
					t.Fatalf("fixture write: %d %v", n, err)
				}
			}
			if tc.disconnect {
				if err := windows.CloseHandle(client); err != nil {
					t.Fatal(err)
				}
				client = windows.InvalidHandle
			}
			if tc.cancel {
				cancel()
			}
			err = readImpersonationFixture(ctx, pipe)
			if !tc.valid {
				if err == nil {
					t.Fatal("invalid fixture message accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := fixtureCallerIdentity(pipe, expected); err != nil {
				t.Fatal(err)
			}
		})
	}
}
