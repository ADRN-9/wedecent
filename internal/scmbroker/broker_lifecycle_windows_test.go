//go:build windows

package scmbroker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRunContextStopsBeforeOpeningPipeWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RunContext(ctx); err != nil {
		t.Fatalf("RunContext with cancelled context: %v", err)
	}
}

func TestConnectPipeHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := connectPipe(ctx, windows.InvalidHandle); err == nil {
		t.Fatal("connectPipe unexpectedly accepted a cancelled context")
	}
}

func TestPipePollingDistinguishesListeningFromConnected(t *testing.T) {
	calls, resets := 0, 0
	err := pollPipeConnection(context.Background(), func() (bool, error) {
		calls++
		switch calls {
		case 1:
			return true, nil
		case 2:
			return false, syscall.Errno(536)
		case 3:
			return false, windows.ERROR_NO_DATA
		default:
			return false, windows.ERROR_PIPE_CONNECTED
		}
	}, func() error {
		resets++
		return nil
	})
	if err != nil || calls != 4 || resets != 1 {
		t.Fatalf("poll calls=%d resets=%d error=%v", calls, resets, err)
	}
}

func TestPipePollingCancellationAndFatalReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := pollPipeConnection(ctx, func() (bool, error) {
		calls++
		cancel()
		return false, syscall.Errno(536)
	}, func() error {
		t.Fatal("unexpected reset")
		return nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("cancellation: calls=%d error=%v", calls, err)
	}
	failure := errors.New("reset failed")
	err = pollPipeConnection(context.Background(), func() (bool, error) {
		return false, windows.ERROR_NO_DATA
	}, func() error {
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("reset error lost: %v", err)
	}
}

func TestPipeSessionContainsClientFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pid     uint32
		pidErr  error
		authErr error
	}{
		{name: "disconnected", pidErr: windows.ERROR_NO_DATA},
		{name: "zero PID"},
		{name: "denied", pid: 42},
		{name: "authentication error", pid: 42, authErr: windows.ERROR_ACCESS_DENIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authCalls, resets := 0, 0
			err := servePipeSession(func() (uint32, error) {
				return tc.pid, tc.pidErr
			}, func(uint32) (bool, error) {
				authCalls++
				return false, tc.authErr
			}, func() error {
				resets++
				return nil
			})
			wantAuth := 0
			if tc.pid != 0 && tc.pidErr == nil {
				wantAuth = 1
			}
			if err != nil || authCalls != wantAuth || resets != 1 {
				t.Fatalf("auth=%d resets=%d error=%v", authCalls, resets, err)
			}
		})
	}
}

func TestPipeSessionResetFailureIsFatal(t *testing.T) {
	failure := errors.New("reset failed")
	err := servePipeSession(func() (uint32, error) {
		return 0, windows.ERROR_NO_DATA
	}, func(uint32) (bool, error) {
		t.Fatal("unexpected authentication")
		return false, nil
	}, func() error {
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("reset error lost: %v", err)
	}
}

func TestPipeRetryCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitPipeRetry(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("retry ignored cancellation: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := waitPipeRetry(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("retry ignored deadline: %v", err)
	}
}

func TestPipeLoopPreservesConcurrentNativeFailure(t *testing.T) {
	for _, failure := range []error{windows.ERROR_INVALID_HANDLE, errors.New("unsafe reset")} {
		ctx, cancel := context.WithCancel(context.Background())
		err := runPipeSessionLoop(ctx, func() error {
			cancel()
			return failure
		}, func() error {
			t.Fatal("unexpected session")
			return nil
		}, func() error {
			t.Fatal("unexpected reuse")
			return nil
		})
		if !errors.Is(err, failure) {
			t.Fatalf("native failure masked by cancellation: %v", err)
		}
	}
}

func TestPipeLoopCancellationAfterConnectResets(t *testing.T) {
	for _, failure := range []error{nil, errors.New("unsafe reset")} {
		ctx, cancel := context.WithCancel(context.Background())
		resets := 0
		err := runPipeSessionLoop(ctx, func() error {
			cancel()
			return nil
		}, func() error {
			t.Fatal("unexpected session")
			return nil
		}, func() error {
			resets++
			return failure
		})
		if err != failure || resets != 1 {
			t.Fatalf("reset result=%v count=%d", err, resets)
		}
	}
}

func TestPipeLoopOrdinaryCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	err := runPipeSessionLoop(ctx, func() error {
		cancel()
		return ctx.Err()
	}, func() error {
		t.Fatal("unexpected session")
		return nil
	}, func() error {
		t.Fatal("unexpected reset")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newLifecycleFixturePipe(t *testing.T) (windows.Handle, *uint16) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\WeDecent.Test.%d.%d`, os.Getpid(), time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	handle, _, callErr := procCreateNamedPipe.Call(uintptr(unsafe.Pointer(name)), pipeAccessDuplex|fileFlagFirstPipe, pipeTypeByte|pipeReadModeByte|pipeNowait|pipeRejectRemoteClients, 1, 4096, 4096, 0, 0)
	if handle == 0 || handle == uintptr(windows.InvalidHandle) {
		t.Fatal(callErr)
	}
	return windows.Handle(handle), name
}

func TestNativePipeIdleCancellationAndClosure(t *testing.T) {
	pipe, name := newLifecycleFixturePipe(t)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	err := connectPipe(ctx, pipe)
	closeErr := windows.CloseHandle(pipe)
	if !errors.Is(err, context.DeadlineExceeded) || closeErr != nil {
		t.Fatalf("idle cancellation=%v close=%v", err, closeErr)
	}
	client, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err == nil {
		windows.CloseHandle(client)
		t.Fatal("closed server namespace remained available")
	}
}

func TestNativePipeRejectedClientReconnect(t *testing.T) {
	pipe, name := newLifecycleFixturePipe(t)
	defer windows.CloseHandle(pipe)
	for i := 0; i < 3; i++ {
		// Put the disconnected server into listening state before opening
		// a client. Success here is not evidence of a connected client.
		ready, _, callErr := procConnectNamedPipe.Call(uintptr(pipe), 0)
		if ready == 0 && !errors.Is(callErr, syscall.Errno(536)) {
			t.Fatal(callErr)
		}
		client, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = connectPipe(ctx, pipe)
		cancel()
		if err != nil {
			windows.CloseHandle(client)
			t.Fatal(err)
		}
		// Closing the client need not invalidate the kernel's stored PID.
		// This test proves reset/reuse, not a specific PID-query error.
		if err := windows.CloseHandle(client); err != nil {
			t.Fatal(err)
		}
		if err := servePipeSession(func() (uint32, error) {
			var pid uint32
			ok, _, err := procGetNamedPipeClientProcessID.Call(uintptr(pipe), uintptr(unsafe.Pointer(&pid)))
			if ok == 0 {
				return 0, err
			}
			return pid, nil
		}, func(uint32) (bool, error) {
			return false, nil
		}, func() error {
			return disconnectPipe(pipe)
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Use a sentinel rather than a recycled closed handle: no other goroutine
// can turn this value into a valid named-pipe handle.
func TestNativePipePIDQueryInvalidHandle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		handle windows.Handle
	}{
		{"invalid", windows.InvalidHandle},
		{"zero", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testNativePipePIDQueryInvalidHandle(t, tc.handle)
		})
	}
}

func testNativePipePIDQueryInvalidHandle(t *testing.T, handle windows.Handle) {
	t.Helper()
	var pid uint32
	ok, _, err := procGetNamedPipeClientProcessID.Call(uintptr(handle), uintptr(unsafe.Pointer(&pid)))
	if ok != 0 || !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatalf("native PID query: ok=%d error=%v", ok, err)
	}
	authCalls, resets := 0, 0
	err = servePipeSession(func() (uint32, error) {
		ok, _, err := procGetNamedPipeClientProcessID.Call(uintptr(handle), uintptr(unsafe.Pointer(&pid)))
		if ok != 0 || !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			t.Fatalf("native PID query: ok=%d error=%v", ok, err)
		}
		return 0, err
	}, func(uint32) (bool, error) {
		authCalls++
		return false, nil
	}, func() error {
		resets++
		return nil
	})
	if err != nil || authCalls != 0 || resets != 1 {
		t.Fatalf("native failure containment: auth=%d reset=%d error=%v", authCalls, resets, err)
	}
}
