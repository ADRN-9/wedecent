//go:build windows

package scmbroker

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"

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
