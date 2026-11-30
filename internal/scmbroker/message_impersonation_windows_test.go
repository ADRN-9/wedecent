//go:build windows

package scmbroker

import (
	"context"
	"encoding/binary"
	"errors"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	errFixtureMalformed    = errors.New("invalid fixture marker")
	errFixtureTrailing     = errors.New("unexpected fixture trailing data")
	errFixtureDisconnected = errors.New("fixture client disconnected")
	errFixtureStale        = errors.New("stale or consumed fixture receipt")
)

// The fixed-size test marker and generation are not a production protocol.
type fixtureReceipt struct {
	generation uint64
	consumed   bool
}

// A byte stream cannot prove that no further bytes will arrive after this read.
func readImpersonationFixture(ctx context.Context, pipe windows.Handle, generation uint64) (*fixtureReceipt, int, error) {
	var data [10]byte
	used := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, used, err
		}
		var n uint32
		err := windows.ReadFile(pipe, data[used:], &n, nil)
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return nil, used, errFixtureDisconnected
		}
		if err != nil && !errors.Is(err, windows.ERROR_NO_DATA) {
			return nil, used, err
		}
		if err == nil {
			used += int(n)
			if used > 9 {
				return nil, used, errFixtureTrailing
			}
			if used == 9 {
				if data[0] != 0x57 {
					return nil, used, errFixtureMalformed
				}
				if binary.LittleEndian.Uint64(data[1:9]) != generation {
					return nil, used, errFixtureStale
				}
				if err := ctx.Err(); err != nil {
					return nil, used, err
				}
				return &fixtureReceipt{generation: generation}, used, nil
			}
		}
		if err := waitPipeRetry(ctx); err != nil {
			return nil, used, err
		}
	}
}

// Consume evidence before invoking native inspection, even on cancellation.
// This fixture-only receipt is owned by the serial test session. It does not
// synchronize concurrent cancellation or establish an atomic native deadline.
func (r *fixtureReceipt) inspect(ctx context.Context, generation uint64, inspect func() error) error {
	if r == nil || r.consumed || r.generation != generation {
		return errFixtureStale
	}
	r.consumed = true
	if err := ctx.Err(); err != nil {
		return err
	}
	return inspect()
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
	var previous *fixtureReceipt
	for index, tc := range []struct {
		name string
		mode string
		want error
	}{
		{"first", "valid", nil},
		{"malformed", "malformed", errFixtureMalformed},
		{"incomplete", "partial", context.DeadlineExceeded},
		{"disconnect", "disconnect", errFixtureDisconnected},
		{"cancelled", "cancel", context.Canceled},
		{"deadline", "empty", context.DeadlineExceeded},
		{"trailing", "trailing", errFixtureTrailing},
		{"cancel_after_read", "cancel-after-read", context.Canceled},
		{"stale_message", "stale", errFixtureStale},
		{"next", "valid", nil},
	} {
		ok := t.Run(tc.name, func(t *testing.T) {
			generation := uint64(index + 1)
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
					if err := windows.CloseHandle(client); err != nil {
						t.Error(err)
					}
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
			message := make([]byte, 9)
			message[0] = 0x57
			binary.LittleEndian.PutUint64(message[1:], generation)
			switch tc.mode {
			case "malformed":
				message[0] = 0x58
			case "partial":
				message = message[:4]
			case "disconnect", "empty":
				message = nil
			case "trailing":
				message = append(message, 0xff)
			case "stale":
				binary.LittleEndian.PutUint64(message[1:], generation-1)
			}
			if len(message) != 0 {
				var n uint32
				if err := windows.WriteFile(client, message, &n, nil); err != nil || n != uint32(len(message)) {
					t.Fatalf("fixture write: %d %v", n, err)
				}
			}
			if tc.mode == "disconnect" {
				if err := windows.CloseHandle(client); err != nil {
					t.Fatal(err)
				}
				client = windows.InvalidHandle
			}
			if tc.mode == "cancel" {
				cancel()
			}
			inspections := 0
			inspect := func() error {
				inspections++
				return fixtureCallerIdentity(pipe, expected)
			}
			if previous != nil {
				if err := previous.inspect(ctx, generation, inspect); !errors.Is(err, errFixtureStale) {
					t.Fatalf("previous receipt: %v", err)
				}
			}
			receipt, consumed, err := readImpersonationFixture(ctx, pipe, generation)
			if tc.mode == "partial" && consumed != len(message) {
				t.Fatalf("partial input consumed=%d, want %d", consumed, len(message))
			}
			if tc.mode == "empty" && consumed != 0 {
				t.Fatalf("empty session consumed=%d", consumed)
			}
			if err == nil {
				if tc.mode == "cancel-after-read" {
					cancel()
				}
				err = receipt.inspect(ctx, generation, inspect)
				previous = receipt
			} else if receipt != nil {
				t.Fatal("failed read produced evidence")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			wantInspections := 0
			if tc.want == nil {
				wantInspections = 1
			}
			if inspections != wantInspections {
				t.Fatalf("native inspections=%d, want %d", inspections, wantInspections)
			}
			if receipt != nil {
				if err := receipt.inspect(ctx, generation, inspect); !errors.Is(err, errFixtureStale) {
					t.Fatalf("duplicate receipt: %v", err)
				}
				if inspections != wantInspections {
					t.Fatal("duplicate receipt invoked native inspection")
				}
			}
		})
		if !ok {
			t.Fatal("fixture session failed; refusing server-instance reuse")
		}
	}
}

func TestFixtureReceiptRejectsInvalidConsumption(t *testing.T) {
	ctx := context.Background()
	calls := 0
	inspect := func() error {
		calls++
		return nil
	}
	var absent *fixtureReceipt
	fresh := &fixtureReceipt{generation: 1}
	consumed := &fixtureReceipt{generation: 1, consumed: true}
	for _, tc := range []struct {
		name       string
		receipt    *fixtureReceipt
		generation uint64
	}{
		{"nil", absent, 1},
		{"unconsumed_mismatch", fresh, 2},
		{"duplicate_same_generation", consumed, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.receipt.inspect(ctx, tc.generation, inspect); !errors.Is(err, errFixtureStale) {
				t.Fatalf("unexpected rejection: %v", err)
			}
			if calls != 0 {
				t.Fatal("rejection invoked identity inspection")
			}
		})
	}
	if fresh.consumed {
		t.Fatal("mismatched receipt was consumed")
	}
	if err := fresh.inspect(ctx, 1, inspect); err != nil || calls != 1 {
		t.Fatalf("positive control: calls=%d error=%v", calls, err)
	}
	if err := fresh.inspect(ctx, 1, inspect); !errors.Is(err, errFixtureStale) || calls != 1 {
		t.Fatalf("duplicate control: calls=%d error=%v", calls, err)
	}
}
