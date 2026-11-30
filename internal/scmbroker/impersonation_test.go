package scmbroker

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"testing"
)

func TestWithImpersonationAlwaysReverts(t *testing.T) {
	reverted := false
	authorized, err := withImpersonation(
		func() error { return nil },
		func() error { return nil },
		func() error { reverted = true; return nil },
		func() (bool, error) { return true, nil },
	)
	if err != nil || !authorized || !reverted {
		t.Fatalf("authorized=%v reverted=%v err=%v", authorized, reverted, err)
	}
}

func TestWithImpersonationRevertsAfterAuthorizationError(t *testing.T) {
	wantErr := errors.New("authorization failed")
	reverted := false
	authorized, err := withImpersonation(
		func() error { return nil },
		func() error { return nil },
		func() error { reverted = true; return nil },
		func() (bool, error) { return false, wantErr },
	)
	if authorized || !reverted || !errors.Is(err, wantErr) {
		t.Fatalf("authorized=%v reverted=%v err=%v", authorized, reverted, err)
	}
}

func TestWithImpersonationReversionFailureTerminatesProcess(t *testing.T) {
	if os.Getenv("WD_TEST_REVERT_FATAL") == "1" {
		_, _ = withImpersonation(
			func() error { return nil },
			func() error { return nil },
			func() error { return errors.New("revert failed") },
			func() (bool, error) { return true, nil },
		)
		os.Exit(99)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWithImpersonationReversionFailureTerminatesProcess$")
	cmd.Env = append(os.Environ(), "WD_TEST_REVERT_FATAL=1")
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 70 {
		t.Fatalf("expected fatal containment exit 70, got %v", err)
	}
}

func TestWithImpersonationRevertsDuringPanic(t *testing.T) {
	reverted := false
	func() {
		defer func() {
			if recover() != "authorization panic" {
				t.Error("expected authorization panic")
			}
		}()
		_, _ = withImpersonation(
			func() error { return nil },
			func() error { return nil },
			func() error { reverted = true; return nil },
			func() (bool, error) { panic("authorization panic") },
		)
	}()
	if !reverted {
		t.Fatal("panic bypassed reversion")
	}
}

func TestWithImpersonationRevertsIfImpersonationFails(t *testing.T) {
	wantErr := errors.New("impersonation failed")
	reverted := false
	authorized, err := withImpersonation(
		func() error { return nil },
		func() error { return wantErr },
		func() error { reverted = true; return nil },
		func() (bool, error) { return true, nil },
	)
	if authorized || !reverted || !errors.Is(err, wantErr) {
		t.Fatalf("authorized=%v reverted=%v err=%v", authorized, reverted, err)
	}
}

func TestImpersonationFatalContexts(t *testing.T) {
	mode := os.Getenv("WD_TEST_FATAL_CONTEXT")
	if mode != "" {
		checks := 0
		check := func() error {
			checks++
			if mode == "initial-panic" || (mode == "post-panic" && checks == 2) {
				panic("verification panic")
			}
			if mode == "check-goexit" || (mode == "post-goexit" && checks == 2) {
				runtime.Goexit()
			}
			if mode == "preexisting" || (mode == "postcheck" && checks == 2) {
				return errors.New("unexpected impersonation")
			}
			return nil
		}
		_, _ = withImpersonation(check, func() error {
			if mode == "partial" {
				return errors.New("partial setup")
			}
			return nil
		}, func() error {
			if mode == "revert-goexit" {
				runtime.Goexit()
			}
			if mode == "revert-panic" {
				panic("revert panic")
			}
			if mode == "partial" {
				return errors.New("partial setup cleanup failed")
			}
			return nil
		}, func() (bool, error) { return false, nil })
		os.Exit(99)
	}
	for _, mode := range []string{"preexisting", "postcheck", "revert-panic", "partial", "initial-panic", "post-panic", "check-goexit", "post-goexit", "revert-goexit"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestImpersonationFatalContexts$")
			cmd.Env = append(os.Environ(), "WD_TEST_FATAL_CONTEXT="+mode)
			var exitErr *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 70 {
				t.Fatalf("expected fatal containment exit 70, got %v", err)
			}
		})
	}
}

func TestImpersonationSetupPanicCleansUp(t *testing.T) {
	reverted := false
	func() {
		defer func() {
			if recover() != "setup panic" {
				t.Error("expected setup panic")
			}
		}()
		_, _ = withImpersonation(func() error { return nil }, func() error {
			panic("setup panic")
		}, func() error {
			reverted = true
			return nil
		}, func() (bool, error) { return false, nil })
	}()
	if !reverted {
		t.Fatal("setup panic bypassed cleanup")
	}
}
