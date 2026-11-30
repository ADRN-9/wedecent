package scmbroker

import (
	"os"
	"runtime"
)

// requireCleanThreadOrExit is called only on a locked OS thread. A panic,
// Goexit, or error must terminate the process rather than release that thread.
func requireCleanThreadOrExit(check func() error) {
	completed := false
	defer func() {
		if !completed {
			os.Exit(70)
		}
	}()
	if check() != nil {
		os.Exit(70)
	}
	completed = true
}

// withImpersonation releases the OS thread only after successful reversion and
// independent confirmation of its clean security context.
func withImpersonation(check, impersonate, revert func() error, authorize func() (bool, error)) (bool, error) {
	runtime.LockOSThread()
	requireCleanThreadOrExit(check)
	defer func() {
		requireCleanThreadOrExit(revert)
		requireCleanThreadOrExit(check)
		runtime.UnlockOSThread()
	}()
	// Cleanup is registered before setup, including partial setup failures.
	if err := impersonate(); err != nil {
		return false, err
	}
	return authorize()
}
