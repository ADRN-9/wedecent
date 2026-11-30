package scmbroker

import (
	"os"
	"runtime"
)

// withImpersonation terminates the broker if thread identity cannot be restored.
func withImpersonation(impersonate, revert func() error, authorize func() (bool, error)) (authorized bool, err error) {
	// Windows impersonation is thread-scoped; keep the goroutine on this OS thread
	// until RevertToSelf has completed.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := impersonate(); err != nil {
		return false, err
	}
	defer func() {
		if revertErr := revert(); revertErr != nil {
			// Never release a potentially impersonated thread to the Go scheduler.
			os.Exit(70)
		}
	}()
	return authorize()
}
