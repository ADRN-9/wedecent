//go:build !windows

package testutil

import "os"

func securePrivateStateDir(path string) error {
	return os.Chmod(path, 0o700)
}
