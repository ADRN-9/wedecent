//go:build !windows

package trust

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func lockStoreFile(path string) (func(), error) {
	dirfd, err := openSecureStateDir(filepath.Dir(path), true)
	if err != nil {
		return nil, err
	}
	unlock, err := lockFileAt(dirfd, filepath.Base(path)+".lock")
	if err != nil {
		_ = unix.Close(dirfd)
		return nil, fmt.Errorf("lock trust store: %w", err)
	}
	return func() {
		unlock()
		_ = unix.Close(dirfd)
	}, nil
}
