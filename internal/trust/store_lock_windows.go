//go:build windows

package trust

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func lockStoreFile(path string) (func(), error) {
	dir, err := resolveWindowsStateDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	dirHandle, err := openSecureStateDir(dir, true, nil)
	if err != nil {
		return nil, err
	}
	unlock, err := lockWindowsFile(filepath.Join(dir, filepath.Base(path)+".lock"), nil)
	if err != nil {
		_ = windows.CloseHandle(dirHandle)
		return nil, fmt.Errorf("lock trust store: %w", err)
	}
	return func() {
		unlock()
		_ = windows.CloseHandle(dirHandle)
	}, nil
}
