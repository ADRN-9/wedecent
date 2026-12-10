//go:build !windows

package trust

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func readStoreFile(path string) ([]byte, error) {
	dirfd, err := openSecureStateDir(filepath.Dir(path), false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	defer unix.Close(dirfd)

	fd, err := unix.Openat(
		dirfd,
		filepath.Base(path),
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG ||
		info.Uid != uint32(os.Geteuid()) ||
		info.Mode&0o077 != 0 ||
		info.Nlink != 1 ||
		info.Size <= 0 || info.Size > maxStoreSize {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("trust store must be a private, bounded, single-link regular file owned by the current user")
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap trust store file descriptor")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxStoreSize+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) == 0 || len(data) > maxStoreSize {
		return nil, fmt.Errorf("trust store has an invalid size")
	}
	return data, nil
}

func replaceStoreFile(source, destination string) error {
	if err := os.Rename(source, destination); err != nil {
		return err
	}

	directories := []string{filepath.Dir(destination)}
	sourceDir := filepath.Dir(source)
	if filepath.Clean(sourceDir) != filepath.Clean(directories[0]) {
		directories = append(directories, sourceDir)
	}
	for _, path := range directories {
		dir, err := os.Open(path)
		if err != nil {
			return &storePublicationError{
				state: storePublished,
				err:   fmt.Errorf("trust store was published but parent directory %s could not be opened for sync: %w", path, err),
			}
		}
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if syncErr != nil {
			return &storePublicationError{
				state: storePublished,
				err:   fmt.Errorf("trust store was published but parent directory %s could not be synchronized: %w", path, syncErr),
			}
		}
		if closeErr != nil {
			return &storePublicationError{
				state: storePublished,
				err:   fmt.Errorf("trust store was published but parent directory %s close failed: %w", path, closeErr),
			}
		}
	}
	return nil
}
