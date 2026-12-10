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

func validateUnixStoreEntryAt(dirfd int, name string, allowMissing bool) error {
	fd, err := unix.Openat(
		dirfd,
		name,
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		if allowMissing && errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG ||
		info.Uid != uint32(os.Geteuid()) ||
		info.Mode&0o077 != 0 ||
		info.Nlink != 1 {
		return fmt.Errorf("trust store entry must be a private single-link regular file owned by the current user")
	}
	return nil
}

var syncUnixDirectoryCall = unix.Fsync

func replaceStoreFile(source, destination string) error {
	sourceDir := filepath.Clean(filepath.Dir(source))
	destinationDir := filepath.Clean(filepath.Dir(destination))
	if sourceDir != destinationDir {
		return fmt.Errorf("trust store replacement source and destination must share one directory")
	}
	dirfd, err := openSecureStateDir(destinationDir, false)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)

	sourceName := filepath.Base(source)
	destinationName := filepath.Base(destination)
	if sourceName == "." || sourceName == string(filepath.Separator) ||
		destinationName == "." || destinationName == string(filepath.Separator) {
		return fmt.Errorf("trust store replacement contains an invalid basename")
	}
	if err := validateUnixStoreEntryAt(dirfd, sourceName, false); err != nil {
		return fmt.Errorf("validate temporary trust store: %w", err)
	}
	if err := validateUnixStoreEntryAt(dirfd, destinationName, true); err != nil {
		return fmt.Errorf("validate existing trust store: %w", err)
	}
	if err := unix.Renameat(dirfd, sourceName, dirfd, destinationName); err != nil {
		return err
	}
	if err := validateUnixStoreEntryAt(dirfd, destinationName, false); err != nil {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store was published but resulting file validation failed: %w", err),
		}
	}
	if err := syncUnixDirectoryCall(dirfd); err != nil {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store was published but state directory synchronization failed: %w", err),
		}
	}
	return nil
}
