//go:build !windows

package trust

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openSecureStateDir(path string, create bool) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return -1, fmt.Errorf("resolve state directory parent: %w", err)
	}
	abs = filepath.Join(parent, filepath.Base(abs))
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(abs), string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr == unix.ENOENT && create && i == len(parts)-1 {
			if err := unix.Mkdirat(fd, part, 0o700); err != nil && err != unix.EEXIST {
				_ = unix.Close(fd)
				return -1, err
			}
			next, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		}
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, fmt.Errorf("open state directory component %q: %w", part, openErr)
		}
		fd = next
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("state directory security check failed (uid=%d euid=%d mode=%#o type=%#o)", st.Uid, os.Geteuid(), st.Mode&0o777, st.Mode&unix.S_IFMT)
	}
	return fd, nil
}

func lockFileAt(dirfd int, name string) (func(), error) {
	fd, err := unix.Openat(dirfd, name, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 || st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("state lock must be a private regular file owned by the current user")
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lock state file: %w", err)
	}
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
	}, nil
}

func rotatePairingSecretForCurrentProcess(dir string) (string, error) {
	return rotatePairingSecret(dir, "")
}

func rotatePairingSecretFileForService(dir, secret, serviceSID string) error {
	if strings.TrimSpace(serviceSID) != "" {
		return fmt.Errorf("service SID authorization is only supported on Windows")
	}
	return rotatePairingSecretFile(dir, secret)
}

func rotatePairingSecretFile(dir string, secret string) error {
	dirfd, err := openSecureStateDir(dir, true)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	unlock, err := lockFileAt(dirfd, "pairing-secret.sha256.lock")
	if err != nil {
		return err
	}
	defer unlock()

	if err := validateExistingPairingSecretAt(dirfd); err != nil {
		return err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpName := ".pairing-secret-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dirfd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = unix.Close(fd)
		if !ok {
			_ = unlinkStateEntry(dirfd, tmpName)
		}
	}()
	data := []byte(HashSecret(secret) + "\n")
	n, writeErr := unix.Write(fd, data)
	if writeErr != nil {
		return writeErr
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	if err := unix.Close(fd); err != nil {
		return err
	}
	fd = -1
	if err := unix.Renameat(dirfd, tmpName, dirfd, "pairing-secret.sha256"); err != nil {
		return err
	}
	if err := unix.Fsync(dirfd); err != nil {
		return fmt.Errorf("sync state directory after secret rotation: %w", err)
	}
	ok = true
	return nil
}

func consumePairingSecretFile(dir string, secret string) (bool, error) {
	dirfd, err := openSecureStateDir(dir, false)
	if err != nil {
		return false, err
	}
	defer unix.Close(dirfd)
	unlock, err := lockFileAt(dirfd, "pairing-secret.sha256.lock")
	if err != nil {
		return false, err
	}
	defer unlock()

	fd, err := unix.Openat(dirfd, "pairing-secret.sha256", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > 128 {
		_ = unix.Close(fd)
		return false, fmt.Errorf("pairing secret state must be a private regular file owned by the current user")
	}
	f := os.NewFile(uintptr(fd), "pairing-secret.sha256")
	data, readErr := io.ReadAll(io.LimitReader(f, 129))
	_ = f.Close()
	if readErr != nil {
		return false, readErr
	}
	if len(data) > 128 {
		return false, fmt.Errorf("pairing secret state exceeds maximum size")
	}
	if !SecretMatches(strings.TrimSpace(string(data)), secret) {
		return false, nil
	}
	if err := unlinkStateEntry(dirfd, "pairing-secret.sha256"); err != nil {
		return false, fmt.Errorf("consume pairing secret: %w", err)
	}
	if err := unix.Fsync(dirfd); err != nil {
		return false, fmt.Errorf("sync state directory after secret consumption: %w", err)
	}
	return true, nil
}

func unlinkStateEntry(dirfd int, name string) error {
	return unix.Unlinkat(dirfd, name, 0)
}

func validateExistingPairingSecretAt(dirfd int) error {
	fd, err := unix.Openat(dirfd, "pairing-secret.sha256", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > 128 {
		return fmt.Errorf("existing pairing secret state must be a private regular file owned by the current user")
	}
	return nil
}
