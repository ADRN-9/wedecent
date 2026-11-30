package trust

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func RotatePairingSecret(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	path := filepath.Join(dir, "pairing-secret.sha256")
	unlock, err := lockStoreFile(path)
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := os.WriteFile(path, []byte(HashSecret(secret)+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return "", err
	}
	return secret, nil
}

// ConsumePairingSecret atomically verifies and removes the pairing secret.
// The file lock serializes redemption across goroutines and processes.
func ConsumePairingSecret(dir, secret string) (bool, error) {
	path := filepath.Join(dir, "pairing-secret.sha256")
	unlock, err := lockStoreFile(path)
	if err != nil {
		return false, err
	}
	defer unlock()

	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128 {
		return false, fmt.Errorf("invalid pairing secret state file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if !SecretMatches(strings.TrimSpace(string(data)), secret) {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, fmt.Errorf("consume pairing secret: %w", err)
	}
	return true, nil
}

func CheckPairingSecret(dir, secret string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, "pairing-secret.sha256"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return SecretMatches(strings.TrimSpace(string(data)), secret), nil
}
