package trust

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

func RotatePairingSecret(dir string) (string, error) {
	// The platform implementation binds this compatibility API to the
	// current process identity; Windows never treats a missing SID as trust.
	return rotatePairingSecretForCurrentProcess(dir)
}

// RotatePairingSecretForService authorizes the configured Windows service SID
// during elevated installation. Runtime operations continue to authorize the
// actual process-token SID, never this installer-supplied value.
func RotatePairingSecretForService(dir, serviceSID string) (string, error) {
	if strings.TrimSpace(serviceSID) == "" {
		return "", errors.New("service SID is required")
	}
	return rotatePairingSecret(dir, serviceSID)
}

func rotatePairingSecret(dir, serviceSID string) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	if err := rotatePairingSecretFileForService(dir, secret, serviceSID); err != nil {
		return "", err
	}
	return secret, nil
}

// ConsumePairingSecret atomically verifies and consumes the pairing secret.
// It is the only supported authorization operation; checking and consuming
// in separate calls would reintroduce a single-use race.
func ConsumePairingSecret(dir, secret string) (bool, error) {
	return consumePairingSecretFile(dir, secret)
}
