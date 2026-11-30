package trust

import (
	"crypto/rand"
	"encoding/base64"
)

func RotatePairingSecret(dir string) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	if err := rotatePairingSecretFile(dir, secret); err != nil {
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
