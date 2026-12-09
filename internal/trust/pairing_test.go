package trust

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"wedecent.com/wedecent/internal/testutil"
)

func TestConsumePairingSecretConcurrentSingleUse(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	secret, err := RotatePairingSecret(dir)
	if err != nil {
		t.Fatal(err)
	}

	const attempts = 64
	start := make(chan struct{})
	var successes atomic.Int32
	var failures atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := ConsumePairingSecret(dir, secret)
			if err != nil {
				failures.Add(1)
				return
			}
			if ok {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Fatalf("successful redemptions = %d, want exactly 1", got)
	}
	if got := failures.Load(); got != 0 {
		t.Fatalf("redemption errors = %d, want 0", got)
	}

	ok, err := ConsumePairingSecret(dir, secret)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("pairing secret was redeemable after reopening state")
	}
}

func TestConsumePairingSecretRejectsInvalidAndMissingSecrets(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	secret, err := RotatePairingSecret(dir)
	if err != nil {
		t.Fatal(err)
	}

	if ok, err := ConsumePairingSecret(dir, "not-the-secret"); err != nil || ok {
		t.Fatalf("invalid secret result = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := ConsumePairingSecret(dir, secret); err != nil || !ok {
		t.Fatalf("valid secret result = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := ConsumePairingSecret(dir, secret); err != nil || ok {
		t.Fatalf("reused secret result = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestConsumePairingSecretFailsClosedOnPersistenceErrors(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	path := filepath.Join(dir, "pairing-secret.sha256")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := ConsumePairingSecret(dir, "anything"); err == nil || ok {
		t.Fatalf("directory-backed secret state result = (%v, %v), want error", ok, err)
	}
}

func TestConsumePairingSecretRejectsMalformedState(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	if _, err := RotatePairingSecret(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pairing-secret.sha256")
	// Overwrite an already protected file so this test reaches content parsing.
	if err := os.WriteFile(path, []byte("not-a-sha256-hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := ConsumePairingSecret(dir, "candidate"); err != nil || ok {
		t.Fatalf("malformed state result = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestConsumedSecretStaysConsumedWhenTrustPersistenceFails(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	secret, err := RotatePairingSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "trusted-clients.json")
	store, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storePath, 0o700); err != nil {
		t.Fatal(err)
	}

	consumed, err := ConsumePairingSecret(dir, secret)
	if err != nil || !consumed {
		t.Fatalf("consume result = (%v, %v), want (true, nil)", consumed, err)
	}
	if err := store.Put(Peer{ID: "wd_aaaaaaaaaaaaaaaa", Name: "client", Fingerprint: "SHA256:test"}); err == nil {
		t.Fatal("trust persistence unexpectedly succeeded")
	}
	if consumed, err := ConsumePairingSecret(dir, secret); err != nil || consumed {
		t.Fatalf("secret after trust persistence failure = (%v, %v), want (false, nil)", consumed, err)
	}
}
