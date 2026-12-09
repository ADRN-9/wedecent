package trust

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"wedecent.com/wedecent/internal/testutil"
)

func TestPairingSecretConsumeSubprocessHelper(t *testing.T) {
	dir := os.Getenv("WEDECENT_PAIRING_TEST_DIR")
	if dir == "" {
		return
	}
	secret := os.Getenv("WEDECENT_PAIRING_TEST_SECRET")
	result := os.Getenv("WEDECENT_PAIRING_TEST_RESULT")
	mode := os.Getenv("WEDECENT_PAIRING_TEST_MODE")
	if _, err := fmt.Fprintln(os.Stdout, "READY"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdin.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	value := "0"
	switch mode {
	case "rotate":
		rotated, err := RotatePairingSecret(dir)
		if err != nil {
			t.Fatal(err)
		}
		value = rotated
	default:
		ok, err := ConsumePairingSecret(dir, secret)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			value = "1"
		}
	}
	if err := os.WriteFile(result, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConsumePairingSecretConcurrentProcessesSingleUse(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	secret, err := RotatePairingSecret(dir)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 12
	type child struct {
		cmd   *exec.Cmd
		stdin interface{ Write([]byte) (int, error) }
		ready *bufio.Reader
		out   string
	}
	children := make([]child, 0, workers)
	for i := 0; i < workers; i++ {
		out := filepath.Join(dir, "result-"+strconv.Itoa(i))
		cmd := exec.Command(os.Args[0], "-test.run=^TestPairingSecretConsumeSubprocessHelper$")
		cmd.Env = append(os.Environ(),
			"WEDECENT_PAIRING_TEST_DIR="+dir,
			"WEDECENT_PAIRING_TEST_SECRET="+secret,
			"WEDECENT_PAIRING_TEST_RESULT="+out,
		)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		children = append(children, child{cmd: cmd, stdin: stdin, ready: bufio.NewReader(stdout), out: out})
	}
	for _, child := range children {
		line, err := child.ready.ReadString('\n')
		if err != nil || line != "READY\n" {
			t.Fatalf("subprocess readiness = %q, err=%v", line, err)
		}
	}
	for _, child := range children {
		if _, err := child.stdin.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	successes := 0
	for _, child := range children {
		if err := child.cmd.Wait(); err != nil {
			t.Fatalf("child process failed: %v", err)
		}
		data, err := os.ReadFile(child.out)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) == "1" {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful subprocess redemptions = %d, want 1", successes)
	}
	if ok, err := ConsumePairingSecret(dir, secret); err != nil || ok {
		t.Fatalf("redemption after all child processes exited = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestPairingSecretConcurrentRotationAndRedemption(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	oldSecret, err := RotatePairingSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var newSecret string
	var rotateErr, consumeErr error
	var consumed bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		newSecret, rotateErr = RotatePairingSecret(dir)
	}()
	go func() {
		defer wg.Done()
		<-start
		consumed, consumeErr = ConsumePairingSecret(dir, oldSecret)
	}()
	close(start)
	wg.Wait()
	if rotateErr != nil || consumeErr != nil {
		t.Fatalf("rotation error=%v redemption error=%v", rotateErr, consumeErr)
	}
	_ = consumed // Both valid lock orderings are acceptable; the rotated secret must be current.
	if ok, err := ConsumePairingSecret(dir, newSecret); err != nil || !ok {
		t.Fatalf("newly rotated secret result=(%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := ConsumePairingSecret(dir, newSecret); err != nil || ok {
		t.Fatalf("rotated secret reuse result=(%v,%v), want (false,nil)", ok, err)
	}
}

func TestPairingSecretIndependentProcessesRotateVersusRedeem(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	oldSecret, err := RotatePairingSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	type child struct {
		cmd   *exec.Cmd
		stdin interface{ Write([]byte) (int, error) }
		ready *bufio.Reader
		out   string
	}
	startChild := func(mode, name string) child {
		t.Helper()
		out := filepath.Join(dir, name)
		cmd := exec.Command(os.Args[0], "-test.run=^TestPairingSecretConsumeSubprocessHelper$")
		cmd.Env = append(os.Environ(),
			"WEDECENT_PAIRING_TEST_DIR="+dir,
			"WEDECENT_PAIRING_TEST_SECRET="+oldSecret,
			"WEDECENT_PAIRING_TEST_RESULT="+out,
			"WEDECENT_PAIRING_TEST_MODE="+mode,
		)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return child{cmd: cmd, stdin: stdin, ready: bufio.NewReader(stdout), out: out}
	}
	children := []child{
		startChild("rotate", "rotated-secret"),
		startChild("consume", "redeemed-result"),
	}
	for _, child := range children {
		line, err := child.ready.ReadString('\n')
		if err != nil || line != "READY\n" {
			t.Fatalf("subprocess readiness = %q, err=%v", line, err)
		}
	}
	var release sync.WaitGroup
	release.Add(len(children))
	for _, worker := range children {
		go func(worker child) {
			defer release.Done()
			if _, err := worker.stdin.Write([]byte{1}); err != nil {
				t.Errorf("release subprocess: %v", err)
			}
		}(worker)
	}
	release.Wait()
	var rotatedSecret string
	for i, child := range children {
		if err := child.cmd.Wait(); err != nil {
			t.Fatalf("child process %d failed: %v", i, err)
		}
		data, err := os.ReadFile(child.out)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			rotatedSecret = string(data)
		} else if string(data) != "0" && string(data) != "1" {
			t.Fatalf("redemption subprocess result = %q", data)
		}
	}
	if len(rotatedSecret) < 32 {
		t.Fatalf("rotation subprocess returned invalid secret length %d", len(rotatedSecret))
	}
	if ok, err := ConsumePairingSecret(dir, rotatedSecret); err != nil || !ok {
		t.Fatalf("rotated secret redemption = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := ConsumePairingSecret(dir, rotatedSecret); err != nil || ok {
		t.Fatalf("rotated secret reuse = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestPairingTrustLifecycleAsServiceAccount(t *testing.T) {
	dir := os.Getenv("WEDECENT_SERVICE_STATE_DIR")
	if dir == "" {
		t.Skip("service-account integration is enabled only by the Windows installer CI harness")
	}
	secretPath := os.Getenv("WEDECENT_SERVICE_PAIRING_SECRET_FILE")
	if secretPath == "" {
		t.Fatal("installer-generated pairing secret file was not supplied to the service-account test")
	}
	secretBytes, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read installer-generated pairing secret handoff: %v", err)
	}
	secret := strings.TrimSpace(string(secretBytes))
	if secret == "" {
		t.Fatal("installer-generated pairing secret handoff was empty")
	}
	if err := os.Remove(secretPath); err != nil {
		t.Fatalf("remove pairing secret handoff: %v", err)
	}
	if ok, err := ConsumePairingSecret(dir, secret); err != nil || !ok {
		t.Fatalf("installer-generated pairing redemption = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := ConsumePairingSecret(dir, secret); err != nil || ok {
		t.Fatalf("installer-generated pairing replay = (%v, %v), want (false, nil)", ok, err)
	}
	storePath := filepath.Join(dir, "trusted-clients.json")
	store, err := Open(storePath)
	if err != nil {
		t.Fatalf("open service trust store: %v", err)
	}
	peer := Peer{ID: "wd_bbbbbbbbbbbbbbbb", Fingerprint: "SHA256:" + strings.Repeat("A", 64)}
	if err := store.Put(peer); err != nil {
		t.Fatalf("persist service trust: %v", err)
	}
	if got, ok := store.Get(peer.ID); !ok || got.Fingerprint != peer.Fingerprint {
		t.Fatalf("persisted service trust = (%+v, %v)", got, ok)
	}
	// Reopen the exact service store path to prove durable persistence.
	reopened, err := Open(storePath)
	if err != nil {
		t.Fatalf("reopen service trust store: %v", err)
	}
	if got, ok := reopened.Get(peer.ID); !ok || got.Fingerprint != peer.Fingerprint {
		t.Fatalf("reopened service trust = (%+v, %v)", got, ok)
	}
	if removed, err := reopened.Delete(peer.ID); err != nil || !removed {
		t.Fatalf("revoke service trust = (%v, %v), want (true, nil)", removed, err)
	}
	finalStore, err := Open(storePath)
	if err != nil {
		t.Fatalf("reopen service trust store after revocation: %v", err)
	}
	if _, ok := finalStore.Get(peer.ID); ok {
		t.Fatal("revoked service trust remained present after reopening")
	}
}
