package session

import (
	"crypto/tls"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wedecent.com/wedecent/internal/identity"
	"wedecent.com/wedecent/internal/protocol"
	"wedecent.com/wedecent/internal/testutil"
	"wedecent.com/wedecent/internal/trust"
)

func TestConcurrentTLSPairingRedeemsSecretOnce(t *testing.T) {
	stateDir := testutil.PrivateStateDir(t)
	serverID, err := identity.Ensure(testutil.PrivateStateDir(t), "server")
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := identity.Ensure(testutil.PrivateStateDir(t), "client")
	if err != nil {
		t.Fatal(err)
	}
	serverFingerprint, err := identity.FingerprintPublicKey(serverID.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	store, err := trust.Open(filepath.Join(stateDir, "trusted-clients.json"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := trust.RotatePairingSecret(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Identity: serverID, Trust: store, StateDir: stateDir}

	const attempts = 2
	start := make(chan struct{})
	handshakes := make(chan error, attempts)
	var wg sync.WaitGroup
	var successes atomic.Int32
	var failures atomic.Int32
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			clientSide, serverSide := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				server.ServeConn(serverSide)
			}()
			conn := tls.Client(clientSide, identity.ClientTLS(clientID, serverFingerprint))
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := conn.Handshake(); err != nil {
				failures.Add(1)
				handshakes <- err
				return
			}
			handshakes <- nil
			payload, err := protocol.JSON(protocol.PairRequest{
				PairingSecret: secret,
				ClientID:      clientID.ID,
				ClientName:    clientID.Name,
			})
			if err != nil {
				failures.Add(1)
				return
			}
			<-start
			if err := protocol.WriteFrame(conn, protocol.Frame{Type: protocol.TypePairRequest, Payload: payload}); err != nil {
				failures.Add(1)
				return
			}
			frame, err := protocol.ReadFrame(conn)
			if err != nil {
				failures.Add(1)
				return
			}
			switch frame.Type {
			case protocol.TypePairResponse:
				successes.Add(1)
			case protocol.TypeError:
			default:
				failures.Add(1)
			}
			_ = conn.Close()
			<-done
		}()
	}
	var handshakeErr error
	for i := 0; i < attempts; i++ {
		if err := <-handshakes; err != nil && handshakeErr == nil {
			handshakeErr = err
		}
	}
	close(start)
	wg.Wait()
	if handshakeErr != nil {
		t.Fatalf("TLS handshake failed: %v", handshakeErr)
	}
	if got := successes.Load(); got != 1 {
		t.Fatalf("successful TLS pairings = %d, want exactly 1", got)
	}
	if got := failures.Load(); got != 0 {
		t.Fatalf("TLS pairing transport failures = %d, want 0", got)
	}
}
