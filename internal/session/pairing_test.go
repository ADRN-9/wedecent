package session

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"wedecent.com/wedecent/internal/identity"
	"wedecent.com/wedecent/internal/protocol"
	"wedecent.com/wedecent/internal/testutil"
	"wedecent.com/wedecent/internal/trust"
)

func TestPairingRejectsMismatchedDeviceIdentityWithoutConsumingSecret(t *testing.T) {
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
	clientSide, serverSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.ServeConn(serverSide)
	}()

	conn := tls.Client(clientSide, identity.ClientTLS(clientID, serverFingerprint))
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	payload, err := protocol.JSON(protocol.PairRequest{
		ClientID:      "wd_aaaaaaaaaaaaaaaa",
		ClientName:    "mismatch",
		PairingSecret: secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(conn, protocol.Frame{Type: protocol.TypePairRequest, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Type != protocol.TypeError {
		t.Fatalf("response type = %d, want TypeError", frame.Type)
	}
	var response protocol.Error
	if err := protocol.ParseJSON(frame.Payload, &response); err != nil {
		t.Fatal(err)
	}
	if response.Code != "pairing_denied" {
		t.Fatalf("error code = %q, want pairing_denied", response.Code)
	}
	_ = conn.Close()
	<-done

	consumed, err := trust.ConsumePairingSecret(stateDir, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !consumed {
		t.Fatal("mismatched device identity consumed the pairing secret")
	}
}
