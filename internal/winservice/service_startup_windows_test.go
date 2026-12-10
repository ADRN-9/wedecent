//go:build windows

package winservice

import (
	"errors"
	"reflect"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestServiceMainNameUsesSCMArgument(t *testing.T) {
	name, err := windows.UTF16PtrFromString(testServiceName)
	if err != nil {
		t.Fatal(err)
	}
	argv := [1]*uint16{name}
	got, err := serviceMainServiceName(1, uintptr(unsafe.Pointer(&argv[0])))
	runtime.KeepAlive(argv)
	if err != nil {
		t.Fatal(err)
	}
	if got != testServiceName {
		t.Fatalf("SCM service name = %q, want %q", got, testServiceName)
	}
}

func TestServiceMainNameRejectsMissingArguments(t *testing.T) {
	for _, tc := range []struct {
		name string
		argc uintptr
		argv uintptr
	}{
		{name: "no arguments"},
		{name: "null argument vector", argc: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := serviceMainServiceName(tc.argc, tc.argv); err == nil {
				t.Fatal("missing SCM service name was accepted")
			}
		})
	}
}

func TestValidateServiceMainNameRejectsSubstitution(t *testing.T) {
	if err := validateServiceMainName("wedecentagent", testServiceName); err != nil {
		t.Fatalf("case-insensitive SCM service name rejected: %v", err)
	}
	if err := validateServiceMainName("OtherService", testServiceName); err == nil {
		t.Fatal("substituted SCM service name was accepted")
	}
	if err := validateServiceMainName("", testServiceName); err == nil {
		t.Fatal("empty SCM service name was accepted")
	}
}

func TestRunServicePreflightOrdersIdentityBeforeControls(t *testing.T) {
	type statusCall struct {
		state    uint32
		controls uint32
	}
	var events []string
	var statuses []statusCall
	report := func(state, controls, _ uint32) error {
		statuses = append(statuses, statusCall{state: state, controls: controls})
		events = append(events, "status")
		return nil
	}
	preflight := func() error {
		events = append(events, "identity")
		return nil
	}
	if err := runServicePreflight(report, preflight); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, []string{"status", "identity", "status"}) {
		t.Fatalf("callback order = %v", events)
	}
	want := []statusCall{
		{state: serviceRunning, controls: 0},
		{state: serviceRunning, controls: serviceAcceptStop | serviceAcceptShutdown},
	}
	if !reflect.DeepEqual(statuses, want) {
		t.Fatalf("SCM status sequence = %#v, want %#v", statuses, want)
	}
}

func TestRunServicePreflightFailureReportsStoppedAndNeverAcceptsControls(t *testing.T) {
	preflightErr := errors.New("identity rejected")
	var statuses []struct {
		state    uint32
		controls uint32
	}
	report := func(state, controls, _ uint32) error {
		statuses = append(statuses, struct {
			state    uint32
			controls uint32
		}{state: state, controls: controls})
		return nil
	}
	err := runServicePreflight(report, func() error { return preflightErr })
	if !errors.Is(err, preflightErr) {
		t.Fatalf("preflight error = %v, want %v", err, preflightErr)
	}
	if len(statuses) != 2 ||
		statuses[0].state != serviceRunning || statuses[0].controls != 0 ||
		statuses[1].state != serviceStopped || statuses[1].controls != 0 {
		t.Fatalf("SCM status sequence after failed preflight = %#v", statuses)
	}
}

func TestRunServicePreflightStatusFailureSkipsIdentityAndStops(t *testing.T) {
	statusErr := errors.New("SetServiceStatus failed")
	var states []uint32
	identityCalled := false
	report := func(state, _, _ uint32) error {
		states = append(states, state)
		if len(states) == 1 && state == serviceRunning {
			return statusErr
		}
		return nil
	}
	err := runServicePreflight(report, func() error {
		identityCalled = true
		return nil
	})
	if !errors.Is(err, statusErr) {
		t.Fatalf("status error = %v, want %v", err, statusErr)
	}
	if identityCalled {
		t.Fatal("identity callback ran after SCM status reporting failed")
	}
	if !reflect.DeepEqual(states, []uint32{serviceRunning, serviceStopped}) {
		t.Fatalf("SCM status sequence = %v, want running failure then stopped cleanup", states)
	}
}

func TestVerifyCurrentServiceSIDRejectsStatusTypeAndSecondObservationChanges(t *testing.T) {
	tests := []struct {
		name       string
		closeCalls int
		mutate     func(*fakeServiceIdentityOps)
	}{
		{
			name:   "status reports shared process",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].statusServiceType = 0x20
			},
		},
		{
			name:       "status service type changes",
			closeCalls: 1,
			mutate:     func(ops *fakeServiceIdentityOps) {
				ops.observations[1].statusServiceType = 0x20
			},
		},
		{
			name:       "binary path changes between observations",
			closeCalls: 1,
			mutate:     func(ops *fakeServiceIdentityOps) {
				ops.observations[1].binaryPathName = windows.ComposeCommandLine([]string{"C:\\Windows\\System32\\cmd.exe"})
			},
		},
		{
			name:       "service type changes between observations",
			closeCalls: 1,
			mutate:     func(ops *fakeServiceIdentityOps) {
				ops.observations[1].serviceType = 0x20
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newFakeServiceIdentityOps()
			tc.mutate(ops)
			if err := verifyCurrentServiceIdentity(testServiceName, testServiceSID, testServiceBinary, testServicePID, ops); err == nil {
				t.Fatal("changed SCM identity observation was accepted")
			}
			if ops.closeCalls != tc.closeCalls {
				t.Fatalf("retained process handles closed = %d, want %d", ops.closeCalls, tc.closeCalls)
			}
		})
	}
}

func TestVerifyCurrentServiceSIDClosesRetainedProcessAfterTermination(t *testing.T) {
	ops := newFakeServiceIdentityOps()
	ops.runningResults = []bool{true, false}
	if err := verifyCurrentServiceIdentity(testServiceName, testServiceSID, testServiceBinary, testServicePID, ops); err == nil {
		t.Fatal("process termination during verification was accepted")
	}
	if ops.closeCalls != 1 {
		t.Fatalf("retained process handles closed = %d, want 1", ops.closeCalls)
	}
}

func TestServiceReadyRequiresVerifiedControlAcceptance(t *testing.T) {
	if serviceReady(serviceStatusProcess{CurrentState: serviceRunning}) {
		t.Fatal("service was considered ready before identity controls were enabled")
	}
	if !serviceReady(serviceStatusProcess{
		CurrentState:     serviceRunning,
		ControlsAccepted: serviceAcceptStop | serviceAcceptShutdown,
	}) {
		t.Fatal("verified service with accepted controls was not considered ready")
	}
}
