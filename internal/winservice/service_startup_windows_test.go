//go:build windows

package winservice

import (
	"errors"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"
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


func TestServiceMainNameRejectsNullAndEmptySCMName(t *testing.T) {
	nullArgv := [1]*uint16{nil}
	if _, err := serviceMainServiceName(1, uintptr(unsafe.Pointer(&nullArgv[0]))); err == nil {
		t.Fatal("null SCM service-name pointer was accepted")
	}
	empty, err := windows.UTF16PtrFromString("")
	if err != nil {
		t.Fatal(err)
	}
	emptyArgv := [1]*uint16{empty}
	if _, err := serviceMainServiceName(1, uintptr(unsafe.Pointer(&emptyArgv[0]))); err == nil {
		t.Fatal("empty SCM service name was accepted")
	}
	runtime.KeepAlive(nullArgv)
	runtime.KeepAlive(emptyArgv)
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

func TestRunServicePreflightKeepsStartPendingUntilIdentitySucceeds(t *testing.T) {
	var events []string
	var statuses []uint32
	report := func(state, controls, _ uint32) error {
		statuses = append(statuses, state)
		if controls != 0 {
			t.Fatalf("controls %#x accepted during identity preflight", controls)
		}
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
	if !reflect.DeepEqual(statuses, []uint32{serviceStartPending, serviceStartPending}) {
		t.Fatalf("SCM status sequence = %v, want START_PENDING before and after identity verification", statuses)
	}
}

func TestRunServicePreflightFailureNeverReportsRunning(t *testing.T) {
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
	if len(statuses) != 1 || statuses[0].state != serviceStartPending || statuses[0].controls != 0 {
		t.Fatalf("SCM status sequence after failed preflight = %#v; RUNNING must not be reported", statuses)
	}
}

func TestRunServicePreflightStatusFailureSkipsIdentity(t *testing.T) {
	statusErr := errors.New("SetServiceStatus failed")
	var states []uint32
	identityCalled := false
	report := func(state, _, _ uint32) error {
		states = append(states, state)
		if len(states) == 1 && state == serviceStartPending {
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
	if !reflect.DeepEqual(states, []uint32{serviceStartPending}) {
		t.Fatalf("SCM status sequence = %v, want only START_PENDING failure", states)
	}
}

func TestServiceRunnerReportsRunningOnlyAfterReadyCallback(t *testing.T) {
	var reported []serviceStatus
	runner := &serviceRunner{
		statusHandle: 1,
		status: serviceStatus{
			ServiceType:  serviceWin32OwnProcess,
			CurrentState: serviceStartPending,
		},
		reportStatus: func(_ uintptr, status *serviceStatus) error {
			reported = append(reported, *status)
			return nil
		},
	}
	if serviceReady(runner.status) {
		t.Fatal("START_PENDING was considered ready")
	}
	if runner.readyReported {
		t.Fatal("service marked ready before application initialization")
	}
	if err := runner.reportRunning(); err != nil {
		t.Fatal(err)
	}
	if !runner.readyReported || len(reported) != 1 || !serviceReady(reported[0]) {
		t.Fatalf("ready transition = ready:%v statuses:%#v", runner.readyReported, reported)
	}
}


func TestServiceRunnerReportsStartupProgressOnlyWhilePending(t *testing.T) {
	var reported []serviceStatus
	runner := &serviceRunner{
		statusHandle: 1,
		status: serviceStatus{
			ServiceType:  serviceWin32OwnProcess,
			CurrentState: serviceStartPending,
		},
		reportStatus: func(_ uintptr, status *serviceStatus) error {
			reported = append(reported, *status)
			return nil
		},
	}
	if err := runner.reportStartProgress(); err != nil {
		t.Fatal(err)
	}
	if len(reported) != 1 || reported[0].CurrentState != serviceStartPending || reported[0].CheckPoint != 1 {
		t.Fatalf("startup progress status = %#v", reported)
	}
	if err := runner.reportRunning(); err != nil {
		t.Fatal(err)
	}
	if err := runner.reportStartProgress(); err == nil {
		t.Fatal("startup progress was accepted after RUNNING")
	}
	if len(reported) != 2 || reported[1].CurrentState != serviceRunning {
		t.Fatalf("post-readiness status publications = %#v", reported)
	}
}

func TestServiceRunnerReadyPublicationFailureKeepsStartPending(t *testing.T) {
	statusErr := errors.New("SetServiceStatus RUNNING failed")
	var reported []serviceStatus
	runner := &serviceRunner{
		statusHandle: 1,
		status: serviceStatus{
			ServiceType:  serviceWin32OwnProcess,
			CurrentState: serviceStartPending,
		},
		reportStatus: func(_ uintptr, status *serviceStatus) error {
			reported = append(reported, *status)
			if status.CurrentState == serviceRunning {
				return statusErr
			}
			return nil
		},
	}
	if err := runner.reportRunning(); !errors.Is(err, statusErr) {
		t.Fatalf("ready status error = %v, want %v", err, statusErr)
	}
	if runner.readyReported || runner.status.CurrentState != serviceStartPending {
		t.Fatalf("failed ready publication changed internal state: ready=%v state=%d", runner.readyReported, runner.status.CurrentState)
	}
	if got := runner.interrogate(); got != 0 {
		t.Fatalf("INTERROGATE returned %d", got)
	}
	if len(reported) != 2 || reported[1].CurrentState != serviceStartPending {
		t.Fatalf("INTERROGATE published stale readiness: %#v", reported)
	}
}

func TestVerifyCurrentServiceSIDRejectsServiceConfigurationChanges(t *testing.T) {
	tests := []struct {
		name       string
		closeCalls int
		mutate     func(*fakeServiceIdentityOps)
	}{
		{
			name: "service type is not own process",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].serviceType = 0x20
			},
		},
		{
			name:       "service type changes between observations",
			closeCalls: 1,
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[1].serviceType = 0x20
			},
		},
		{
			name:       "binary path changes between observations",
			closeCalls: 1,
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[1].binaryPathName = windows.ComposeCommandLine([]string{"C:\\Windows\\System32\\cmd.exe"})
			},
		},
		{
			name:       "service account changes between observations",
			closeCalls: 1,
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[1].startName = ".\\OtherSvc"
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newFakeServiceIdentityOps()
			tc.mutate(ops)
			if err := verifyCurrentServiceIdentity(testServiceName, testServiceSID, testServiceBinary, testServicePID, ops); err == nil {
				t.Fatal("changed SCM service configuration was accepted")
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


func setActiveRunnerForTest(t *testing.T, runner *serviceRunner) {
	t.Helper()
	serviceRunMu.Lock()
	previous := activeRunner
	activeRunner = runner
	serviceRunMu.Unlock()
	t.Cleanup(func() {
		serviceRunMu.Lock()
		activeRunner = previous
		serviceRunMu.Unlock()
	})
}

func TestServiceControlHandlerRejectsStopAndShutdownUntilIdentityVerified(t *testing.T) {
	for _, tc := range []struct {
		name    string
		control uint32
	}{
		{name: "STOP", control: serviceControlStop},
		{name: "SHUTDOWN", control: serviceControlShutdown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reported []serviceStatus
			cancelled := false
			runner := &serviceRunner{
				statusHandle: 1,
				status: serviceStatus{
					ServiceType:  serviceWin32OwnProcess,
					CurrentState: serviceStartPending,
				},
				cancel: func() { cancelled = true },
				reportStatus: func(_ uintptr, status *serviceStatus) error {
					reported = append(reported, *status)
					return nil
				},
			}
			setActiveRunnerForTest(t, runner)
			if got := serviceControlHandler(uintptr(tc.control), 0, 0, 0); got != uintptr(serviceErrorCannotAcceptCtrl) {
				t.Fatalf("control %s during START_PENDING returned %d, want %d", tc.name, got, serviceErrorCannotAcceptCtrl)
			}
			if cancelled || len(reported) != 0 {
				t.Fatalf("premature control changed service state: cancelled=%v reports=%#v", cancelled, reported)
			}

			runner.mu.Lock()
			runner.status.CurrentState = serviceRunning
			runner.status.ControlsAccepted = serviceAcceptStop | serviceAcceptShutdown
			runner.readyReported = true
			runner.mu.Unlock()
			if got := serviceControlHandler(uintptr(tc.control), 0, 0, 0); got != 0 {
				t.Fatalf("verified control %s returned %d, want success", tc.name, got)
			}
			if !cancelled {
				t.Fatalf("accepted %s did not cancel service execution", tc.name)
			}
			if len(reported) != 1 || reported[0].CurrentState != serviceStopPending || reported[0].ControlsAccepted != 0 {
				t.Fatalf("accepted %s status = %#v, want one STOP_PENDING report", tc.name, reported)
			}
		})
	}
}

func TestServiceControlHandlerSerializesInterrogateWithStop(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	interrogateStarted := make(chan struct{})
	var mu sync.Mutex
	var states []uint32
	calls := 0
	runner := &serviceRunner{
		statusHandle: 1,
		status: serviceStatus{
			ServiceType:      serviceWin32OwnProcess,
			CurrentState:     serviceRunning,
			ControlsAccepted: serviceAcceptStop | serviceAcceptShutdown,
		},
		readyReported: true,
		cancel: func() {},
		reportStatus: func(_ uintptr, status *serviceStatus) error {
			snapshot := *status
			mu.Lock()
			calls++
			call := calls
			states = append(states, snapshot.CurrentState)
			mu.Unlock()
			if call == 1 {
				close(entered)
				<-release
			}
			return nil
		},
	}
	setActiveRunnerForTest(t, runner)
	stopDone := make(chan uintptr, 1)
	go func() {
		stopDone <- serviceControlHandler(uintptr(serviceControlStop), 0, 0, 0)
	}()
	<-entered
	interrogateDone := make(chan uintptr, 1)
	go func() {
		close(interrogateStarted)
		interrogateDone <- serviceControlHandler(uintptr(serviceControlInterrogate), 0, 0, 0)
	}()
	<-interrogateStarted
	close(release)
	if got := <-stopDone; got != 0 {
		t.Fatalf("STOP handler returned %d", got)
	}
	if got := <-interrogateDone; got != 0 {
		t.Fatalf("INTERROGATE handler returned %d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(states, []uint32{serviceStopPending, serviceStopPending}) {
		t.Fatalf("serialized SCM status publications = %v, want STOP_PENDING twice", states)
	}
}

func TestServiceRunnerReportsStoppedOnceAndNeverPublishesAfterward(t *testing.T) {
	var reported []serviceStatus
	runner := &serviceRunner{
		statusHandle: 1,
		reportStatus: func(_ uintptr, status *serviceStatus) error {
			reported = append(reported, *status)
			return nil
		},
	}
	if err := runner.setStatus(serviceStartPending, 0, 30_000); err != nil {
		t.Fatal(err)
	}
	if err := runner.reportRunning(); err != nil {
		t.Fatal(err)
	}
	runner.stop(errors.New("identity initialization failed"))
	if len(reported) != 3 || reported[2].CurrentState != serviceStopped {
		t.Fatalf("status publications = %#v, want START_PENDING, RUNNING, STOPPED", reported)
	}
	if reported[2].Win32ExitCode != serviceErrorSpecific || reported[2].ServiceSpecificExitCode == 0 {
		t.Fatalf("failed startup exit codes = win32:%d specific:%d", reported[2].Win32ExitCode, reported[2].ServiceSpecificExitCode)
	}
	if got := runner.interrogate(); got != 0 {
		t.Fatalf("INTERROGATE after STOPPED returned %d", got)
	}
	if err := runner.setStatus(serviceRunning, serviceAcceptStop, 0); err == nil {
		t.Fatal("status update after STOPPED was accepted")
	}
	if len(reported) != 3 {
		t.Fatalf("SCM status was published after STOPPED: %#v", reported)
	}
}


func TestWaitForReadyStatusRequiresBothControls(t *testing.T) {
	statuses := []serviceStatusProcess{
		{CurrentState: serviceStartPending},
		{CurrentState: serviceRunning, ControlsAccepted: serviceAcceptStop},
		{CurrentState: serviceRunning, ControlsAccepted: serviceAcceptStop | serviceAcceptShutdown},
	}
	calls := 0
	err := waitForReadyStatus(func() (serviceStatusProcess, error) {
		status := statuses[calls]
		calls++
		return status, nil
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if calls != len(statuses) {
		t.Fatalf("status queries = %d, want %d", calls, len(statuses))
	}
}



func TestWaitForReadyStatusHonorsInitialWaitHintWithoutCheckpoint(t *testing.T) {
	err := waitForReadyStatus(func() (serviceStatusProcess, error) {
		return serviceStatusProcess{
			CurrentState: serviceStartPending,
			WaitHint:     50,
		}, nil
	}, time.Second)
	if err == nil {
		t.Fatal("startup without checkpoint progress exceeded its initial wait hint")
	}
}

func TestWaitForReadyStatusCheckpointExtendsProgressDeadline(t *testing.T) {
	statuses := []serviceStatusProcess{
		{CurrentState: serviceStartPending, CheckPoint: 1},
		{CurrentState: serviceStartPending, CheckPoint: 2},
		{CurrentState: serviceStartPending, CheckPoint: 3},
		{CurrentState: serviceRunning, ControlsAccepted: serviceAcceptStop | serviceAcceptShutdown},
	}
	calls := 0
	err := waitForReadyStatus(func() (serviceStatusProcess, error) {
		status := statuses[calls]
		calls++
		return status, nil
	}, 250*time.Millisecond)
	if err != nil {
		t.Fatalf("checkpointed startup timed out despite progress: %v", err)
	}
	if calls != len(statuses) {
		t.Fatalf("status queries = %d, want %d", calls, len(statuses))
	}
}

func TestWaitForReadyStatusReturnsStoppedExitCode(t *testing.T) {
	err := waitForReadyStatus(func() (serviceStatusProcess, error) {
		return serviceStatusProcess{
			CurrentState:            serviceStopped,
			Win32ExitCode:            serviceErrorSpecific,
			ServiceSpecificExitCode: serviceSpecificStartupFailure,
		}, nil
	}, time.Second)
	if err == nil {
		t.Fatal("stopped service was reported ready")
	}
}

func TestWaitForReadyStatusPropagatesQueryFailure(t *testing.T) {
	queryErr := errors.New("QueryServiceStatusEx failed")
	err := waitForReadyStatus(func() (serviceStatusProcess, error) {
		return serviceStatusProcess{}, queryErr
	}, time.Second)
	if !errors.Is(err, queryErr) {
		t.Fatalf("query error = %v, want %v", err, queryErr)
	}
}

func TestWaitForReadyStatusTimesOutWhilePending(t *testing.T) {
	err := waitForReadyStatus(func() (serviceStatusProcess, error) {
		return serviceStatusProcess{CurrentState: serviceStartPending}, nil
	}, 0)
	if err == nil {
		t.Fatal("START_PENDING service unexpectedly became ready")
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
