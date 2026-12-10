//go:build windows

package winservice

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	testServiceSID    = "S-1-5-21-1000-1000-1000-1100"
	testOtherSID      = "S-1-5-21-1000-1000-1000-1200"
	testInstallerSID  = "S-1-5-21-1000-1000-1000-1000"
	testServicePID    = uint32(4242)
	testServiceName   = "WeDecentAgent"
	testServiceStart  = ".\\WeDecentSvc"
	testServiceBinary = "C:\\Program Files\\WeDecent\\wd-agent.exe"
)

type fakeServiceIdentityOps struct {
	observations    []serviceIdentityObservation
	processes       []serviceProcessIdentity
	resolvedSIDs    map[string]string
	tokenSID        string
	administrative  bool
	runningResults  []bool
	queryCalls      int
	processCalls    int
	runningCalls    int
	openedPID       uint32
	closeCalls      int
	openErr         error
	tokenErr        error
}

func newFakeServiceIdentityOps() *fakeServiceIdentityOps {
	binary := windows.ComposeCommandLine([]string{testServiceBinary, "service", "run", "--service-name=" + testServiceName})
	observation := serviceIdentityObservation{
		serviceType:    serviceWin32OwnProcess,
		startName:      testServiceStart,
		binaryPathName: binary,
	}
	process := serviceProcessIdentity{
		processID:    testServicePID,
		creationTime: 100,
		imagePath:    testServiceBinary,
	}
	return &fakeServiceIdentityOps{
		observations: []serviceIdentityObservation{observation, observation},
		processes:    []serviceProcessIdentity{process, process},
		resolvedSIDs: map[string]string{
			testServiceStart: testServiceSID,
			".\\OtherSvc":   testOtherSID,
		},
		tokenSID: testServiceSID,
	}
}

func (f *fakeServiceIdentityOps) queryService(string) (serviceIdentityObservation, error) {
	if len(f.observations) == 0 {
		return serviceIdentityObservation{}, errors.New("no fake SCM observation")
	}
	index := f.queryCalls
	f.queryCalls++
	if index >= len(f.observations) {
		index = len(f.observations) - 1
	}
	return f.observations[index], nil
}

func (f *fakeServiceIdentityOps) resolveAccountSID(account string) (string, error) {
	sid, ok := f.resolvedSIDs[account]
	if !ok {
		return "", errors.New("unrecognized test account")
	}
	return sid, nil
}

func (f *fakeServiceIdentityOps) openProcess(pid uint32) (windows.Handle, error) {
	f.openedPID = pid
	if f.openErr != nil {
		return 0, f.openErr
	}
	return windows.Handle(7), nil
}

func (f *fakeServiceIdentityOps) inspectProcess(windows.Handle) (serviceProcessIdentity, error) {
	if len(f.processes) == 0 {
		return serviceProcessIdentity{}, errors.New("no fake process identity")
	}
	index := f.processCalls
	f.processCalls++
	if index >= len(f.processes) {
		index = len(f.processes) - 1
	}
	return f.processes[index], nil
}

func (f *fakeServiceIdentityOps) inspectProcessToken(windows.Handle) (string, bool, error) {
	if f.tokenErr != nil {
		return "", false, f.tokenErr
	}
	return f.tokenSID, f.administrative, nil
}

func (f *fakeServiceIdentityOps) processRunning(windows.Handle) (bool, error) {
	index := f.runningCalls
	f.runningCalls++
	if index >= len(f.runningResults) {
		return true, nil
	}
	return f.runningResults[index], nil
}

func (f *fakeServiceIdentityOps) closeProcess(windows.Handle) {
	f.closeCalls++
}

func TestVerifyCurrentServiceSIDUsesDispatcherProcessAndTwoSCMConfigurations(t *testing.T) {
	ops := newFakeServiceIdentityOps()
	if err := verifyCurrentServiceIdentity(testServiceName, testServiceSID, testServiceBinary, testServicePID, ops); err != nil {
		t.Fatalf("valid SCM-dispatched service identity rejected during START_PENDING: %v", err)
	}
	if ops.queryCalls != 2 {
		t.Fatalf("SCM configuration observations = %d, want 2", ops.queryCalls)
	}
	if ops.openedPID != testServicePID {
		t.Fatalf("opened process PID = %d, want dispatched process PID %d", ops.openedPID, testServicePID)
	}
	if ops.processCalls != 2 {
		t.Fatalf("retained process inspections = %d, want 2", ops.processCalls)
	}
	if ops.closeCalls != 1 {
		t.Fatalf("retained process handle close count = %d, want 1", ops.closeCalls)
	}
}

func TestVerifyCurrentServiceSIDRejectsSCMIdentityAndProcessSubstitution(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeServiceIdentityOps)
	}{
		{
			name: "built-in LocalSystem identity",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].startName = "LocalSystem"
			},
		},
		{
			name: "built-in LocalService identity",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].startName = "NT AUTHORITY\\\\LocalService"
			},
		},
		{
			name: "virtual service identity",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].startName = "NT SERVICE\\\\WeDecentAgent"
			},
		},
		{
			name: "incorrect dedicated account SID",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.resolvedSIDs[testServiceStart] = testOtherSID
			},
		},
		{
			name: "installer-owned process token",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.tokenSID = testInstallerSID
			},
		},
		{
			name: "administrative service token",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.administrative = true
			},
		},
		{
			name: "process exits during verification",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.runningResults = []bool{true, false}
			},
		},
		{
			name: "service account configuration changes",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[1].startName = ".\\\\OtherSvc"
			},
		},
		{
			name: "opened process PID differs from SCM-dispatched PID",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.processes[0].processID = testServicePID + 1
			},
		},
		{
			name: "retained process PID changes",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.processes[1].processID = testServicePID + 1
			},
		},
		{
			name: "service process executable mismatch",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.processes[0].imagePath = "C:\\\\Windows\\\\System32\\\\cmd.exe"
			},
		},
		{
			name: "SCM binary executable mismatch",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].binaryPathName = windows.ComposeCommandLine([]string{"C:\\\\Windows\\\\System32\\\\cmd.exe"})
			},
		},
		{
			name: "retained process creation time changes",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.processes[1].creationTime++
			},
		},
		{
			name: "service type is shared process",
			mutate: func(ops *fakeServiceIdentityOps) {
				ops.observations[0].serviceType = 0x20
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ops := newFakeServiceIdentityOps()
			test.mutate(ops)
			if err := verifyCurrentServiceIdentity(testServiceName, testServiceSID, testServiceBinary, testServicePID, ops); err == nil {
				t.Fatal("substituted SCM service identity was accepted")
			}
			if ops.closeCalls != 0 && ops.closeCalls != 1 {
				t.Fatalf("process handle close count = %d, want 0 or 1", ops.closeCalls)
			}
		})
	}
}

func TestVerifyCurrentServiceSIDRejectsDispatcherProcessPIDSubstitution(t *testing.T) {
	ops := newFakeServiceIdentityOps()
	if err := verifyCurrentServiceIdentity(testServiceName, testServiceSID, testServiceBinary, testServicePID+1, ops); err == nil {
		t.Fatal("opened process with a PID different from the SCM-dispatched process was accepted")
	}
	if ops.openedPID != testServicePID+1 {
		t.Fatalf("opened PID = %d, want dispatched PID %d", ops.openedPID, testServicePID+1)
	}
	if ops.closeCalls != 1 {
		t.Fatalf("retained process handle close count = %d, want 1", ops.closeCalls)
	}
}

func TestBuiltinAndVirtualServiceAccountNames(t *testing.T) {
	for _, name := range []string{
		"LocalSystem",
		".\\LocalService",
		"NT AUTHORITY\\NetworkService",
		"NT SERVICE\\WeDecentAgent",
		".\\NT SERVICE\\WeDecentAgent",
	} {
		if !isBuiltinOrVirtualServiceAccount(name) {
			t.Errorf("built-in or virtual service identity %q was not rejected", name)
		}
	}
	if isBuiltinOrVirtualServiceAccount(testServiceStart) {
		t.Fatal("dedicated local account was classified as built-in or virtual")
	}
}
