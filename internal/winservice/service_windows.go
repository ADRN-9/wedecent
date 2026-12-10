//go:build windows

package winservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetSystemDirectoryW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")

func trustedSystem32Executable(name string) (string, error) {
	if name == "" || filepath.Base(name) != name {
		return "", errors.New("invalid System32 executable name")
	}
	buffer := make([]uint16, 32768)
	n, _, callErr := procGetSystemDirectoryW.Call(
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
	)
	if n == 0 {
		return "", winCallError("GetSystemDirectoryW", callErr)
	}
	if n >= uintptr(len(buffer)) {
		return "", errors.New("Windows System32 path exceeds the supported buffer")
	}
	systemDir := windows.UTF16ToString(buffer[:n])
	path := filepath.Join(systemDir, name)
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("resolve trusted System32 executable %q: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("trusted System32 executable %q is not a regular file", name)
	}
	return path, nil
}

func runTrustedICACLS(args ...string) error {
	path, err := trustedSystem32Executable("icacls.exe")
	if err != nil {
		return err
	}
	out, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("System32 icacls failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Set the state root's owner and protected inheritable DACL using a handle,
// before callers create or open identity, trust or pairing state.
func protectStateDirectoryOwnerAndACL(path, serviceSIDText string) error {
	serviceSID, err := windows.StringToSid(serviceSIDText)
	if err != nil || serviceSID.String() != serviceSIDText {
		return errors.New("service SID is malformed")
	}
	administrators, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return err
	}
	if !serviceProcessIdentityAllowed(serviceSID) {
		return errors.New("service SID must identify a dedicated standard local account")
	}
	sddl := "D:P(A;OICI;RC;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + serviceSID.String() + ")"
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("construct protected service-state DACL")
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		name,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open service-state root for security: %w", err)
	}
	defer windows.CloseHandle(handle)
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("service-state root must be a plain directory, not a reparse point")
	}
	if err := windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		administrators,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set Administrators-owned service-state root ACL: %w", err)
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := actual.Owner()
	if err != nil || owner == nil || !owner.Equals(administrators) {
		return errors.New("service-state root owner is not BUILTIN\\Administrators")
	}
	control, _, err := actual.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("service-state root DACL is not protected")
	}
	actualText := actual.String()
	daclStart := strings.Index(actualText, "D:")
	if daclStart < 0 {
		return errors.New("service-state root DACL is missing")
	}
	daclEnd := len(actualText)
	if suffix := strings.Index(actualText[daclStart:], "S:"); suffix >= 0 {
		daclEnd = daclStart + suffix
	}
	expected := "D:P(A;OICI;RC;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + serviceSID.String() + ")"
	if actualText[daclStart:daclEnd] != expected {
		return fmt.Errorf("service-state root DACL does not match the exact SYSTEM/Administrators/service SID contract")
	}
	return nil
}

const (
	serviceWin32OwnProcess   = 0x00000010
	serviceAutoStart         = 0x00000002
	serviceDemandStart       = 0x00000003
	serviceErrorNormal       = 0x00000001
	serviceConfigDescription = 0x00000001

	serviceStopped      = 0x00000001
	serviceStartPending = 0x00000002
	serviceStopPending  = 0x00000003
	serviceRunning      = 0x00000004

	serviceControlStop        = 0x00000001
	serviceControlInterrogate = 0x00000004
	serviceControlShutdown    = 0x00000005

	serviceErrorCallNotImplemented = 120
	serviceErrorCannotAcceptCtrl   = 1061
	serviceErrorGenFailure         = 31
	serviceErrorSpecific           = 1066
	serviceSpecificStartupFailure  = 1

	serviceAcceptStop     = 0x00000001
	serviceAcceptShutdown = 0x00000004

	scManagerAllAccess  = 0x000F003F
	serviceAllAccess    = 0x000F01FF
	scStatusProcessInfo = 0
)

var (
	advapi32                          = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerW                = advapi32.NewProc("OpenSCManagerW")
	procCreateServiceW                = advapi32.NewProc("CreateServiceW")
	procOpenServiceW                  = advapi32.NewProc("OpenServiceW")
	procDeleteService                 = advapi32.NewProc("DeleteService")
	procCloseServiceHandle            = advapi32.NewProc("CloseServiceHandle")
	procStartServiceW                 = advapi32.NewProc("StartServiceW")
	procControlService                = advapi32.NewProc("ControlService")
	procQueryServiceStatusEx          = advapi32.NewProc("QueryServiceStatusEx")
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
	procChangeServiceConfig2W         = advapi32.NewProc("ChangeServiceConfig2W")
	procNetUserGetLocalGroups         = syscall.NewLazyDLL("netapi32.dll").NewProc("NetUserGetLocalGroups")
	procNetApiBufferFree              = syscall.NewLazyDLL("netapi32.dll").NewProc("NetApiBufferFree")
)

type InstallOptions struct {
	Name        string
	DisplayName string
	Description string
	Account     string
	Password    string
	Executable  string
	Arguments   []string
	Automatic   bool
}

type Status struct {
	State     string
	ProcessID uint32
	ExitCode  uint32
}

type serviceDescription struct {
	Description *uint16
}

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type serviceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessID               uint32
	ServiceFlags            uint32
}

type serviceTableEntry struct {
	Name *uint16
	Proc uintptr
}

func Install(opts InstallOptions) error {
	if _, err := ResolveAccountSID(opts.Account); err != nil {
		return fmt.Errorf("validate dedicated local service account: %w", err)
	}
	if strings.TrimSpace(opts.Name) == "" {
		return errors.New("service name is required")
	}
	if strings.TrimSpace(opts.Account) == "" {
		return errors.New("service account is required")
	}
	if opts.Executable == "" {
		return errors.New("service executable is required")
	}
	exe, err := filepath.Abs(opts.Executable)
	if err != nil {
		return fmt.Errorf("resolve service executable: %w", err)
	}
	if _, err := os.Stat(exe); err != nil {
		return fmt.Errorf("service executable: %w", err)
	}

	manager, err := openManager()
	if err != nil {
		return err
	}
	defer closeServiceHandle(manager)

	name, err := syscall.UTF16PtrFromString(opts.Name)
	if err != nil {
		return err
	}
	display := opts.DisplayName
	if display == "" {
		display = opts.Name
	}
	displayPtr, err := syscall.UTF16PtrFromString(display)
	if err != nil {
		return err
	}
	commandLine := syscall.EscapeArg(exe)
	for _, arg := range opts.Arguments {
		commandLine += " " + syscall.EscapeArg(arg)
	}
	commandPtr, err := syscall.UTF16PtrFromString(commandLine)
	if err != nil {
		return err
	}
	accountPtr, err := syscall.UTF16PtrFromString(opts.Account)
	if err != nil {
		return err
	}
	var passwordPtr *uint16
	if opts.Password != "" {
		passwordPtr, err = syscall.UTF16PtrFromString(opts.Password)
		if err != nil {
			return err
		}
	}
	startType := uintptr(serviceDemandStart)
	if opts.Automatic {
		startType = serviceAutoStart
	}

	h, _, callErr := procCreateServiceW.Call(
		manager,
		uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(displayPtr)),
		serviceAllAccess,
		serviceWin32OwnProcess,
		startType,
		serviceErrorNormal,
		uintptr(unsafe.Pointer(commandPtr)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(accountPtr)),
		uintptr(unsafe.Pointer(passwordPtr)),
	)
	if h == 0 {
		return winCallError("CreateServiceW", callErr)
	}
	defer closeServiceHandle(h)
	if strings.TrimSpace(opts.Description) != "" {
		descPtr, err := syscall.UTF16PtrFromString(opts.Description)
		if err != nil {
			_, _, _ = procDeleteService.Call(h)
			return err
		}
		desc := serviceDescription{Description: descPtr}
		r1, _, callErr := procChangeServiceConfig2W.Call(h, serviceConfigDescription, uintptr(unsafe.Pointer(&desc)))
		if r1 == 0 {
			_, _, _ = procDeleteService.Call(h)
			return winCallError("ChangeServiceConfig2W(description)", callErr)
		}
	}
	return nil
}

func Start(name string) error {
	h, err := openService(name)
	if err != nil {
		return err
	}
	defer closeServiceHandle(h)
	r1, _, callErr := procStartServiceW.Call(h, 0, 0)
	if r1 == 0 {
		return winCallError("StartServiceW", callErr)
	}
	return waitForReady(h, 30*time.Second)
}

func Stop(name string) error {
	h, err := openService(name)
	if err != nil {
		return err
	}
	defer closeServiceHandle(h)
	st, err := queryStatusHandle(h)
	if err != nil {
		return err
	}
	if st.CurrentState == serviceStopped {
		return nil
	}
	var basic serviceStatus
	r1, _, callErr := procControlService.Call(h, serviceControlStop, uintptr(unsafe.Pointer(&basic)))
	if r1 == 0 {
		return winCallError("ControlService(STOP)", callErr)
	}
	return waitForState(h, serviceStopped, 30*time.Second)
}

func Uninstall(name string) error {
	h, err := openService(name)
	if err != nil {
		return err
	}
	defer closeServiceHandle(h)
	st, qerr := queryStatusHandle(h)
	if qerr == nil && st.CurrentState != serviceStopped {
		var basic serviceStatus
		_, _, _ = procControlService.Call(h, serviceControlStop, uintptr(unsafe.Pointer(&basic)))
		_ = waitForState(h, serviceStopped, 20*time.Second)
	}
	r1, _, callErr := procDeleteService.Call(h)
	if r1 == 0 {
		return winCallError("DeleteService", callErr)
	}
	return nil
}

func Query(name string) (Status, error) {
	h, err := openService(name)
	if err != nil {
		return Status{}, err
	}
	defer closeServiceHandle(h)
	st, err := queryStatusHandle(h)
	if err != nil {
		return Status{}, err
	}
	return Status{State: stateName(st.CurrentState), ProcessID: st.ProcessID, ExitCode: st.Win32ExitCode}, nil
}

func openManager() (uintptr, error) {
	h, _, callErr := procOpenSCManagerW.Call(0, 0, scManagerAllAccess)
	if h == 0 {
		return 0, winCallError("OpenSCManagerW", callErr)
	}
	return h, nil
}

func openService(name string) (uintptr, error) {
	manager, err := openManager()
	if err != nil {
		return 0, err
	}
	defer closeServiceHandle(manager)
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, _, callErr := procOpenServiceW.Call(manager, uintptr(unsafe.Pointer(namePtr)), serviceAllAccess)
	if h == 0 {
		return 0, winCallError("OpenServiceW", callErr)
	}
	return h, nil
}

func closeServiceHandle(h uintptr) {
	if h != 0 {
		_, _, _ = procCloseServiceHandle.Call(h)
	}
}

func queryStatusHandle(h uintptr) (serviceStatusProcess, error) {
	var st serviceStatusProcess
	var needed uint32
	r1, _, callErr := procQueryServiceStatusEx.Call(
		h,
		scStatusProcessInfo,
		uintptr(unsafe.Pointer(&st)),
		unsafe.Sizeof(st),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return serviceStatusProcess{}, winCallError("QueryServiceStatusEx", callErr)
	}
	return st, nil
}

func waitForState(h uintptr, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := queryStatusHandle(h)
		if err != nil {
			return err
		}
		if st.CurrentState == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service did not reach %s before timeout (current %s)", stateName(want), stateName(st.CurrentState))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func serviceReady(st serviceStatusProcess) bool {
	required := serviceAcceptStop | serviceAcceptShutdown
	return st.CurrentState == serviceRunning && st.ControlsAccepted&required == required
}

func waitForReady(h uintptr, timeout time.Duration) error {
	return waitForReadyStatus(func() (serviceStatusProcess, error) {
		return queryStatusHandle(h)
	}, timeout)
}

func waitForReadyStatus(query func() (serviceStatusProcess, error), timeout time.Duration) error {
	if query == nil {
		return errors.New("service status query is required")
	}
	started := time.Now()
	hardDeadline := started.Add(timeout * 4)
	progressDeadline := started.Add(timeout)
	var lastCheckpoint uint32
	haveCheckpoint := false
	for {
		st, err := query()
		if err != nil {
			return err
		}
		if serviceReady(st) {
			return nil
		}
		if st.CurrentState == serviceStopped {
			return fmt.Errorf("service stopped before application readiness (win32 exit=%d service exit=%d)", st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
		now := time.Now()
		if st.CurrentState == serviceStartPending && (!haveCheckpoint || st.CheckPoint > lastCheckpoint) {
			lastCheckpoint = st.CheckPoint
			haveCheckpoint = true
			waitHint := time.Duration(st.WaitHint) * time.Millisecond
			if waitHint <= 0 {
				waitHint = timeout
			}
			progressDeadline = now.Add(waitHint)
		}
		if now.After(progressDeadline) || now.After(hardDeadline) {
			return fmt.Errorf("service did not report application readiness before progress timeout (state=%s checkpoint=%d controls=%#x); it may still be START_PENDING", stateName(st.CurrentState), st.CheckPoint, st.ControlsAccepted)
		}
		sleep := 100 * time.Millisecond
		if st.WaitHint > 0 {
			sleep = time.Duration(st.WaitHint) * time.Millisecond / 10
			if sleep < 100*time.Millisecond {
				sleep = 100 * time.Millisecond
			}
			if sleep > time.Second {
				sleep = time.Second
			}
		}
		time.Sleep(sleep)
	}
}

func stateName(state uint32) string {
	switch state {
	case serviceStopped:
		return "stopped"
	case serviceStartPending:
		return "start-pending"
	case serviceStopPending:
		return "stop-pending"
	case serviceRunning:
		return "running"
	default:
		return fmt.Sprintf("state-%d", state)
	}
}

func winCallError(op string, err error) error {
	if err == nil || errors.Is(err, syscall.Errno(0)) {
		return fmt.Errorf("%s failed", op)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// Run connects the current process to the Windows Service Control Manager and
// runs execute until the SCM requests stop or shutdown.
func Run(name string, execute func(context.Context) error) error {
	return RunWithPreflight(name, nil, execute)
}

// RunWithPreflight runs the preflight while the service remains START_PENDING.
// This compatibility wrapper reports RUNNING immediately before execute begins;
// use RunWithPreflightReady when application initialization defines readiness.
func RunWithPreflight(name string, preflight func() error, execute func(context.Context) error) error {
	if execute == nil {
		return errors.New("Windows service execute callback is required")
	}
	return RunWithPreflightReady(name, preflight, func(ctx context.Context, ready func() error, _ func() error) error {
		if err := ready(); err != nil {
			return err
		}
		return execute(ctx)
	})
}

// RunWithPreflightReady keeps the service START_PENDING until execute reports
// that its application-specific initialization has completed successfully.
func RunWithPreflightReady(name string, preflight func() error, execute func(context.Context, func() error, func() error) error) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("Windows service name is required")
	}
	if execute == nil {
		return errors.New("Windows service execute callback is required")
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r := &serviceRunner{name: name, namePtr: namePtr, preflight: preflight, execute: execute}
	serviceRunMu.Lock()
	if activeRunner != nil {
		serviceRunMu.Unlock()
		return errors.New("a Windows service is already active in this process")
	}
	activeRunner = r
	serviceRunMu.Unlock()
	defer func() {
		serviceRunMu.Lock()
		activeRunner = nil
		serviceRunMu.Unlock()
	}()

	table := [2]serviceTableEntry{
		{Name: namePtr, Proc: serviceMainCallback},
		{},
	}
	r1, _, callErr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r1 == 0 {
		return winCallError("StartServiceCtrlDispatcherW", callErr)
	}
	r.mu.Lock()
	err = r.err
	r.mu.Unlock()
	return err
}

type serviceRunner struct {
	mu           sync.Mutex
	name         string
	namePtr      *uint16
	preflight    func() error
	execute      func(context.Context, func() error, func() error) error
	statusHandle  uintptr
	status        serviceStatus
	cancel        context.CancelFunc
	err           error
	reportStatus  func(uintptr, *serviceStatus) error
	terminal      bool
	stopRequested bool
	readyReported bool
}

var (
	serviceRunMu        sync.Mutex
	activeRunner        *serviceRunner
	serviceMainCallback = syscall.NewCallback(serviceMain)
	serviceCtrlCallback = syscall.NewCallback(serviceControlHandler)
)

func serviceMain(argc, argv uintptr) uintptr {
	serviceRunMu.Lock()
	r := activeRunner
	serviceRunMu.Unlock()
	if r == nil {
		return uintptr(serviceErrorGenFailure)
	}
	h, _, callErr := procRegisterServiceCtrlHandlerExW.Call(
		uintptr(unsafe.Pointer(r.namePtr)),
		serviceCtrlCallback,
		0,
	)
	if h == 0 {
		r.finish(winCallError("RegisterServiceCtrlHandlerExW", callErr))
		return 0
	}
	r.mu.Lock()
	r.statusHandle = h
	r.mu.Unlock()
	if err := r.setStatus(serviceStartPending, 0, 30_000); err != nil {
		r.stop(fmt.Errorf("report SCM start-pending state: %w", err))
		return 0
	}
	actualName, err := serviceMainServiceName(argc, argv)
	if err != nil {
		r.stop(err)
		return 0
	}
	if err := validateServiceMainName(actualName, r.name); err != nil {
		r.stop(err)
		return 0
	}

	ctx, cancel := context.WithCancel(context.Background())
	r.mu.Lock()
	r.cancel = cancel
	r.mu.Unlock()
	if err := runServicePreflight(r.setStatus, r.preflight); err != nil {
		cancel()
		r.stop(err)
		return 0
	}

	err = r.execute(ctx, r.reportRunning, r.reportStartProgress)
	cancel()
	r.mu.Lock()
	stopRequested := r.stopRequested
	readyReported := r.readyReported
	r.mu.Unlock()
	if !readyReported && err == nil {
		err = errors.New("service execution returned before reporting application readiness")
	}
	if stopRequested && errors.Is(err, context.Canceled) {
		err = nil
	}
	r.stop(err)
	return 0
}

func serviceMainServiceName(argc, argv uintptr) (string, error) {
	if argc == 0 || argv == 0 {
		return "", errors.New("SCM ServiceMain did not provide its service-name argument")
	}
	first := *(**uint16)(unsafe.Pointer(argv))
	if first == nil {
		return "", errors.New("SCM ServiceMain provided a null service-name argument")
	}
	name := windows.UTF16PtrToString(first)
	if name == "" {
		return "", errors.New("SCM ServiceMain provided an empty service name")
	}
	return name, nil
}

func validateServiceMainName(actual, expected string) error {
	if actual == "" || expected == "" || !strings.EqualFold(actual, expected) {
		return fmt.Errorf("SCM ServiceMain name %q does not match configured service %q", actual, expected)
	}
	return nil
}

func runServicePreflight(reportStatus func(uint32, uint32, uint32) error, preflight func() error) error {
	if reportStatus == nil {
		return errors.New("SCM service status reporter is required")
	}
	if preflight == nil {
		return nil
	}
	// Keep the service START_PENDING until its SCM-dispatched process and
	// configured account have been independently verified.
	if err := reportStatus(serviceStartPending, 0, 30_000); err != nil {
		return fmt.Errorf("refresh SCM start-pending state before identity verification: %w", err)
	}
	if err := preflight(); err != nil {
		return fmt.Errorf("SCM service identity preflight: %w", err)
	}
	if err := reportStatus(serviceStartPending, 0, 30_000); err != nil {
		return fmt.Errorf("report SCM start-pending progress after identity verification: %w", err)
	}
	return nil
}

func serviceControlHandler(control, _, _, _ uintptr) uintptr {
	serviceRunMu.Lock()
	r := activeRunner
	serviceRunMu.Unlock()
	if r == nil {
		return uintptr(serviceErrorGenFailure)
	}
	switch uint32(control) {
	case serviceControlStop, serviceControlShutdown:
		r.mu.Lock()
		if !r.readyReported || r.stopRequested || !serviceControlAccepted(r.status, uint32(control)) || r.terminal {
			r.mu.Unlock()
			return uintptr(serviceErrorCannotAcceptCtrl)
		}
		statusErr := r.setStatusLocked(serviceStopPending, 0, 10_000)
		r.stopRequested = true
		cancel := r.cancel
		if statusErr != nil {
			r.err = errors.Join(r.err, fmt.Errorf("report SCM stop-pending state: %w", statusErr))
		}
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if statusErr != nil {
			return uintptr(serviceErrorGenFailure)
		}
		return 0
	case serviceControlInterrogate:
		return r.interrogate()
	default:
		return uintptr(serviceErrorCallNotImplemented)
	}
}

func serviceControlAccepted(status serviceStatus, control uint32) bool {
	var required uint32
	switch control {
	case serviceControlStop:
		required = serviceAcceptStop
	case serviceControlShutdown:
		required = serviceAcceptShutdown
	default:
		return false
	}
	return status.CurrentState == serviceRunning && status.ControlsAccepted&required != 0
}

func (r *serviceRunner) setStatus(state, accepts, waitHint uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setStatusLocked(state, accepts, waitHint)
}

func (r *serviceRunner) setStatusLocked(state, accepts, waitHint uint32) error {
	if r.statusHandle == 0 {
		return errors.New("SCM service status handle is unavailable")
	}
	if r.terminal || r.status.CurrentState == serviceStopped {
		return errors.New("SCM service status is already terminal")
	}
	if state == serviceStopped {
		return errors.New("use the terminal SCM stop transition")
	}
	next := r.status
	if state == serviceStartPending || state == serviceStopPending {
		next.CheckPoint++
	} else {
		next.CheckPoint = 0
	}
	next.ServiceType = serviceWin32OwnProcess
	next.CurrentState = state
	next.ControlsAccepted = accepts
	next.WaitHint = waitHint
	if err := r.publishStatusLocked(&next); err != nil {
		// Pending transitions must remain visible internally so controls cannot
		// be accepted again after a failed STOP_PENDING publication.
		if state == serviceStartPending || state == serviceStopPending {
			r.status = next
		}
		return err
	}
	r.status = next
	return nil
}

func (r *serviceRunner) reportRunning() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.terminal || r.stopRequested {
		return errors.New("service cannot report readiness after shutdown has begun")
	}
	if r.status.CurrentState != serviceStartPending {
		return fmt.Errorf("service cannot report readiness from state %s", stateName(r.status.CurrentState))
	}
	if err := r.setStatusLocked(serviceRunning, serviceAcceptStop|serviceAcceptShutdown, 0); err != nil {
		return err
	}
	r.readyReported = true
	return nil
}

func (r *serviceRunner) reportStartProgress() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.terminal || r.readyReported || r.stopRequested || r.status.CurrentState != serviceStartPending {
		return errors.New("service startup progress can only be reported while START_PENDING")
	}
	return r.setStatusLocked(serviceStartPending, 0, 30_000)
}

func (r *serviceRunner) publishStatusLocked(status *serviceStatus) error {
	if r.reportStatus != nil {
		return r.reportStatus(r.statusHandle, status)
	}
	result, _, callErr := procSetServiceStatus.Call(r.statusHandle, uintptr(unsafe.Pointer(status)))
	if result == 0 {
		return winCallError("SetServiceStatus", callErr)
	}
	return nil
}

func (r *serviceRunner) interrogate() uintptr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.statusHandle == 0 || r.terminal {
		return 0
	}
	if err := r.publishStatusLocked(&r.status); err != nil {
		return uintptr(serviceErrorGenFailure)
	}
	return 0
}

func (r *serviceRunner) stop(err error) {
	r.mu.Lock()
	if r.err != nil {
		if err == nil {
			err = r.err
		} else {
			err = errors.Join(r.err, err)
		}
	}
	r.err = err
	if r.terminal {
		r.mu.Unlock()
		return
	}
	// Mark terminal and release the lock before the final SCM call. Any
	// concurrent INTERROGATE or STOP handler now observes terminal and cannot
	// publish another status after SERVICE_STOPPED.
	r.terminal = true
	r.status.ServiceType = serviceWin32OwnProcess
	r.status.CurrentState = serviceStopped
	r.status.ControlsAccepted = 0
	r.status.CheckPoint = 0
	r.status.WaitHint = 0
	r.status.Win32ExitCode = 0
	r.status.ServiceSpecificExitCode = 0
	if err != nil {
		r.status.Win32ExitCode = serviceErrorSpecific
		r.status.ServiceSpecificExitCode = serviceSpecificStartupFailure
	}
	handle := r.statusHandle
	status := r.status
	report := r.reportStatus
	r.mu.Unlock()

	if handle == 0 {
		return
	}
	// SERVICE_STOPPED is the final SCM operation. Do not perform cleanup,
	// logging, locking, or another status call after this attempt.
	if report != nil {
		report(handle, &status)
		return
	}
	procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&status)))
}

func (r *serviceRunner) finish(err error) {
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
}

func qualifyAccountForLookup(account, computerName string) string {
	account = strings.TrimSpace(account)
	if strings.HasPrefix(account, `.\`) {
		return computerName + `\` + strings.TrimPrefix(account, `.\`)
	}
	return account
}

// VerifyCurrentServiceSID verifies the current process against two SCM
// observations and a retained handle to the service process.
func VerifyCurrentServiceSID(serviceName, expectedSIDText string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current service executable: %w", err)
	}
	return verifyCurrentServiceIdentity(
		serviceName,
		expectedSIDText,
		executable,
		uint32(os.Getpid()),
		windowsServiceIdentityOps{},
	)
}

func verifyServiceSID(expectedSIDText string, actualSID *windows.SID) error {
	if strings.TrimSpace(expectedSIDText) == "" {
		return errors.New("expected service SID is required")
	}
	expectedSID, err := windows.StringToSid(expectedSIDText)
	if err != nil || expectedSID.String() != expectedSIDText {
		return errors.New("expected service SID is malformed")
	}
	if !serviceProcessIdentityAllowed(actualSID) {
		return errors.New("SCM service is running under a built-in or invalid Windows identity")
	}
	if !actualSID.Equals(expectedSID) {
		return fmt.Errorf("SCM service identity mismatch: process SID %s does not match configured SID %s", actualSID, expectedSID)
	}
	return nil
}

func currentProcessSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read SCM process token SID: %w", err)
	}
	return user.User.Sid, nil
}

func serviceProcessIdentityAllowed(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	for _, sidText := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544"} {
		builtin, err := windows.StringToSid(sidText)
		if err != nil || sid.Equals(builtin) {
			return false
		}
	}
	return true
}

// ResolveAccountSID accepts only a dedicated, standard local user account.
// Group enumeration failures are fatal; an unresolved identity is never trusted.
func ResolveAccountSID(account string) (string, error) {
	account = strings.TrimSpace(account)
	if account == "" {
		return "", errors.New("service account is required")
	}
	computerName, err := syscall.ComputerName()
	if err != nil {
		return "", fmt.Errorf("resolve local computer name: %w", err)
	}
	lookupAccount := qualifyAccountForLookup(account, computerName)
	localName, err := localAccountLookupName(account, computerName)
	if err != nil {
		return "", err
	}
	sid, domain, accountType, err := syscall.LookupSID("", lookupAccount)
	if err != nil {
		return "", fmt.Errorf("resolve service account %q to SID: %w", account, err)
	}
	if sid == nil || accountType != 1 {
		return "", fmt.Errorf("service principal %q is not a resolvable user account", account)
	}
	sidText, err := sid.String()
	if err != nil {
		return "", fmt.Errorf("serialize resolved service account SID: %w", err)
	}
	groups, err := localAccountGroupSIDs(localName)
	if err != nil {
		return "", fmt.Errorf("resolve effective local groups for service account %q: %w", account, err)
	}

	// Re-resolve after group enumeration so a delete/recreate or rename race
	// cannot bind membership results to a different account SID.
	sidAfter, domainAfter, accountTypeAfter, err := syscall.LookupSID("", lookupAccount)
	if err != nil || sidAfter == nil || accountTypeAfter != accountType {
		return "", fmt.Errorf("service account identity changed during group validation")
	}
	sidAfterText, err := sidAfter.String()
	if err != nil || sidAfterText != sidText || !strings.EqualFold(domainAfter, domain) {
		return "", fmt.Errorf("service account identity changed during group validation")
	}
	serviceSID, err := windows.StringToSid(sidText)
	if err != nil {
		return "", fmt.Errorf("convert service account SID: %w", err)
	}
	installerSID, err := currentProcessSID()
	if err != nil {
		return "", fmt.Errorf("resolve installer process identity: %w", err)
	}
	if err := validateDedicatedServiceAccountIdentity(serviceSID, domain, computerName, true, groups, installerSID); err != nil {
		return "", fmt.Errorf("service account %q is not eligible: %w", account, err)
	}
	return serviceSID.String(), nil
}

func localAccountLookupName(account, computerName string) (string, error) {
	account = strings.TrimSpace(account)
	if strings.HasPrefix(account, ".\\") {
		account = strings.TrimPrefix(account, ".\\")
	} else if strings.Contains(account, "\\") {
		parts := strings.Split(account, "\\")
		if len(parts) != 2 || !strings.EqualFold(parts[0], computerName) {
			return "", errors.New("service account must be a local account on this computer")
		}
		account = parts[1]
	}
	if account == "" || strings.ContainsAny(account, "/@") || strings.Contains(account, "\\") {
		return "", errors.New("service account name is invalid")
	}
	return account, nil
}

func validateDedicatedServiceAccountIdentity(serviceSID *windows.SID, accountDomain, computerName string, groupsResolved bool, groups []*windows.SID, installerSID *windows.SID) error {
	if serviceSID == nil || !serviceProcessIdentityAllowed(serviceSID) {
		return errors.New("service identity is missing or is a prohibited built-in principal")
	}
	if strings.TrimSpace(computerName) == "" || !strings.EqualFold(strings.TrimSpace(accountDomain), strings.TrimSpace(computerName)) {
		return errors.New("service account must be a local user on this computer")
	}
	if !groupsResolved {
		return errors.New("effective local group membership could not be established")
	}
	for _, group := range groups {
		if name := prohibitedServiceAccountGroupName(group); name != "" {
			return fmt.Errorf("service account belongs to prohibited privileged group %s", name)
		}
	}
	if installerSID == nil {
		return errors.New("installer process identity could not be established")
	}
	if serviceSID.Equals(installerSID) {
		return errors.New("service account must be distinct from the installer identity")
	}
	return nil
}

func prohibitedServiceAccountGroupName(sid *windows.SID) string {
	if sid == nil {
		return "an unresolved group"
	}
	switch sid.String() {
	case "S-1-5-32-544":
		return "Administrators"
	case "S-1-5-32-547":
		return "Power Users"
	case "S-1-5-32-548":
		return "Account Operators"
	case "S-1-5-32-549":
		return "Server Operators"
	case "S-1-5-32-550":
		return "Print Operators"
	case "S-1-5-32-551":
		return "Backup Operators"
	case "S-1-5-32-552":
		return "Replicator"
	case "S-1-5-32-555":
		return "Remote Desktop Users"
	case "S-1-5-32-556":
		return "Network Configuration Operators"
	case "S-1-5-32-569":
		return "Cryptographic Operators"
	case "S-1-5-32-573":
		return "Event Log Readers"
	case "S-1-5-32-578":
		return "Hyper-V Administrators"
	case "S-1-5-32-580":
		return "Remote Management Users"
	default:
		return ""
	}
}

// SCM may grant the broker service-specific launch privileges through the
// SERVICE group. These remain broker-only; terminal children must strip them.
var prohibitedServicePrivileges = []string{
	"SeBackupPrivilege",
	"SeRestorePrivilege",
	"SeTakeOwnershipPrivilege",
	"SeSecurityPrivilege",
	"SeDebugPrivilege",
	"SeLoadDriverPrivilege",
	"SeTcbPrivilege",
	"SeCreateTokenPrivilege",
	"SeManageVolumePrivilege",
	"SeRelabelPrivilege",
	"SeEnableDelegationPrivilege",
	"SeSystemEnvironmentPrivilege",
	"SeShutdownPrivilege",
	"SeRemoteShutdownPrivilege",
}

func validateServiceTokenPolicy(groups []*windows.SID, privileges []windows.LUIDAndAttributes) error {
	for _, group := range groups {
		if name := prohibitedServiceAccountGroupName(group); name != "" {
			return fmt.Errorf("service token contains prohibited group %s", name)
		}
	}
	for _, name := range prohibitedServicePrivileges {
		namePtr, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		var prohibited windows.LUID
		if err := windows.LookupPrivilegeValue(nil, namePtr, &prohibited); err != nil {
			return fmt.Errorf("resolve prohibited service privilege %s: %w", name, err)
		}
		for _, privilege := range privileges {
			if privilege.Luid == prohibited {
				return fmt.Errorf("service token contains prohibited privilege %s", name)
			}
		}
	}
	return nil
}

func verifyCurrentServiceTokenPolicy() error {
	token := windows.GetCurrentProcessToken()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return fmt.Errorf("read service token groups: %w", err)
	}
	groupSIDs := make([]*windows.SID, 0, len(groups.AllGroups()))
	for _, group := range groups.AllGroups() {
		groupSIDs = append(groupSIDs, group.Sid)
	}

	buffer := make([]byte, 64*1024)
	var returned uint32
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buffer[0], uint32(len(buffer)), &returned); err != nil {
		return fmt.Errorf("read service token privileges: %w", err)
	}
	if returned < uint32(unsafe.Sizeof(windows.Tokenprivileges{})) || returned > uint32(len(buffer)) {
		return errors.New("service token privilege information has an invalid size")
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	return validateServiceTokenPolicy(groupSIDs, privileges.AllPrivileges())
}

type localGroupUsersInfo0 struct {
	Name *uint16
}

func localAccountGroupSIDs(username string) ([]*windows.SID, error) {
	userPtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return nil, err
	}
	var buffer *byte
	var entriesRead, totalEntries uint32
	status, _, _ := procNetUserGetLocalGroups.Call(
		0,
		uintptr(unsafe.Pointer(userPtr)),
		0,
		1,
		uintptr(unsafe.Pointer(&buffer)),
		uintptr(^uint32(0)),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
	)
	// NetAPI may allocate a buffer even when it returns an error.
	if buffer != nil {
		defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buffer)))
	}
	if status != 0 {
		return nil, fmt.Errorf("NetUserGetLocalGroups returned status %d", status)
	}
	if entriesRead > 0 && buffer == nil {
		return nil, errors.New("NetUserGetLocalGroups returned entries without a buffer")
	}
	if entriesRead != totalEntries {
		return nil, fmt.Errorf("NetUserGetLocalGroups returned an incomplete group list: read %d of %d", entriesRead, totalEntries)
	}
	entries := unsafe.Slice((*localGroupUsersInfo0)(unsafe.Pointer(buffer)), int(entriesRead))
	groups := make([]*windows.SID, 0, len(entries))
	for _, entry := range entries {
		if entry.Name == nil {
			return nil, errors.New("NetUserGetLocalGroups returned an empty group name")
		}
		name := windows.UTF16PtrToString(entry.Name)
		groupSID, _, _, err := syscall.LookupSID("", name)
		if err != nil {
			return nil, fmt.Errorf("resolve local group %q to SID: %w", name, err)
		}
		if groupSID == nil {
			return nil, fmt.Errorf("resolve local group %q to SID: lookup returned no SID", name)
		}
		groupSIDText, err := groupSID.String()
		if err != nil {
			return nil, fmt.Errorf("serialize local group %q SID: %w", name, err)
		}
		resolvedGroupSID, err := windows.StringToSid(groupSIDText)
		if err != nil {
			return nil, fmt.Errorf("convert local group %q SID: %w", name, err)
		}
		groups = append(groups, resolvedGroupSID)
	}
	return groups, nil
}

// RestrictDirectory removes inherited ACL entries and grants full control only
// to the configured service account, LocalSystem, and local Administrators.
// The caller must be elevated and the directory must already exist.
func RestrictDirectory(path, account string) error {
	serviceSID, err := ResolveAccountSID(account)
	if err != nil {
		return err
	}
	return RestrictDirectoryForSID(path, serviceSID)
}

// RestrictDirectoryForSID applies the final state ACL using the SID resolved
// before identity and pairing initialization.
func RestrictDirectoryForSID(path, serviceSIDText string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("state directory is required")
	}
	serviceSID, err := windows.StringToSid(serviceSIDText)
	if err != nil || serviceSID.String() != serviceSIDText {
		return errors.New("service SID is malformed")
	}
	if !serviceProcessIdentityAllowed(serviceSID) {
		return errors.New("service SID must identify a dedicated standard local account")
	}
	installerToken, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read installer process identity: %w", err)
	}
	if installerToken.User.Sid.Equals(serviceSID) {
		return errors.New("service SID must be distinct from the installer process identity")
	}
	clean := filepath.Clean(path)
	if err := validateStateTreeNoHardLinks(clean); err != nil {
		return fmt.Errorf("preflight state tree before ACL restriction: %w", err)
	}
	principal := "*" + serviceSID.String()

	// Protect the state-directory root and make the allowed principals
	// inheritable. Do not apply /inheritance:r recursively: doing so removes
	// inherited ACEs from existing files before the new parent ACEs can
	// propagate to them.
	if err := runTrustedICACLS(
		clean,
		"/inheritance:r",
		"/grant:r",
		principal+":(OI)(CI)F",
		"*S-1-5-18:(OI)(CI)F",
		"*S-1-5-32-544:(OI)(CI)F",
		"*S-1-3-4:(OI)(CI)(RC)",
	); err != nil {
		return fmt.Errorf("restrict state directory ACL: %w", err)
	}

	// Existing state files were created before ACL hardening. Re-enable
	// inheritance and reset their ACLs so they receive the root directory's
	// restricted inheritable ACEs. The wildcard intentionally excludes the
	// root itself from /reset.
	children := filepath.Join(clean, "*")
	for _, args := range [][]string{
		{children, "/inheritance:e", "/T", "/C"},
		{children, "/reset", "/T", "/C"},
	} {
		if err := runTrustedICACLS(args...); err != nil {
			return fmt.Errorf("propagate state directory ACL: %w", err)
		}
	}
	// Resetting DACLs does not change existing file owners. Normalize owners
	// too, otherwise an attacker-owned pre-existing file retains implicit
	// WRITE_DAC despite the newly restricted inherited DACL.
	if err := runTrustedICACLS(clean, "/setowner", "*S-1-5-32-544", "/T", "/C"); err != nil {
		return fmt.Errorf("set service-state tree owner to Administrators: %w", err)
	}
	if err := protectStateDirectoryOwnerAndACL(clean, serviceSIDText); err != nil {
		return fmt.Errorf("establish and verify service-state root security: %w", err)
	}
	return nil
}
