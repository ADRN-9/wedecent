//go:build windows

package winservice

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	scManagerConnect                = 0x0001
	serviceQueryConfig              = 0x0001
	serviceQueryStatus              = 0x0004
	processQueryLimitedInformation  = 0x1000
	processSynchronize              = 0x00100000
	tokenQuery                      = 0x0008
	waitObject0                     = 0x00000000
	waitTimeout                     = 0x00000102
)

type queryServiceConfig struct {
	ServiceType      uint32
	StartType        uint32
	ErrorControl     uint32
	BinaryPathName   *uint16
	LoadOrderGroup   *uint16
	TagID            uint32
	Dependencies     *uint16
	ServiceStartName *uint16
	DisplayName      *uint16
}

type serviceIdentityObservation struct {
	serviceType       uint32
	statusServiceType uint32
	state             uint32
	processID         uint32
	startName         string
	binaryPathName    string
}

type serviceProcessIdentity struct {
	processID    uint32
	creationTime uint64
	exitTime     uint64
	imagePath    string
}

type serviceIdentityOps interface {
	queryService(name string) (serviceIdentityObservation, error)
	resolveAccountSID(account string) (string, error)
	openProcess(pid uint32) (windows.Handle, error)
	inspectProcess(handle windows.Handle) (serviceProcessIdentity, error)
	inspectProcessToken(handle windows.Handle) (sid string, administrative bool, err error)
	processRunning(handle windows.Handle) (bool, error)
	closeProcess(handle windows.Handle)
}

type windowsServiceIdentityOps struct{}

var procQueryServiceConfigW = syscall.NewLazyDLL("advapi32.dll").NewProc("QueryServiceConfigW")

// verifyCurrentServiceIdentity proves that the current process is the running
// SCM instance configured for the expected dedicated local account.
func verifyCurrentServiceIdentity(serviceName, expectedSIDText, expectedExecutable string, currentPID uint32, ops serviceIdentityOps) error {
	if strings.TrimSpace(serviceName) == "" {
		return errors.New("SCM service name is required")
	}
	expectedSID, err := windows.StringToSid(expectedSIDText)
	if err != nil || expectedSID.String() != expectedSIDText || !serviceProcessIdentityAllowed(expectedSID) {
		return errors.New("expected service SID is malformed or is not a dedicated local-account SID")
	}
	expectedImage, err := normalizeServiceExecutablePath(expectedExecutable)
	if err != nil {
		return fmt.Errorf("resolve expected service executable: %w", err)
	}
	if currentPID == 0 {
		return errors.New("current service process ID is unavailable")
	}

	first, err := ops.queryService(serviceName)
	if err != nil {
		return fmt.Errorf("query initial SCM service configuration and status: %w", err)
	}
	if err := validateServiceIdentityObservation(first, expectedSIDText, expectedImage, ops); err != nil {
		return fmt.Errorf("initial SCM observation: %w", err)
	}
	if first.processID != currentPID {
		return fmt.Errorf("SCM service PID %d does not identify the current process %d", first.processID, currentPID)
	}

	// Retain this handle through the second SCM observation. PID equality alone
	// is insufficient because a stopped process may otherwise be replaced.
	process, err := ops.openProcess(first.processID)
	if err != nil {
		return fmt.Errorf("open SCM service process %d: %w", first.processID, err)
	}
	defer ops.closeProcess(process)

	initialProcess, err := ops.inspectProcess(process)
	if err != nil {
		return fmt.Errorf("inspect SCM service process: %w", err)
	}
	if err := validateServiceProcessIdentity(initialProcess, first.processID, currentPID, expectedImage); err != nil {
		return err
	}
	running, err := ops.processRunning(process)
	if err != nil {
		return fmt.Errorf("verify SCM service process is running: %w", err)
	}
	if !running {
		return errors.New("SCM service process exited during identity verification")
	}

	tokenSID, administrative, err := ops.inspectProcessToken(process)
	if err != nil {
		return fmt.Errorf("inspect SCM service process token: %w", err)
	}
	if tokenSID != expectedSIDText {
		return fmt.Errorf("SCM service TokenUser SID %s does not match configured SID %s", tokenSID, expectedSIDText)
	}
	if administrative {
		return errors.New("SCM service process token has administrative membership")
	}

	second, err := ops.queryService(serviceName)
	if err != nil {
		return fmt.Errorf("query final SCM service configuration and status: %w", err)
	}
	if err := validateServiceIdentityObservation(second, expectedSIDText, expectedImage, ops); err != nil {
		return fmt.Errorf("final SCM observation: %w", err)
	}
	if !sameServiceIdentityObservation(first, second) {
		return errors.New("SCM service configuration, account, type, or PID changed during identity verification")
	}

	running, err = ops.processRunning(process)
	if err != nil {
		return fmt.Errorf("recheck SCM service process after final observation: %w", err)
	}
	if !running {
		return errors.New("SCM service process exited or restarted during identity verification")
	}
	finalProcess, err := ops.inspectProcess(process)
	if err != nil {
		return fmt.Errorf("reinspect retained SCM service process handle: %w", err)
	}
	if finalProcess.processID != initialProcess.processID ||
		finalProcess.creationTime != initialProcess.creationTime ||
		!sameExecutablePath(finalProcess.imagePath, initialProcess.imagePath) {
		return errors.New("retained SCM process handle no longer identifies the original process instance")
	}
	if err := validateServiceProcessIdentity(finalProcess, second.processID, currentPID, expectedImage); err != nil {
		return err
	}
	running, err = ops.processRunning(process)
	if err != nil {
		return fmt.Errorf("verify SCM service process remains running: %w", err)
	}
	if !running {
		return errors.New("SCM service process exited before identity verification completed")
	}
	return nil
}

func validateServiceIdentityObservation(observation serviceIdentityObservation, expectedSIDText, expectedImage string, ops serviceIdentityOps) error {
	if observation.serviceType != serviceWin32OwnProcess || observation.statusServiceType != serviceWin32OwnProcess {
		return fmt.Errorf("SCM service must be configured as WIN32_OWN_PROCESS (config=%#x status=%#x)", observation.serviceType, observation.statusServiceType)
	}
	if observation.state != serviceRunning || observation.processID == 0 {
		return fmt.Errorf("SCM service is not stably running (state=%s pid=%d)", stateName(observation.state), observation.processID)
	}
	if strings.TrimSpace(observation.startName) == "" || isBuiltinOrVirtualServiceAccount(observation.startName) {
		return errors.New("SCM service uses a built-in, virtual, or empty service identity")
	}
	configuredSID, err := ops.resolveAccountSID(observation.startName)
	if err != nil {
		return fmt.Errorf("resolve SCM StartName %q to a dedicated local-account SID: %w", observation.startName, err)
	}
	resolvedSID, err := windows.StringToSid(configuredSID)
	if err != nil || resolvedSID.String() != configuredSID || !serviceProcessIdentityAllowed(resolvedSID) {
		return errors.New("SCM StartName did not resolve to a canonical dedicated local-account SID")
	}
	if configuredSID != expectedSIDText {
		return fmt.Errorf("SCM StartName SID %s does not match installer-configured SID %s", configuredSID, expectedSIDText)
	}
	configuredImage, err := serviceBinaryExecutablePath(observation.binaryPathName)
	if err != nil {
		return fmt.Errorf("parse SCM BinaryPathName: %w", err)
	}
	if !sameExecutablePath(configuredImage, expectedImage) {
		return fmt.Errorf("SCM BinaryPathName executable %q does not match current service executable %q", configuredImage, expectedImage)
	}
	return nil
}

func validateServiceProcessIdentity(process serviceProcessIdentity, servicePID, currentPID uint32, expectedImage string) error {
	if process.processID == 0 || process.processID != servicePID || process.processID != currentPID {
		return fmt.Errorf("opened process identity mismatch (handle PID=%d SCM PID=%d current PID=%d)", process.processID, servicePID, currentPID)
	}
	if process.creationTime == 0 || process.exitTime != 0 {
		return errors.New("SCM service process has an invalid creation time or has exited")
	}
	if !sameExecutablePath(process.imagePath, expectedImage) {
		return fmt.Errorf("SCM process executable %q does not match expected executable %q", process.imagePath, expectedImage)
	}
	return nil
}

func sameServiceIdentityObservation(first, second serviceIdentityObservation) bool {
	return first.serviceType == second.serviceType &&
		first.statusServiceType == second.statusServiceType &&
		first.processID == second.processID &&
		strings.EqualFold(strings.TrimSpace(first.startName), strings.TrimSpace(second.startName)) &&
		strings.EqualFold(strings.TrimSpace(first.binaryPathName), strings.TrimSpace(second.binaryPathName))
}

func serviceBinaryExecutablePath(binaryPathName string) (string, error) {
	arguments, err := windows.DecomposeCommandLine(binaryPathName)
	if err != nil {
		return "", err
	}
	if len(arguments) == 0 || strings.TrimSpace(arguments[0]) == "" {
		return "", errors.New("SCM BinaryPathName has no executable")
	}
	return normalizeServiceExecutablePath(arguments[0])
}

func normalizeServiceExecutablePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("executable path is empty")
	}
	fullPath, err := windows.FullPath(path)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(strings.ToLower(fullPath), "\\\\?\\unc\\") {
		fullPath = "\\\\" + fullPath[len("\\\\?\\unc\\"):]
	} else if strings.HasPrefix(fullPath, "\\\\?\\") {
		fullPath = fullPath[4:]
	}
	return filepath.Clean(fullPath), nil
}

func sameExecutablePath(first, second string) bool {
	firstPath, firstErr := normalizeServiceExecutablePath(first)
	secondPath, secondErr := normalizeServiceExecutablePath(second)
	return firstErr == nil && secondErr == nil && strings.EqualFold(firstPath, secondPath)
}

func isBuiltinOrVirtualServiceAccount(account string) bool {
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(account)), ""))
	switch normalized {
	case "localsystem", "system", ".\\localsystem", "ntauthority\\system",
		"localservice", ".\\localservice", "ntauthority\\localservice",
		"networkservice", ".\\networkservice", "ntauthority\\networkservice":
		return true
	}
	return strings.HasPrefix(normalized, "ntservice\\") ||
		strings.HasPrefix(normalized, ".\\ntservice\\")
}

// resolveConfiguredServiceAccountSID validates SCM's StartName without
// comparing it to the current process SID: this code runs inside that account.
func resolveConfiguredServiceAccountSID(account string) (string, error) {
	account = strings.TrimSpace(account)
	if account == "" || isBuiltinOrVirtualServiceAccount(account) {
		return "", errors.New("SCM StartName is not a dedicated local user account")
	}
	computerName, err := syscall.ComputerName()
	if err != nil {
		return "", fmt.Errorf("resolve local computer name: %w", err)
	}
	localName, err := localAccountLookupName(account, computerName)
	if err != nil {
		return "", err
	}
	lookupAccount := qualifyAccountForLookup(account, computerName)
	sid, domain, accountType, err := syscall.LookupSID("", lookupAccount)
	if err != nil {
		return "", fmt.Errorf("resolve SCM service account %q: %w", account, err)
	}
	if sid == nil || accountType != 1 || !strings.EqualFold(domain, computerName) {
		return "", errors.New("SCM StartName is not a local user account")
	}
	sidText, err := sid.String()
	if err != nil {
		return "", fmt.Errorf("serialize SCM service account SID: %w", err)
	}
	groups, err := localAccountGroupSIDs(localName)
	if err != nil {
		return "", fmt.Errorf("resolve SCM service account groups: %w", err)
	}
	sidAfter, domainAfter, accountTypeAfter, err := syscall.LookupSID("", lookupAccount)
	if err != nil || sidAfter == nil || accountTypeAfter != accountType {
		return "", errors.New("SCM service account identity changed during validation")
	}
	sidAfterText, err := sidAfter.String()
	if err != nil || sidAfterText != sidText || !strings.EqualFold(domainAfter, domain) {
		return "", errors.New("SCM service account identity changed during validation")
	}
	serviceSID, err := windows.StringToSid(sidText)
	if err != nil || !serviceProcessIdentityAllowed(serviceSID) {
		return "", errors.New("SCM service account SID is not a dedicated local user SID")
	}
	for _, group := range groups {
		if name := prohibitedServiceAccountGroupName(group); name != "" {
			return "", fmt.Errorf("SCM service account belongs to prohibited privileged group %s", name)
		}
	}
	return sidText, nil
}

func (windowsServiceIdentityOps) resolveAccountSID(account string) (string, error) {
	return resolveConfiguredServiceAccountSID(account)
}

func (windowsServiceIdentityOps) queryService(name string) (serviceIdentityObservation, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return serviceIdentityObservation{}, err
	}
	manager, _, callErr := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if manager == 0 {
		return serviceIdentityObservation{}, winCallError("OpenSCManagerW(identity query)", callErr)
	}
	defer closeServiceHandle(manager)

	service, _, callErr := procOpenServiceW.Call(manager, uintptr(unsafe.Pointer(namePtr)), serviceQueryConfig|serviceQueryStatus)
	if service == 0 {
		return serviceIdentityObservation{}, winCallError("OpenServiceW(identity query)", callErr)
	}
	defer closeServiceHandle(service)

	config, err := queryServiceConfigHandle(windows.Handle(service))
	if err != nil {
		return serviceIdentityObservation{}, err
	}
	status, err := queryStatusHandle(service)
	if err != nil {
		return serviceIdentityObservation{}, err
	}
	if config.ServiceStartName == nil || config.BinaryPathName == nil {
		return serviceIdentityObservation{}, errors.New("SCM service configuration omitted StartName or BinaryPathName")
	}
	return serviceIdentityObservation{
		serviceType:       config.ServiceType,
		statusServiceType: status.ServiceType,
		state:             status.CurrentState,
		processID:         status.ProcessID,
		startName:         windows.UTF16PtrToString(config.ServiceStartName),
		binaryPathName:    windows.UTF16PtrToString(config.BinaryPathName),
	}, nil
}

func queryServiceConfigHandle(service windows.Handle) (*queryServiceConfig, error) {
	var needed uint32
	result, _, callErr := procQueryServiceConfigW.Call(
		uintptr(service),
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
	)
	if result != 0 || needed < uint32(unsafe.Sizeof(queryServiceConfig{})) {
		return nil, winCallError("QueryServiceConfigW(size)", callErr)
	}
	if needed > 1<<20 {
		return nil, fmt.Errorf("QueryServiceConfigW returned an excessive configuration size: %d", needed)
	}
	buffer := make([]byte, needed)
	result, _, callErr = procQueryServiceConfigW.Call(
		uintptr(service),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if result == 0 {
		return nil, winCallError("QueryServiceConfigW", callErr)
	}
	config := (*queryServiceConfig)(unsafe.Pointer(&buffer[0]))
	if config.BinaryPathName == nil || config.ServiceStartName == nil {
		return nil, errors.New("QueryServiceConfigW returned incomplete service configuration")
	}
	return config, nil
}

func (windowsServiceIdentityOps) openProcess(pid uint32) (windows.Handle, error) {
	return windows.OpenProcess(processQueryLimitedInformation|processSynchronize, false, pid)
}

func (windowsServiceIdentityOps) inspectProcess(handle windows.Handle) (serviceProcessIdentity, error) {
	pid, err := windows.GetProcessId(handle)
	if err != nil {
		return serviceProcessIdentity{}, err
	}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return serviceProcessIdentity{}, err
	}
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return serviceProcessIdentity{}, err
	}
	if size == 0 || size > uint32(len(buffer)) {
		return serviceProcessIdentity{}, errors.New("QueryFullProcessImageName returned an invalid path length")
	}
	return serviceProcessIdentity{
		processID:    pid,
		creationTime: uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime),
		exitTime:     uint64(exit.HighDateTime)<<32 | uint64(exit.LowDateTime),
		imagePath:    windows.UTF16ToString(buffer[:size]),
	}, nil
}

func (windowsServiceIdentityOps) inspectProcessToken(handle windows.Handle) (string, bool, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(handle, tokenQuery, &token); err != nil {
		return "", false, err
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return "", false, err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return "", false, err
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return "", false, err
	}
	groupSIDs := make([]*windows.SID, 0, len(groups.AllGroups()))
	for _, group := range groups.AllGroups() {
		groupSIDs = append(groupSIDs, group.Sid)
	}
	buffer := make([]byte, 64*1024)
	var returned uint32
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buffer[0], uint32(len(buffer)), &returned); err != nil {
		return "", false, fmt.Errorf("read SCM process token privileges: %w", err)
	}
	if returned < uint32(unsafe.Sizeof(windows.Tokenprivileges{})) || returned > uint32(len(buffer)) {
		return "", false, errors.New("SCM process token privilege information has an invalid size")
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	if err := validateServiceTokenPolicy(groupSIDs, privileges.AllPrivileges()); err != nil {
		return "", false, err
	}
	adminSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return "", false, err
	}
	administrative, err := token.IsMember(adminSID)
	if err != nil {
		return "", false, fmt.Errorf("check SCM process administrative membership: %w", err)
	}
	return sid, administrative, nil
}

func (windowsServiceIdentityOps) processRunning(handle windows.Handle) (bool, error) {
	result, err := windows.WaitForSingleObject(handle, 0)
	if err != nil {
		return false, err
	}
	switch result {
	case waitTimeout:
		return true, nil
	case waitObject0:
		return false, nil
	default:
		return false, fmt.Errorf("WaitForSingleObject returned unexpected status %#x", result)
	}
}

func (windowsServiceIdentityOps) closeProcess(handle windows.Handle) {
	_ = windows.CloseHandle(handle)
}
