//go:build windows

package terminal

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const procThreadAttributePseudoConsole = 0x00020016

var (
	brokerProtectionOnce sync.Once
	brokerProtectionErr error

	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	advapi32Terminal           = syscall.NewLazyDLL("advapi32.dll")
	procCreatePseudoConsole   = kernel32.NewProc("CreatePseudoConsole")
	procResizePseudoConsole   = kernel32.NewProc("ResizePseudoConsole")
	procClosePseudoConsole    = kernel32.NewProc("ClosePseudoConsole")
	procTerminateJobObject       = kernel32.NewProc("TerminateJobObject")
	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procThread32First            = kernel32.NewProc("Thread32First")
	procThread32Next             = kernel32.NewProc("Thread32Next")
	procOpenThread               = kernel32.NewProc("OpenThread")
	procGetCurrentThreadID       = kernel32.NewProc("GetCurrentThreadId")
	procGetProcessIdOfThread    = kernel32.NewProc("GetProcessIdOfThread")
	procCreateRestrictedToken = advapi32Terminal.NewProc("CreateRestrictedToken")
)

type threadEntry32 struct {
	Size           uint32
	Usage          uint32
	ThreadID       uint32
	OwnerProcessID uint32
	BasePriority   int32
	DeltaPriority  int32
	Flags          uint32
}

type tokenDefaultDACL struct {
	DefaultDacl *windows.ACL
}

type windowsExitError struct{ code uint32 }

func (e windowsExitError) Error() string { return fmt.Sprintf("process exited with code %d", e.code) }
func (e windowsExitError) ExitCode() int { return int(e.code) }

func Start(shell string, cols, rows uint16, term string) (*PTY, error) {
	if shell == "" {
		shell = defaultWindowsShell()
	}
	if !filepath.IsAbs(shell) {
		return nil, errors.New("shell must be an absolute path")
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}

	token, serviceSID, terminalSID, err := createRestrictedTerminalToken()
	if err != nil {
		return nil, fmt.Errorf("create restricted terminal token: %w", err)
	}
	defer token.Close()
	profileDir, err := createTerminalProfile(serviceSID, terminalSID)
	if err != nil {
		return nil, fmt.Errorf("create isolated terminal profile: %w", err)
	}
	profileCleanup := func() {
		_ = os.RemoveAll(profileDir)
	}
	envBlock, err := terminalEnvironment(profileDir, term)
	if err != nil {
		profileCleanup()
		return nil, fmt.Errorf("build restricted terminal environment: %w", err)
	}

	inputRead, inputWrite, err := os.Pipe()
	if err != nil {
		profileCleanup()
		return nil, fmt.Errorf("create ConPTY input pipe: %w", err)
	}
	outputRead, outputWrite, err := os.Pipe()
	if err != nil {
		_ = inputRead.Close()
		_ = inputWrite.Close()
		profileCleanup()
		return nil, fmt.Errorf("create ConPTY output pipe: %w", err)
	}
	cleanupPipes := func() {
		_ = inputRead.Close()
		_ = inputWrite.Close()
		_ = outputRead.Close()
		_ = outputWrite.Close()
	}

	var hpc uintptr
	hr, _, _ := procCreatePseudoConsole.Call(
		uintptr(packCoord(cols, rows)),
		inputRead.Fd(),
		outputWrite.Fd(),
		0,
		uintptr(unsafe.Pointer(&hpc)),
	)
	if failedHRESULT(hr) {
		cleanupPipes()
		profileCleanup()
		return nil, fmt.Errorf("CreatePseudoConsole failed: HRESULT 0x%08x", uint32(hr))
	}

	// CreatePseudoConsole duplicates the PTY-side pipe handles into the console
	// host. Keep only the host-side read/write ends in this process.
	_ = inputRead.Close()
	_ = outputWrite.Close()

	cleanupConsole := func() {
		if hpc != 0 {
			procClosePseudoConsole.Call(hpc)
			hpc = 0
		}
		_ = inputWrite.Close()
		_ = outputRead.Close()
		profileCleanup()
	}

	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		cleanupConsole()
		return nil, fmt.Errorf("allocate ConPTY process attribute list: %w", err)
	}
	defer attrList.Delete()

	if err := attrList.Update(
		procThreadAttributePseudoConsole,
		unsafe.Pointer(hpc),
		unsafe.Sizeof(hpc),
	); err != nil {
		cleanupConsole()
		return nil, fmt.Errorf("set ConPTY process attribute: %w", err)
	}

	si := windows.StartupInfoEx{
		ProcThreadAttributeList: attrList.List(),
	}
	si.Cb = uint32(unsafe.Sizeof(si))
	// Do not inherit the broker's console handles. The pseudoconsole attribute
	// supplies the only intended terminal input/output channel.
	si.Flags = windows.STARTF_USESTDHANDLES

	appName, err := windows.UTF16PtrFromString(shell)
	if err != nil {
		cleanupConsole()
		return nil, fmt.Errorf("encode shell application path: %w", err)
	}
	commandLine := syscall.EscapeArg(shell)
	switch strings.ToLower(filepath.Base(shell)) {
	case "powershell.exe", "pwsh.exe":
		commandLine += " -NoProfile"
	}
	cmdLine, err := windows.UTF16PtrFromString(commandLine)
	if err != nil {
		cleanupConsole()
		return nil, fmt.Errorf("encode shell command line: %w", err)
	}
	currentDir, err := windows.UTF16PtrFromString(profileDir)
	if err != nil {
		cleanupConsole()
		return nil, fmt.Errorf("encode isolated terminal working directory: %w", err)
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		cleanupConsole()
		return nil, fmt.Errorf("create terminal job object: %w", err)
	}
	jobLimits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	jobLimits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	jobResult, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jobLimits)),
		uint32(unsafe.Sizeof(jobLimits)),
	)
	if err != nil || jobResult == 0 {
		_ = windows.CloseHandle(job)
		cleanupConsole()
		if err != nil {
			return nil, fmt.Errorf("configure terminal job object: %w", err)
		}
		return nil, errors.New("configure terminal job object returned failure")
	}

	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.CREATE_SUSPENDED)
	err = windows.CreateProcessAsUser(
		token,
		appName,
		cmdLine,
		nil,
		nil,
		false,
		flags,
		&envBlock[0],
		currentDir,
		&si.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(appName)
	runtime.KeepAlive(cmdLine)
	runtime.KeepAlive(currentDir)
	if err != nil {
		_ = windows.CloseHandle(job)
		cleanupConsole()
		return nil, fmt.Errorf("start restricted shell with ConPTY: %w", err)
	}

	cleanupSuspendedProcess := func() {
		_ = windows.TerminateProcess(pi.Process, 1)
		_, _ = windows.WaitForSingleObject(pi.Process, 5000)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(job)
		cleanupConsole()
	}
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		cleanupSuspendedProcess()
		return nil, fmt.Errorf("assign terminal process to kill-on-close job: %w", err)
	}
	previousSuspendCount, err := windows.ResumeThread(pi.Thread)
	if err != nil || previousSuspendCount != 1 {
		cleanupSuspendedProcess()
		if err != nil {
			return nil, fmt.Errorf("resume restricted terminal process: %w", err)
		}
		return nil, fmt.Errorf("resume restricted terminal process returned unexpected suspend count %d", previousSuspendCount)
	}
	_ = windows.CloseHandle(pi.Thread)

	p := &PTY{
		reader: outputRead,
		writer: inputWrite,
	}
	var waitOnce sync.Once
	var waitErr error
	wait := func() error {
		waitOnce.Do(func() {
			result, err := windows.WaitForSingleObject(pi.Process, windows.INFINITE)
			if err != nil {
				waitErr = err
				return
			}
			if result != 0 {
				waitErr = fmt.Errorf("wait for terminal process returned status %d", result)
				return
			}
			var code uint32
			if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
				waitErr = err
				return
			}
			if code != 0 {
				waitErr = windowsExitError{code: code}
			}
		})
		return waitErr
	}
	p.wait = wait
	p.resize = func(cols, rows uint16) error {
		if cols == 0 {
			cols = 80
		}
		if rows == 0 {
			rows = 24
		}
		hr, _, _ := procResizePseudoConsole.Call(hpc, uintptr(packCoord(cols, rows)))
		if failedHRESULT(hr) {
			return fmt.Errorf("ResizePseudoConsole failed: HRESULT 0x%08x", uint32(hr))
		}
		return nil
	}
	p.close = func() error {
		var closeErrors []error
		if err := inputWrite.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			closeErrors = append(closeErrors, err)
		}
		if err := outputRead.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			closeErrors = append(closeErrors, err)
		}

		// Closing the job handle is the authoritative process-tree cleanup.
		// The job does not permit breakaway and has KILL_ON_JOB_CLOSE set.
		if err := windows.CloseHandle(job); err != nil {
			procTerminateJobObject.Call(uintptr(job), 1)
			closeErrors = append(closeErrors, fmt.Errorf("close terminal job object: %w", err))
			_ = windows.TerminateProcess(pi.Process, 1)
		}
		_ = wait()
		if err := windows.CloseHandle(pi.Process); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close terminal process handle: %w", err))
		}
		if hr, _, _ := procClosePseudoConsole.Call(hpc); failedHRESULT(hr) {
			closeErrors = append(closeErrors, fmt.Errorf("ClosePseudoConsole failed: HRESULT 0x%08x", uint32(hr)))
		}
		if err := os.RemoveAll(profileDir); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("remove isolated terminal profile: %w", err))
		}
		return errors.Join(closeErrors...)
	}
	return p, nil
}

func createRestrictedTerminalToken() (windows.Token, *windows.SID, *windows.SID, error) {
	var processToken windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE,
		&processToken,
	); err != nil {
		return 0, nil, nil, fmt.Errorf("open broker process token: %w", err)
	}
	defer processToken.Close()

	user, err := processToken.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		if err != nil {
			return 0, nil, nil, fmt.Errorf("read broker token user: %w", err)
		}
		return 0, nil, nil, errors.New("broker token has no user SID")
	}
	serviceSID := user.User.Sid
	groups, err := processToken.GetTokenGroups()
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read broker token groups: %w", err)
	}
	usersSID, err := windows.StringToSid("S-1-5-32-545")
	if err != nil {
		return 0, nil, nil, err
	}
	authenticatedUsersSID, err := windows.StringToSid("S-1-5-11")
	if err != nil {
		return 0, nil, nil, err
	}
	if !tokenHasEnabledGroup(groups, usersSID) || !tokenHasEnabledGroup(groups, authenticatedUsersSID) {
		return 0, nil, nil, errors.New("broker token lacks enabled BUILTIN Users or Authenticated Users membership")
	}
	// Protect the broker's default DACL before CreateRestrictedToken allocates
	// the terminal token object; that object must not inherit the old DACL.
	if err := protectCurrentBrokerProcess(serviceSID); err != nil {
		return 0, nil, nil, fmt.Errorf("protect broker before restricted token creation: %w", err)
	}
	terminalSID, err := newTerminalIsolationSID()
	if err != nil {
		return 0, nil, nil, err
	}

	disabledGroupSIDs := map[string]struct{}{
		"S-1-5-32-544": {},
		"S-1-5-32-547": {},
		"S-1-5-32-548": {},
		"S-1-5-32-549": {},
		"S-1-5-32-550": {},
		"S-1-5-32-551": {},
		"S-1-5-32-552": {},
		"S-1-5-32-555": {},
		"S-1-5-32-556": {},
		"S-1-5-32-569": {},
		"S-1-5-32-573": {},
		"S-1-5-32-578": {},
		"S-1-5-32-580": {},
	}
	disabled := make([]windows.SIDAndAttributes, 0, len(disabledGroupSIDs))
	restricted := make([]windows.SIDAndAttributes, 0, 4)
	appendRestricted := func(sid *windows.SID) {
		if sid == nil {
			return
		}
		for _, existing := range restricted {
			if existing.Sid != nil && existing.Sid.Equals(sid) {
				return
			}
		}
		restricted = append(restricted, windows.SIDAndAttributes{Sid: sid})
	}
	appendRestricted(usersSID)
	appendRestricted(authenticatedUsersSID)
	appendRestricted(terminalSID)
	for _, group := range groups.AllGroups() {
		if group.Sid == nil {
			continue
		}
		if _, prohibited := disabledGroupSIDs[group.Sid.String()]; prohibited &&
			group.Attributes&windows.SE_GROUP_ENABLED != 0 &&
			group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			disabled = append(disabled, windows.SIDAndAttributes{Sid: group.Sid})
		}
		if group.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			appendRestricted(group.Sid)
		}
	}

	var disabledPtr uintptr
	if len(disabled) > 0 {
		disabledPtr = uintptr(unsafe.Pointer(&disabled[0]))
	}
	var restrictedPtr uintptr
	if len(restricted) == 0 {
		return 0, nil, nil, errors.New("terminal restricted SID set is empty")
	}
	restrictedPtr = uintptr(unsafe.Pointer(&restricted[0]))

	// DISABLE_MAX_PRIVILEGE only disables privileges; a child can re-enable
	// existing privileges with AdjustTokenPrivileges. Delete broker privileges
	// instead, retaining only SeChangeNotifyPrivilege.
	privilegesToDelete, err := terminalPrivilegesToDelete(processToken)
	if err != nil {
		return 0, nil, nil, err
	}
	var privilegesToDeletePtr uintptr
	if len(privilegesToDelete) > 0 {
		privilegesToDeletePtr = uintptr(unsafe.Pointer(&privilegesToDelete[0]))
	}

	var restrictedToken windows.Token
	result, _, callErr := procCreateRestrictedToken.Call(
		uintptr(processToken),
		0,
		uintptr(len(disabled)),
		disabledPtr,
		uintptr(len(privilegesToDelete)),
		privilegesToDeletePtr,
		uintptr(len(restricted)),
		restrictedPtr,
		uintptr(unsafe.Pointer(&restrictedToken)),
	)
	runtime.KeepAlive(disabled)
	runtime.KeepAlive(privilegesToDelete)
	runtime.KeepAlive(restricted)
	if result == 0 {
		if callErr != syscall.Errno(0) {
			return 0, nil, nil, fmt.Errorf("CreateRestrictedToken: %w", callErr)
		}
		return 0, nil, nil, errors.New("CreateRestrictedToken failed")
	}
	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		restrictedToken,
		windows.READ_CONTROL|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		_ = restrictedToken.Close()
		return 0, nil, nil, fmt.Errorf("duplicate restricted primary token: %w", err)
	}
	_ = restrictedToken.Close()
	restrictedToken = primaryToken
	terminalDefaultDACL := "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" +
		serviceSID.String() + ")(A;;FA;;;" + terminalSID.String() + ")"
	if err := setTokenDefaultDACL(restrictedToken, terminalDefaultDACL); err != nil {
		_ = restrictedToken.Close()
		return 0, nil, nil, fmt.Errorf("set restricted terminal default DACL: %w", err)
	}
	if err := verifyRestrictedTerminalToken(restrictedToken, serviceSID, terminalSID, usersSID, authenticatedUsersSID); err != nil {
		_ = restrictedToken.Close()
		return 0, nil, nil, err
	}
	return restrictedToken, serviceSID, terminalSID, nil
}

func tokenHasEnabledGroup(groups *windows.Tokengroups, sid *windows.SID) bool {
	for _, group := range groups.AllGroups() {
		if group.Sid != nil && group.Sid.Equals(sid) &&
			group.Attributes&windows.SE_GROUP_ENABLED != 0 &&
			group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			return true
		}
	}
	return false
}

func terminalPrivilegesToDelete(token windows.Token) ([]windows.LUIDAndAttributes, error) {
	buffer := make([]byte, 64*1024)
	var returned uint32
	if err := windows.GetTokenInformation(
		token,
		windows.TokenPrivileges,
		&buffer[0],
		uint32(len(buffer)),
		&returned,
	); err != nil {
		return nil, fmt.Errorf("read broker token privileges: %w", err)
	}
	if returned < uint32(unsafe.Sizeof(uint32(0))) || returned > uint32(len(buffer)) {
		return nil, errors.New("broker token privilege information has an invalid size")
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	changeNotifyName, err := windows.UTF16PtrFromString("SeChangeNotifyPrivilege")
	if err != nil {
		return nil, err
	}
	var changeNotify windows.LUID
	if err := windows.LookupPrivilegeValue(nil, changeNotifyName, &changeNotify); err != nil {
		return nil, fmt.Errorf("resolve SeChangeNotifyPrivilege: %w", err)
	}
	deleteList := make([]windows.LUIDAndAttributes, 0, len(privileges.AllPrivileges()))
	for _, privilege := range privileges.AllPrivileges() {
		if privilege.Luid != changeNotify {
			deleteList = append(deleteList, windows.LUIDAndAttributes{Luid: privilege.Luid})
		}
	}
	runtime.KeepAlive(buffer)
	return deleteList, nil
}

func newTerminalIsolationSID() (*windows.SID, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate terminal isolation SID: %w", err)
	}
	sidText := fmt.Sprintf(
		"S-1-5-21-%d-%d-%d-%d",
		binary.LittleEndian.Uint32(nonce[0:4]),
		binary.LittleEndian.Uint32(nonce[4:8]),
		binary.LittleEndian.Uint32(nonce[8:12]),
		binary.LittleEndian.Uint32(nonce[12:16]),
	)
	sid, err := windows.StringToSid(sidText)
	if err != nil {
		return nil, fmt.Errorf("construct terminal isolation SID: %w", err)
	}
	return sid, nil
}

func verifyRestrictedTerminalToken(token windows.Token, serviceSID, terminalSID, usersSID, authenticatedUsersSID *windows.SID) error {
	var tokenType uint32
	var returned uint32
	if err := windows.GetTokenInformation(
		token,
		windows.TokenType,
		(*byte)(unsafe.Pointer(&tokenType)),
		uint32(unsafe.Sizeof(tokenType)),
		&returned,
	); err != nil {
		return fmt.Errorf("read restricted terminal token type: %w", err)
	}
	if tokenType != windows.TokenPrimary {
		return fmt.Errorf("restricted terminal token is not a primary token")
	}

	restrictedBuffer := make([]byte, 64*1024)
	returned = 0
	if err := windows.GetTokenInformation(
		token,
		windows.TokenRestrictedSids,
		&restrictedBuffer[0],
		uint32(len(restrictedBuffer)),
		&returned,
	); err != nil {
		return fmt.Errorf("read terminal restricting SIDs: %w", err)
	}
	if returned < uint32(unsafe.Sizeof(windows.Tokengroups{})) || returned > uint32(len(restrictedBuffer)) {
		return errors.New("terminal restricting SID information has an invalid size")
	}
	restrictedGroups := (*windows.Tokengroups)(unsafe.Pointer(&restrictedBuffer[0]))
	required := []*windows.SID{usersSID, authenticatedUsersSID, terminalSID}
	for _, sid := range required {
		found := false
		for _, group := range restrictedGroups.AllGroups() {
			if group.Sid != nil && group.Sid.Equals(sid) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("terminal token is missing required restricting SID %s", sid)
		}
	}
	for _, group := range restrictedGroups.AllGroups() {
		if group.Sid != nil && group.Sid.Equals(serviceSID) {
			return errors.New("terminal restricting SID set unexpectedly includes the broker account SID")
		}
	}
	runtime.KeepAlive(restrictedBuffer)

	normalGroups, err := token.GetTokenGroups()
	if err != nil {
		return fmt.Errorf("read restricted terminal token groups: %w", err)
	}
	for _, group := range normalGroups.AllGroups() {
		if group.Sid == nil {
			continue
		}
		switch group.Sid.String() {
		case "S-1-5-32-544", "S-1-5-32-547", "S-1-5-32-548", "S-1-5-32-549",
			"S-1-5-32-550", "S-1-5-32-551", "S-1-5-32-552", "S-1-5-32-555",
			"S-1-5-32-556", "S-1-5-32-569", "S-1-5-32-573", "S-1-5-32-578",
			"S-1-5-32-580":
			if group.Attributes&windows.SE_GROUP_ENABLED != 0 &&
				group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				return fmt.Errorf("restricted terminal token retains privileged group %s", group.Sid)
			}
		}
	}

	privilegeBuffer := make([]byte, 64*1024)
	returned = 0
	if err := windows.GetTokenInformation(
		token,
		windows.TokenPrivileges,
		&privilegeBuffer[0],
		uint32(len(privilegeBuffer)),
		&returned,
	); err != nil {
		return fmt.Errorf("read restricted terminal token privileges: %w", err)
	}
	if returned < uint32(unsafe.Sizeof(uint32(0))) || returned > uint32(len(privilegeBuffer)) {
		return errors.New("restricted terminal privilege information has an invalid size")
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&privilegeBuffer[0]))
	changeNotifyName, err := windows.UTF16PtrFromString("SeChangeNotifyPrivilege")
	if err != nil {
		return err
	}
	var changeNotify windows.LUID
	if err := windows.LookupPrivilegeValue(nil, changeNotifyName, &changeNotify); err != nil {
		return fmt.Errorf("resolve SeChangeNotifyPrivilege: %w", err)
	}
	for _, privilege := range privileges.AllPrivileges() {
		if privilege.Luid != changeNotify {
			return fmt.Errorf("restricted terminal token retains broker privilege LUID %d:%d", privilege.Luid.HighPart, privilege.Luid.LowPart)
		}
	}
	runtime.KeepAlive(privilegeBuffer)
	return nil
}

func protectCurrentBrokerProcess(serviceSID *windows.SID) error {
	brokerProtectionOnce.Do(func() {
		brokerProtectionErr = protectCurrentBrokerProcessOnce(serviceSID)
	})
	return brokerProtectionErr
}

func protectCurrentBrokerProcessOnce(serviceSID *windows.SID) error {
	if serviceSID == nil {
		return errors.New("broker process SID is required")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		if err != nil {
			return fmt.Errorf("read broker process SID: %w", err)
		}
		return errors.New("broker process token has no user SID")
	}
	if !user.User.Sid.Equals(serviceSID) {
		return errors.New("broker process identity changed before process ACL protection")
	}
	sddl := "D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + serviceSID.String() + ")"
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("construct broker process DACL: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("construct broker process DACL returned no ACL")
	}
	_, expectedBody, err := securityDescriptorACEBody(descriptor)
	if err != nil {
		return err
	}

	var brokerToken windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT,
		&brokerToken,
	); err != nil {
		return fmt.Errorf("open broker token for default DACL protection: %w", err)
	}
	if err := setTokenDefaultDACL(brokerToken, sddl); err != nil {
		_ = brokerToken.Close()
		return fmt.Errorf("protect broker token default DACL: %w", err)
	}
	_ = brokerToken.Close()
	if err := verifyBrokerDefaultDACL(sddl); err != nil {
		return err
	}

	handle, err := windows.OpenProcess(
		windows.READ_CONTROL|windows.WRITE_DAC,
		false,
		uint32(os.Getpid()),
	)
	if err != nil {
		return fmt.Errorf("open broker process for DACL protection: %w", err)
	}
	defer windows.CloseHandle(handle)
	securityInformation := windows.SECURITY_INFORMATION(
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION,
	)
	if err := windows.SetSecurityInfo(
		handle,
		windows.SE_KERNEL_OBJECT,
		securityInformation,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("protect broker process DACL: %w", err)
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read protected broker process DACL: %w", err)
	}
	actualBody, err := securityDescriptorDACLBody(actual)
	if err != nil {
		return err
	}
	if actualBody != expectedBody {
		return errors.New("broker process DACL does not match the exact protected OWNER RIGHTS/SYSTEM/Administrators/service SID contract")
	}
	if err := protectBrokerThreadObjects(dacl, expectedBody); err != nil {
		return fmt.Errorf("protect broker thread objects: %w", err)
	}
	return nil
}

func setTokenDefaultDACL(token windows.Token, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse token default DACL: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("token default DACL descriptor has no DACL")
	}
	value := tokenDefaultDACL{DefaultDacl: dacl}
	if err := windows.SetTokenInformation(
		token,
		windows.TokenDefaultDacl,
		(*byte)(unsafe.Pointer(&value)),
		uint32(unsafe.Sizeof(value)),
	); err != nil {
		return fmt.Errorf("SetTokenInformation(TokenDefaultDacl): %w", err)
	}
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(&value)
	return nil
}

func verifyBrokerDefaultDACL(sddl string) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("create default-DACL verification job: %w", err)
	}
	defer windows.CloseHandle(job)
	actual, err := windows.GetSecurityInfo(job, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read broker default-DACL verification job: %w", err)
	}
	expected, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	_, expectedBody, err := securityDescriptorACEBody(expected)
	if err != nil {
		return err
	}
	_, actualBody, err := securityDescriptorACEBody(actual)
	if err != nil {
		return err
	}
	if actualBody != expectedBody {
		return errors.New("broker token default DACL does not match the exact private-object contract")
	}
	return nil
}

func protectBrokerThreadObjects(dacl *windows.ACL, expectedBody string) error {
	const th32csSnapThread = 0x00000004
	snapshot, _, callErr := procCreateToolhelp32Snapshot.Call(th32csSnapThread, 0)
	if snapshot == 0 || snapshot == ^uintptr(0) {
		if callErr != syscall.Errno(0) {
			return fmt.Errorf("CreateToolhelp32Snapshot: %w", callErr)
		}
		return errors.New("CreateToolhelp32Snapshot failed")
	}
	defer windows.CloseHandle(windows.Handle(snapshot))

	var entry threadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	first, _, firstErr := procThread32First.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	if first == 0 {
		if errors.Is(firstErr, windows.ERROR_NO_MORE_FILES) {
			return errors.New("thread snapshot contained no broker threads")
		}
		if firstErr != syscall.Errno(0) {
			return fmt.Errorf("Thread32First: %w", firstErr)
		}
		return errors.New("Thread32First failed")
	}

	processID := uint32(os.Getpid())
	securityInformation := windows.SECURITY_INFORMATION(
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION,
	)
	for {
		if entry.OwnerProcessID == processID {
			threadHandle, _, openErr := procOpenThread.Call(
				uintptr(windows.READ_CONTROL|windows.WRITE_DAC),
				0,
				uintptr(entry.ThreadID),
			)
			if threadHandle == 0 {
				if !errors.Is(openErr, windows.ERROR_INVALID_PARAMETER) {
					if openErr == syscall.Errno(0) {
						return fmt.Errorf("OpenThread(%d) failed without a Windows error", entry.ThreadID)
					}
					return fmt.Errorf("OpenThread(%d) for DACL protection: %w", entry.ThreadID, openErr)
				}
			} else {
				ownerPID, _, ownerErr := procGetProcessIdOfThread.Call(threadHandle)
				if ownerPID == 0 {
					_ = windows.CloseHandle(windows.Handle(threadHandle))
					if errors.Is(ownerErr, windows.ERROR_INVALID_PARAMETER) {
						goto nextThread
					}
					if ownerErr == syscall.Errno(0) {
						return fmt.Errorf("GetProcessIdOfThread(%d) failed without a Windows error", entry.ThreadID)
					}
					return fmt.Errorf("GetProcessIdOfThread(%d): %w", entry.ThreadID, ownerErr)
				}
				if uint32(ownerPID) != processID {
					_ = windows.CloseHandle(windows.Handle(threadHandle))
					goto nextThread
				}
				handle := windows.Handle(threadHandle)
				setErr := windows.SetSecurityInfo(
					handle,
					windows.SE_KERNEL_OBJECT,
					securityInformation,
					nil,
					nil,
					dacl,
					nil,
				)
				if setErr != nil {
					_ = windows.CloseHandle(handle)
					return fmt.Errorf("set broker thread %d DACL: %w", entry.ThreadID, setErr)
				}
				actual, getErr := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
				if getErr == nil {
					var actualBody string
					actualBody, getErr = securityDescriptorDACLBody(actual)
					if getErr == nil && actualBody != expectedBody {
						getErr = errors.New("thread DACL differs from the broker private-object contract")
					}
				}
				_ = windows.CloseHandle(handle)
				if getErr != nil {
					return fmt.Errorf("verify broker thread %d DACL: %w", entry.ThreadID, getErr)
				}
			}
		}
	nextThread:
		entry.Size = uint32(unsafe.Sizeof(entry))
		next, _, nextErr := procThread32Next.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
		if next == 0 {
			if errors.Is(nextErr, windows.ERROR_NO_MORE_FILES) {
				break
			}
			if nextErr != syscall.Errno(0) {
				return fmt.Errorf("Thread32Next: %w", nextErr)
			}
			return errors.New("Thread32Next failed")
		}
	}
	return nil
}


func createTerminalProfile(serviceSID, terminalSID *windows.SID) (string, error) {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = "C:\\Windows"
	}
	tempRoot := filepath.Join(systemRoot, "Temp")
	rootName, err := windows.UTF16PtrFromString(tempRoot)
	if err != nil {
		return "", fmt.Errorf("encode Windows temporary directory: %w", err)
	}
	rootHandle, err := windows.CreateFile(
		rootName,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return "", fmt.Errorf("open Windows temporary directory: %w", err)
	}
	rootInfo := windows.ByHandleFileInformation{}
	infoErr := windows.GetFileInformationByHandle(rootHandle, &rootInfo)
	closeErr := windows.CloseHandle(rootHandle)
	if infoErr != nil {
		return "", infoErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if rootInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		rootInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", errors.New("Windows temporary directory is not a plain directory")
	}

	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" +
		serviceSID.String() + ")(A;OICI;FA;;;" + terminalSID.String() + ")"
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return "", fmt.Errorf("construct isolated terminal profile DACL: %w", err)
	}
	security := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	for attempt := 0; attempt < 8; attempt++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", fmt.Errorf("generate terminal profile name: %w", err)
		}
		path := filepath.Join(tempRoot, "WeDecent-Terminal-"+hex.EncodeToString(nonce[:]))
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return "", err
		}
		err = windows.CreateDirectory(name, &security)
		runtime.KeepAlive(descriptor)
		runtime.KeepAlive(&security)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("create isolated terminal profile directory: %w", err)
		}
		if err := verifyTerminalProfileDirectory(path, serviceSID, terminalSID); err != nil {
			_ = os.RemoveAll(path)
			return "", err
		}
		for _, subdir := range []string{
			filepath.Join(path, "AppData", "Roaming"),
			filepath.Join(path, "AppData", "Local"),
			filepath.Join(path, "Temp"),
			filepath.Join(path, "Documents"),
		} {
			if err := os.MkdirAll(subdir, 0o700); err != nil {
				_ = os.RemoveAll(path)
				return "", fmt.Errorf("create isolated terminal profile subdirectory: %w", err)
			}
		}
		return path, nil
	}
	return "", errors.New("could not allocate a unique isolated terminal profile directory")
}

func verifyTerminalProfileDirectory(path string, serviceSID, terminalSID *windows.SID) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		name,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open isolated terminal profile for verification: %w", err)
	}
	defer windows.CloseHandle(handle)
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("isolated terminal profile is not a plain directory")
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read isolated terminal profile DACL: %w", err)
	}
	body, err := securityDescriptorDACLBody(descriptor)
	if err != nil {
		return err
	}
	expected := "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" +
		serviceSID.String() + ")(A;OICI;FA;;;" + terminalSID.String() + ")"
	if body != expected {
		return errors.New("isolated terminal profile DACL does not match the exact broker/terminal SID contract")
	}
	return nil
}

func securityDescriptorDACLBody(descriptor *windows.SECURITY_DESCRIPTOR) (string, error) {
	control, body, err := securityDescriptorACEBody(descriptor)
	if err != nil {
		return "", err
	}
	if control != "P" && control != "PAI" {
		return "", fmt.Errorf("security descriptor DACL has unsupported control flags %q", control)
	}
	return body, nil
}

func securityDescriptorACEBody(descriptor *windows.SECURITY_DESCRIPTOR) (string, string, error) {
	if descriptor == nil {
		return "", "", errors.New("security descriptor is missing")
	}
	sddl := descriptor.String()
	start := strings.Index(sddl, "D:")
	if start < 0 {
		return "", "", errors.New("security descriptor has no DACL")
	}
	acl := sddl[start+2:]
	if end := strings.Index(acl, "S:"); end >= 0 {
		acl = acl[:end]
	}
	firstACE := strings.IndexByte(acl, '(')
	if firstACE < 0 {
		return "", "", errors.New("security descriptor DACL has no ACEs")
	}
	return acl[:firstACE], acl[firstACE:], nil
}

func terminalEnvironment(profileDir, term string) ([]uint16, error) {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = "C:\\Windows"
	}
	systemDrive := filepath.VolumeName(systemRoot)
	if systemDrive == "" {
		systemDrive = "C:"
	}
	profileDrive := filepath.VolumeName(profileDir)
	profilePath := strings.TrimPrefix(profileDir, profileDrive)
	tempDir := filepath.Join(profileDir, "Temp")
	values := map[string]string{
		"APPDATA":       filepath.Join(profileDir, "AppData", "Roaming"),
		"COMSPEC":       filepath.Join(systemRoot, "System32", "cmd.exe"),
		"HOMEDRIVE":     profileDrive,
		"HOMEPATH":      profilePath,
		"HOME":          profileDir,
		"LOCALAPPDATA":  filepath.Join(profileDir, "AppData", "Local"),
		"OS":            "Windows_NT",
		"PATH":          strings.Join([]string{filepath.Join(systemRoot, "System32"), systemRoot, filepath.Join(systemRoot, "System32", "Wbem"), filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0")}, ";"),
		"PATHEXT":       ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
		"PSModulePath":  filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "Modules"),
		"PROMPT":        "$P$G",
		"SYSTEMDRIVE":   systemDrive,
		"SYSTEMROOT":    systemRoot,
		"TEMP":          tempDir,
		"TMP":           tempDir,
		"USERPROFILE":   profileDir,
		"WINDIR":        systemRoot,
	}
	for _, name := range []string{
		"COMPUTERNAME",
		"NUMBER_OF_PROCESSORS",
		"PROCESSOR_ARCHITECTURE",
		"PROCESSOR_IDENTIFIER",
		"PROCESSOR_LEVEL",
		"PROCESSOR_REVISION",
		"PROGRAMDATA",
		"PROGRAMFILES",
		"PROGRAMFILES(X86)",
		"PUBLIC",
		"USERDOMAIN",
		"USERNAME",
	} {
		if value := os.Getenv(name); value != "" {
			values[name] = value
		}
	}
	if term != "" {
		values["TERM"] = term
	}

	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	block := make([]uint16, 0, 1024)
	for _, key := range keys {
		entry, err := syscall.UTF16FromString(key + "=" + values[key])
		if err != nil {
			return nil, err
		}
		block = append(block, entry...)
	}
	block = append(block, 0)
	return block, nil
}

func packCoord(cols, rows uint16) uint32 {
	return uint32(cols) | uint32(rows)<<16
}

func failedHRESULT(v uintptr) bool {
	return int32(uint32(v)) < 0
}

func defaultWindowsShell() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = "C:\\Windows"
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}
