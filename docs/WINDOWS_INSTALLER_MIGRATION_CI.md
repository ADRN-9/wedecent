# Windows privileged installer test runner

The installer migration and service-account integration tests create local users,
change protected filesystem ACLs, assign and remove service logon rights, and
install, start, stop, and uninstall a temporary Windows service. They are not
ordinary unprivileged CI tests.

The `windows-privileged-installer` job is intentionally restricted to a
self-hosted runner carrying all of these labels:

`self-hosted`, `Windows`, `X64`, `wedecent-qualified`

Do not attach `wedecent-qualified` until the runner has been independently
qualified for this workload. The runner must be:

- A dedicated disposable VM or ephemeral one-job Windows runner on a supported,
  fully security-patched Windows host.
- x64, administrator-capable, and able to load the Microsoft.PowerShell.LocalAccounts
  module and run Windows PowerShell 5.1 plus PowerShell 7 (pwsh).
- Isolated from production credentials, customer data, shared host credential
  stores, and production service installations.
- Free of deployment, signing, payment, cloud, and production repository secrets.
- Configured without inbound public RDP/WinRM or unattended remote-access agents.
- Able to discard the VM/runner after the job, including temporary local accounts,
  profiles, service registrations, ACL changes, and test directories.

The tests deliberately fail rather than delete their recovery fixtures when a
service-state migration journal remains or its status cannot be established.
A failed cleanup is an artifact to preserve and investigate, not a reason to
re-run on a shared machine.

The ordinary `windows-agent` job performs PowerShell parsing and unprivileged
Go tests on the hosted Windows runner. It does not execute either elevated
installer test. The privileged job remains queued until a correctly qualified
runner with the reserved label is available. Do not substitute the coordinator
host or an unqualified physical Windows machine.


## Filesystem cleanup boundary

The migration tests enumerate every entry beneath their unique temporary ProgramData
root before cleanup. Cleanup fails closed if enumeration is incomplete, a reparse
point or multiply-linked file is present, a recovery journal exists at any depth,
or the isolated root's file identity changes during the scan. The test harness
rechecks journals and the root identity immediately before its recursive removal.

This is a defensive path-based cleanup boundary, not an atomic handle-relative
recursive deletion primitive. It rejects reparse points and multiply-linked files,
and rechecks enumerated identities, but it does not retain directory handles
through deletion. A privileged concurrent actor able to substitute a parent
component between the final identity check and PowerShell's recursive removal
could still race that operation.

The installer has the same remaining boundary: state-root cleanup uses
Remove-Item -Recurse, and migration/recovery journal removal uses path-based
Remove-Item after native file-identity and ACL revalidation. Before recursive
state cleanup, the installer now rejects reparse points and multiply-linked files
and rechecks root, parent, and enumerated entry identities. Empty-parent cleanup
also rechecks its directory identity. These checks narrow the substitution window
but do not retain handles through deletion. The ACL writes themselves remain
handle-bound and identity-checked; journal unlink and recursive directory deletion
are not. A parent-component substitution after the final
validation could therefore redirect a path-based delete. The current changes
do not claim to eliminate that race. A future fix requires native handle-relative
deletion/unlink using retained parent and target handles, no reparse traversal,
and identity checks held through the destructive operation.

The test runner must therefore remain a dedicated disposable VM with no untrusted
concurrent local principals. Native Windows verification is required; no claim
of complete path-race elimination is made.
