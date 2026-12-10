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
installer test. The privileged job is gated on successful completion of
`windows-agent` and is scheduled only on a correctly qualified runner. If the
upstream job fails, the privileged job is skipped; parsing alone does not satisfy
the elevated test gate. Do not substitute the coordinator host or an unqualified
physical Windows machine.


## Recovery-aware cleanup and SCM identity

The migration-test harness captures the temporary ProgramData root and its parent
filesystem identities immediately after creating the root. A missing, inaccessible,
or replacement root is an error, not an empty journal set. Cleanup rechecks the
captured identities before recursive removal and preserves the dedicated service
identity when root identity cannot be established. Regression cases move the
original root away and replace it with a new directory at the same path; neither
case may remove the service account.

The service-state integration harness scans the complete temporary ProgramData
tree with hidden entries included. It rejects reparse points and multiply-linked
files, records and rechecks filesystem identities, and blocks deletion when any
migration journal is present at any depth. It does not delete the pairing-secret
handoff separately before this scan. The service profile, logon right and local
service account are removed only after the whole fixture tree has been safely
deleted. Nested hidden-journal and multiply-linked-journal regressions check
that recovery material, the complete tree and service account remain.

The production installer checks both the migration journal in the state-root
parent and every descendant of the state directory before fresh-install cleanup.
The recursive scan includes hidden files, rejects reparse points and hard links,
and rechecks identities. It runs again after recursive-removal preflight and
immediately before deletion. Any enumeration, access, or identity uncertainty
preserves state and the service identity. Existing nested layouts remain supported;
this does not introduce a new restriction on state-root placement.

The service integration harness now checks the `Win32_Service.StartName`,
resolves it to the dedicated local account SID, and explicitly rejects built-in
and virtual `NT SERVICE\...` identities. It inspects the running service process
token, compares its user SID to the configured account SID, and rejects an
administrative process token. Negative assertions cover a virtual service
identity, a process-token SID mismatch, and an administrative token. These are
source-level test additions until the privileged Windows harness is actually run.

## Filesystem cleanup boundary

All recursive deletion and journal unlink operations remain path-based. The
migration and service-state harnesses enumerate their temporary roots, reject
reparse points and multiply-linked files, capture root/parent/entry identities,
and revalidate them immediately before `Remove-Item -Recurse`. The production
installer performs the same defensive checks for state-root cleanup. These checks
narrow the race window but do not retain directory handles through deletion.

The production installer still unlinks migration journals with path-based
`Remove-Item` after native file-identity and ACL revalidation. A concurrent
privileged actor able to substitute the journal entry or an intermediate parent
component after the last validation and before `Remove-Item` could redirect the
unlink. Similarly, an actor able to replace the state-root or fixture-root parent
after the final identity check and before PowerShell's recursive removal could
redirect that deletion. Rechecking identities cannot make these path-based
operations atomic.

The existing `WeDecentInstallerNative` helper opens path-based handles for
file identity and handle-bound ACL reads/writes, but it does not expose
`NtCreateFile` with a retained `RootDirectory` handle or
`SetFileInformationByHandle` disposition/unlink operations. A complete fix
requires native handle-relative traversal and deletion: retain verified parent
directory handles, open each child relative to its retained parent without
following reparse points, verify target and parent identities through the
destructive operation, reject unexpected hard links, and use handle-bound
disposition/unlink operations. Partial deletion must be reported as ambiguous
and must not trigger service-identity removal. That implementation is not
included in this change, so complete race protection remains an acceptance
blocker. The ACL writes themselves remain handle-bound and identity-checked; this
does not imply handle-bound journal unlink or recursive directory deletion.

The test runner must therefore remain a dedicated disposable VM with no untrusted
concurrent local principals. Native Windows verification is required; no claim
of complete race protection or installer acceptance is made.
