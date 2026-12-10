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
