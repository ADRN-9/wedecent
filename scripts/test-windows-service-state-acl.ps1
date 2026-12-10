[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $env:GITHUB_WORKSPACE) { throw 'GITHUB_WORKSPACE is required.' }
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop

$repoRoot = [IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
$go = (Get-Command go.exe -ErrorAction Stop).Source
$name = 'WdSvcTest' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$passwordText = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) + 'aA1!'
$password = ConvertTo-SecureString $passwordText -AsPlainText -Force
$credential = $null
$originalProgramData = $env:ProgramData
$testProgramData = Join-Path $env:TEMP ('WeDecent-Acceptance-' + [Guid]::NewGuid().ToString('N'))
$env:ProgramData = $testProgramData
$programDataRoot = Join-Path $testProgramData 'WeDecent'
$stateDir = Join-Path $programDataRoot 'state'
$probeRoot = Join-Path $programDataRoot 'hardlink-probe'
$probeAlias = Join-Path $programDataRoot 'hardlink-alias'
$binDir = Join-Path $programDataRoot 'bin'
$testBinary = Join-Path $binDir 'service-state.test.exe'
$agentExe = Join-Path $binDir 'wd-agent.exe'
$wrapper = Join-Path $binDir 'service-state-test.ps1'
$stdout = Join-Path $stateDir 'service-state-test.out'
$stderr = Join-Path $stateDir 'service-state-test.err'
$pairSecretFile = Join-Path $binDir 'pairing-secret.test-input'
$serviceName = 'WeDecentTest-' + [Guid]::NewGuid().ToString('N')
$serviceInstallAttempted = $false
$rootCreated = $false
$hadServiceLogonRight = $null
$childPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $childPowerShell -PathType Leaf)) {
    throw 'System Windows PowerShell is required for the service-account wrapper.'
}
$user = $null
$oldStateDir = $env:WEDECENT_SERVICE_STATE_DIR
$primaryError = $null
$PSNativeCommandUseErrorActionPreference = $false

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-TestThrows([scriptblock]$Action, [string]$Message) {
    $threw = $false
    try {
        & $Action
    } catch {
        $threw = $true
    }
    if (-not $threw) { throw $Message }
}

function Get-TestServiceStateRecoveryJournals {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$ExpectedRootIdentity,
        [Parameter(Mandatory = $true)][string]$ExpectedParentIdentity
    )

    $journalName = '.wedecent-state-acl-migration.json'
    try {
        $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
        $parentPath = Split-Path -Parent $rootFull
        $rootItem = Get-Item -LiteralPath $rootFull -Force -ErrorAction Stop
        $parentItem = Get-Item -LiteralPath $parentPath -Force -ErrorAction Stop
        if (-not $rootItem.PSIsContainer -or
            ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Temporary ProgramData root is not a regular directory.'
        }
        if (-not $parentItem.PSIsContainer -or
            ($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Temporary ProgramData parent is not a regular directory.'
        }

        $rootIdentity = Get-WeDecentFileIdentity -Path $rootFull
        $parentIdentity = Get-WeDecentFileIdentity -Path $parentPath
        if ($rootIdentity -ne $ExpectedRootIdentity -or $parentIdentity -ne $ExpectedParentIdentity) {
            throw 'Temporary ProgramData root or parent identity changed.'
        }

        $rootPrefix = $rootFull + '\'
        $identities = @{}
        $identities[$rootFull] = $rootIdentity
        $identities[$parentPath] = $parentIdentity
        $journals = [Collections.Generic.List[string]]::new()
        $items = @(Get-ChildItem -LiteralPath $rootFull -Force -Recurse -ErrorAction Stop)
        foreach ($item in $items) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse point prevents service-state fixture cleanup: $($item.FullName)"
            }
            $itemFull = [IO.Path]::GetFullPath($item.FullName)
            if (-not $itemFull.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Service-state fixture entry escaped its root: $itemFull"
            }
            if ($item.Name -ieq $journalName) {
                if ($item.PSIsContainer) {
                    throw "Recovery journal path is a directory: $itemFull"
                }
                if ((Get-WeDecentHardLinkCount -Path $itemFull) -ne 1) {
                    throw "Recovery journal is multiply-linked: $itemFull"
                }
                $journals.Add($itemFull)
            }
            if (-not $item.PSIsContainer) {
                $linkCount = Get-WeDecentHardLinkCount -Path $itemFull
                if ($linkCount -ne 1) {
                    throw "Multiply-linked file prevents service-state fixture cleanup: $itemFull"
                }
            }
            $identities[$itemFull] = Get-WeDecentFileIdentity -Path $itemFull
        }

        foreach ($itemPath in $identities.Keys) {
            if ((Get-WeDecentFileIdentity -Path $itemPath) -ne $identities[$itemPath]) {
                throw "Filesystem identity changed during service-state fixture scan: $itemPath"
            }
        }
        if ((Get-WeDecentFileIdentity -Path $rootFull) -ne $ExpectedRootIdentity -or
            (Get-WeDecentFileIdentity -Path $parentPath) -ne $ExpectedParentIdentity) {
            throw 'Temporary ProgramData root or parent identity changed during fixture scan.'
        }
        return $journals.ToArray()
    } catch {
        throw "Cannot establish service-state recovery status beneath '$Root': $($_.Exception.Message)"
    }
}

function Remove-TestServiceStateFixtureAndAccount {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$ExpectedRootIdentity,
        [Parameter(Mandatory = $true)][string]$ExpectedParentIdentity,
        [Parameter(Mandatory = $true)][string]$ServiceAccountName,
        [Parameter(Mandatory = $true)][AllowNull()][object]$User,
        [object]$HadServiceLogonRight
    )

    $journals = @(Get-TestServiceStateRecoveryJournals -Root $Root -ExpectedRootIdentity $ExpectedRootIdentity -ExpectedParentIdentity $ExpectedParentIdentity)
    if ($journals.Count -gt 0) {
        Write-Warning "Preserving the complete service-state fixture and service identity because recovery journals remain: $($journals -join ', ')"
        return $false
    }

    $removal = Assert-WeDecentSafeRecursiveRemoval -Path $Root
    if ($removal.Identity -ne $ExpectedRootIdentity -or $removal.ParentIdentity -ne $ExpectedParentIdentity) {
        throw 'Temporary ProgramData root or parent was replaced before cleanup.'
    }
    $journals = @(Get-TestServiceStateRecoveryJournals -Root $Root -ExpectedRootIdentity $ExpectedRootIdentity -ExpectedParentIdentity $ExpectedParentIdentity)
    if ($journals.Count -gt 0) {
        Write-Warning "Preserving the complete service-state fixture and service identity because recovery journals appeared before cleanup: $($journals -join ', ')"
        return $false
    }
    if ((Get-WeDecentFileIdentity -Path $removal.Path) -ne $ExpectedRootIdentity -or
        (Get-WeDecentFileIdentity -Path $removal.ParentPath) -ne $ExpectedParentIdentity) {
        throw 'Temporary ProgramData root or parent identity changed immediately before cleanup.'
    }

    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction Stop
    $remainingRoot = $null
    try {
        $remainingRoot = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
            throw
        }
    }
    if ($remainingRoot) { throw 'Temporary ProgramData root remains after cleanup.' }

    if ($null -ne $HadServiceLogonRight -and -not [bool]$HadServiceLogonRight -and $User) {
        Set-ServiceLogonRight -Sid $User.SID.Value -Present $false
        if (Test-ServiceLogonRight -Sid $User.SID.Value) { throw 'Service logon right remains after cleanup.' }
    }
    if ($User) {
        $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$($User.SID.Value)'" -ErrorAction Stop)
        foreach ($profile in $profiles) {
            if ($profile.Loaded) { throw 'Temporary service profile is still loaded.' }
            Remove-CimInstance -InputObject $profile -ErrorAction Stop
        }
        Remove-LocalUser -Name $ServiceAccountName -ErrorAction Stop
        $remainingUser = $null
        try {
            $remainingUser = Get-LocalUser -Name $ServiceAccountName -ErrorAction Stop
        } catch {
            if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
                throw
            }
        }
        if ($remainingUser) {
            throw 'Temporary service account remains after cleanup.'
        }
    }
    return $true
}

function Resolve-WeDecentLocalServiceStartNameSid([string]$StartName) {
    if ([string]::IsNullOrWhiteSpace($StartName)) {
        throw 'SCM service StartName is empty.'
    }
    if ($StartName -match '(?i)^NT SERVICE\\') {
        throw "SCM is configured with a virtual NT SERVICE identity '$StartName', not a dedicated local account."
    }
    if ($StartName -match '(?i)^(LocalSystem|LocalService|NetworkService|NT AUTHORITY\\(SYSTEM|LocalService|NetworkService))$') {
        throw "SCM is configured with a built-in service identity '$StartName'."
    }

    $machinePattern = [Regex]::Escape($env:COMPUTERNAME)
    if ($StartName -match "^(?:\.|$machinePattern)\\([^\\]+)$") {
        $localName = $Matches[1]
    } else {
        throw "SCM StartName '$StartName' does not identify a dedicated local account on this machine."
    }
    $localUser = Get-LocalUser -Name $localName -ErrorAction Stop
    return $localUser.SID.Value
}

function Assert-WeDecentScmIdentity {
    param(
        [Parameter(Mandatory = $true)][string]$StartName,
        [Parameter(Mandatory = $true)][string]$ExpectedServiceSid,
        [Parameter(Mandatory = $true)][string]$ProcessSid,
        [Parameter(Mandatory = $true)][bool]$ProcessIsAdministrator
    )

    $configuredSid = Resolve-WeDecentLocalServiceStartNameSid -StartName $StartName
    if ($configuredSid -ne $ExpectedServiceSid) {
        throw "SCM configured account SID '$configuredSid' does not match dedicated service SID '$ExpectedServiceSid'."
    }
    if ($ProcessSid -ne $ExpectedServiceSid) {
        throw "SCM process token SID '$ProcessSid' does not match configured service SID '$ExpectedServiceSid'."
    }
    if ($ProcessIsAdministrator) {
        throw 'SCM service process token is administrative; refusing service identity acceptance.'
    }
}

if (-not ('WeDecentServiceProcessToken' -as [type])) {
    $tokenSource = @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

public sealed class WeDecentServiceProcessTokenSnapshot
{
    public string UserSid { get; private set; }
    public bool IsAdministrator { get; private set; }

    public WeDecentServiceProcessTokenSnapshot(string userSid, bool isAdministrator)
    {
        UserSid = userSid;
        IsAdministrator = isAdministrator;
    }
}

public static class WeDecentServiceProcessToken
{
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, UInt32 desiredAccess, out IntPtr tokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public static WeDecentServiceProcessTokenSnapshot Inspect(int processId)
    {
        using (Process process = Process.GetProcessById(processId))
        {
            IntPtr token = IntPtr.Zero;
            if (!OpenProcessToken(process.Handle, 0x0008, out token))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                using (WindowsIdentity identity = new WindowsIdentity(token))
                {
                    token = IntPtr.Zero;
                    WindowsPrincipal principal = new WindowsPrincipal(identity);
                    return new WeDecentServiceProcessTokenSnapshot(
                        identity.User.Value,
                        principal.IsInRole(WindowsBuiltInRole.Administrator));
                }
            }
            finally
            {
                if (token != IntPtr.Zero)
                {
                    CloseHandle(token);
                }
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $tokenSource -ErrorAction Stop
}


try {
    $installerPath = Join-Path $repoRoot 'installer/windows/Install-WeDecent.ps1'
    $tokens = $null
    $parseErrors = $null
    $installerAst = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -ne 0) {
        throw ('Installer PowerShell syntax errors: ' + (($parseErrors | ForEach-Object { $_.Message }) -join '; '))
    }
    $scriptTokens = $null
    $scriptErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$scriptTokens, [ref]$scriptErrors)
    if ($scriptErrors.Count -ne 0) {
        throw ('Test PowerShell syntax errors: ' + (($scriptErrors | ForEach-Object { $_.Message }) -join '; '))
    }

    $functionNames = @(
        'Protect-WeDecentMetadataAcl',
        'Get-WeDecentHardLinkCount',
        'Get-WeDecentFileIdentity',
        'Assert-WeDecentSafeRecursiveRemoval',
        'Restore-WeDecentServiceStateAclJournal',
        'Initialize-WeDecentServiceState',
        'Test-ServiceLogonRight',
        'Set-ServiceLogonRight'
    )
    foreach ($functionName in $functionNames) {
        $functionAst = $installerAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq $functionName
        }, $true)
        if (-not $functionAst) { throw "Installer function not found: $functionName" }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    $null = [IO.Directory]::CreateDirectory($testProgramData)
    $rootCreated = $true
    $testProgramDataIdentity = Get-WeDecentFileIdentity -Path $testProgramData
    $testProgramDataParentIdentity = Get-WeDecentFileIdentity -Path (Split-Path -Parent $testProgramData)
    $user = New-LocalUser -Name $name -Password $password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'WeDecent service integration test'
    $credential = [PSCredential]::new(".\$name", $password)
    $serviceSid = $user.SID.Value
    $accountArg = ".\$name"
    $resolvedAccountName = "$env:COMPUTERNAME\$name"
    $resolvedAccountSid = [Security.Principal.NTAccount]::new($resolvedAccountName).Translate(
        [Security.Principal.SecurityIdentifier]
    ).Value
    if ($resolvedAccountSid -ne $serviceSid) {
        throw 'The exact local account argument does not resolve to the SID created by this harness.'
    }

    # Keep administrator-executed binaries out of service-writable state.
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544', $serviceSid)) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
        $rights = [Security.AccessControl.FileSystemRights]::FullControl
        if ($sidText -eq $serviceSid) {
            $rights = [Security.AccessControl.FileSystemRights]::ReadAndExecute
        }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, $rights, $inherit, [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $programDataRoot -AclObject $acl
    $null = New-Item -ItemType Directory -Path $binDir

    $probeFile = Join-Path $probeRoot 'state.txt'
    $null = New-Item -ItemType Directory -Force -Path $probeRoot
    [IO.File]::WriteAllText($probeFile, 'hard-link-regression')
    $null = Get-WeDecentHardLinkCount -Path $probeFile
    [WeDecentInstallerNative]::CreateHardLinkForTest($probeAlias, $probeFile)
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    $aliasBefore = (Get-Acl -LiteralPath $probeAlias).GetSecurityDescriptorSddlForm($sections)
    $hardLinkRejected = $false
    try {
        Initialize-WeDecentServiceState -Path $probeRoot -ServiceSid $serviceSid
    } catch {
        $hardLinkRejected = $_.Exception.Message -match 'multiply-linked file'
        if (-not $hardLinkRejected) { throw }
    }
    if (-not $hardLinkRejected) { throw 'Installer migration did not reject the external hard-link alias.' }
    $aliasAfter = (Get-Acl -LiteralPath $probeAlias).GetSecurityDescriptorSddlForm($sections)
    if ($aliasBefore -ne $aliasAfter) {
        throw 'Rejected migration changed the ACL visible through the external hard-link alias.'
    }
    Remove-Item -LiteralPath $probeAlias -Force -ErrorAction Stop

    $null = New-Item -ItemType Directory -Force -Path $stateDir
    $nested = Join-Path $stateDir 'pairing'
    $null = New-Item -ItemType Directory -Force -Path $nested
    [IO.File]::WriteAllText((Join-Path $stateDir 'pairing-secret.sha256'), ('a' * 64) + "`n")
    [IO.File]::WriteAllText((Join-Path $stateDir 'pairing-secret.sha256.lock'), '')
    [IO.File]::WriteAllText((Join-Path $nested 'existing-state.json'), '{}')

    & $go test -c -o $testBinary ./internal/trust
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build the service-account pairing integration test binary.' }

    Initialize-WeDecentServiceState -Path $stateDir -ServiceSid $serviceSid
    foreach ($path in @($stateDir, $nested, (Join-Path $stateDir 'pairing-secret.sha256'), (Join-Path $nested 'existing-state.json'))) {
        $acl = Get-Acl -LiteralPath $path
        if (-not $acl.AreAccessRulesProtected) { throw "Migrated state ACL is not protected: $path" }
        $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value })
        if ($sids -notcontains $serviceSid -or $sids -notcontains 'S-1-5-18' -or $sids -notcontains 'S-1-5-32-544') {
            throw "Migrated state ACL is missing a required principal: $path"
        }
    }

    # Force the real installer path to create a fresh lock file.
    Remove-Item -LiteralPath (Join-Path $stateDir 'pairing-secret.sha256.lock') -Force

    # Exercise the actual elevated wd-agent installer initialization path.
    & $go build -o $agentExe ./cmd/wd-agent
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build wd-agent for installer/SCM integration.' }

    $hadServiceLogonRight = Test-ServiceLogonRight -Sid $serviceSid
    if (-not $hadServiceLogonRight) { Set-ServiceLogonRight -Sid $serviceSid -Present $true }

    $installArgs = @(
        'service', 'install',
        "--service-name=$serviceName",
        "--account=$accountArg",
        '--account-password-stdin',
        "--state=$stateDir",
        '--listen=127.0.0.1:0',
        '--web-relay=',
        '--automatic=false',
        '--start=false'
    )
    $serviceInstallAttempted = $true
    $installOutput = @($passwordText | & $agentExe @installArgs 2>&1 | ForEach-Object { $_.ToString() })
    if ($LASTEXITCODE -ne 0) { throw "SCM service installation failed with exit code $LASTEXITCODE." }

    # Capture the secret without printing it, then hand it to the service account
    # through a short-lived file protected to SYSTEM/Administrators/service SID.
    $pairSecretMatches = @($installOutput | ForEach-Object {
        if ($_ -match '^Pair secret:\s+([A-Za-z0-9_-]{32,})\s*$') { $Matches[1] }
    })
    if ($pairSecretMatches.Count -ne 1) {
        throw 'Installer did not return exactly one valid pairing secret.'
    }
    $pairSecret = [string]$pairSecretMatches[0]
    [IO.File]::WriteAllText($pairSecretFile, $pairSecret, [Text.UTF8Encoding]::new($false))
    $handoffAcl = [Security.AccessControl.FileSecurity]::new()
    $handoffAcl.SetAccessRuleProtection($true, $false)
    foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544', $serviceSid)) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
        [void]$handoffAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    $ownerRightsSid = [Security.Principal.SecurityIdentifier]::new('S-1-3-4')
    [void]$handoffAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $ownerRightsSid, [Security.AccessControl.FileSystemRights]::ReadPermissions,
        [Security.AccessControl.AccessControlType]::Allow))
    $handoffAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $pairSecretFile -AclObject $handoffAcl -ErrorAction Stop

    $expectedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-4', $serviceSid)
    # The identity files created by the elevated installer must also be
    # owned by Administrators after the second preflight/normalization pass.
    foreach ($identityPath in @((Join-Path $stateDir 'identity.key.dpapi'), (Join-Path $stateDir 'identity.crt'))) {
        $identityAcl = Get-Acl -LiteralPath $identityPath -ErrorAction Stop
        $identityOwner = $identityAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($identityOwner -ne 'S-1-5-32-544') {
            throw "Installer-created identity file retained an unexpected owner: $identityPath"
        }
        $identitySids = @($identityAcl.Access | ForEach-Object {
            $sid = $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($sid -eq 'S-1-3-4') {
                if ($_.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                    $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::ReadPermissions) {
                    throw "Identity file OWNER RIGHTS ACE is not read-control-only: $identityPath"
                }
            } elseif ($_.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) {
                throw "Identity file contains an unexpected ACE: $identityPath"
            }
            $sid
        } | Sort-Object -Unique)
        if ($identitySids.Count -ne 3 -or
            (Compare-Object ($expectedSids | Sort-Object -Unique) $identitySids).Count -ne 0) {
            throw "Identity file ACL does not match SYSTEM/Administrators/service SID: $identityPath"
        }
    }

    # Both persistent files must have exactly the same protected contract:
    # owner Administrators or SYSTEM; ACEs are limited to OWNER RIGHTS,
    # SYSTEM, Administrators and the configured service SID. The elevated installer SID is forbidden.
    $installerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($installerSid -eq $serviceSid) { throw 'Installer and service identities are not distinct.' }
    foreach ($path in @((Join-Path $stateDir 'pairing-secret.sha256'), (Join-Path $stateDir 'pairing-secret.sha256.lock'))) {
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        if (-not $acl.AreAccessRulesProtected) { throw "Pairing state DACL is not protected: $path" }
        $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($ownerSid -notin @('S-1-5-32-544', 'S-1-5-18')) {
            throw "Pairing state owner is not Administrators or SYSTEM: $path"
        }
        $actualSids = @($acl.Access | ForEach-Object {
            $sid = $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($sid -eq 'S-1-3-4') {
                if ($_.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                    $_.IsInherited -or
                    $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::ReadPermissions) {
                    throw "Pairing state OWNER RIGHTS ACE is not explicit read-control-only: $path"
                }
            } elseif ($_.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                $_.IsInherited -or
                $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) {
                throw "Pairing state contains a non-canonical ACE: $path"
            }
            $sid
        } | Sort-Object -Unique)
        if ($actualSids.Count -ne 3 -or
            (Compare-Object ($expectedSids | Sort-Object -Unique) $actualSids).Count -ne 0) {
            throw "Pairing state DACL does not exactly match SYSTEM/Administrators/service SID: $path"
        }
        if ($actualSids -contains $installerSid) {
            throw "Elevated installer SID unexpectedly appears in persistent pairing state: $path"
        }
    }

    $quotedState = $stateDir.Replace("'", "''")
    $quotedBinary = $testBinary.Replace("'", "''")
    $quotedSecretFile = $pairSecretFile.Replace("'", "''")
    $wrapperLines = @(
        ('$env:WEDECENT_SERVICE_STATE_DIR = ' + "'" + $quotedState + "'"),
        ('$env:WEDECENT_SERVICE_PAIRING_SECRET_FILE = ' + "'" + $quotedSecretFile + "'"),
        ("& '" + $quotedBinary + "' '-test.run=^TestPairingTrustLifecycleAsServiceAccount$' '-test.count=1' '-test.v'"),
        'exit $LASTEXITCODE'
    )
    [IO.File]::WriteAllText($wrapper, ($wrapperLines -join [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
    $process = Start-Process -FilePath $childPowerShell -Credential $credential -LoadUserProfile -WorkingDirectory $stateDir -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $wrapper + '"')) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru
    if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout }
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr }
    if ($process.ExitCode -ne 0) {
        throw "Service-account redemption of the installer-generated pairing secret failed with exit code $($process.ExitCode)."
    }
    if (-not (Test-Path -LiteralPath $stdout) -or
        -not (Select-String -LiteralPath $stdout -Pattern '^--- PASS: TestPairingTrustLifecycleAsServiceAccount\s' -Quiet)) {
        throw 'Service-account regression did not report an explicit PASS.'
    }
    Write-Host "Dedicated service account redeemed the installer-generated secret exactly once; trust persistence and revocation also passed for SID $serviceSid."

    & $agentExe service start "--service-name=$serviceName" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SCM service start failed with exit code $LASTEXITCODE." }
    $status = & $agentExe service status "--service-name=$serviceName" 2>&1
    if ($LASTEXITCODE -ne 0 -or ($status -join ' ') -notmatch '\brunning\b') {
        throw "SCM service did not reach running state: $($status -join ' ')"
    }

    $serviceLog = Join-Path $stateDir 'service.log'
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath $serviceLog) -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-Path -LiteralPath $serviceLog)) {
        throw 'SCM service did not create its state-directory service log.'
    }
    if (-not (Select-String -LiteralPath $serviceLog -Pattern 'service starting' -Quiet)) {
        throw 'SCM service log did not confirm service startup.'
    }
    Write-Host "SCM service $serviceName reached running state under SID $serviceSid."

    $scmService = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if (-not $scmService -or $scmService.State -ne 'Running') {
        throw 'Win32_Service did not report the installed service as running.'
    }
    $serviceProcessId = [int]$scmService.ProcessId
    if ($serviceProcessId -le 0) {
        throw 'Win32_Service did not report a valid service process ID.'
    }
    $processToken = [WeDecentServiceProcessToken]::Inspect($serviceProcessId)
    Assert-WeDecentScmIdentity -StartName ([string]$scmService.StartName) -ExpectedServiceSid $serviceSid -ProcessSid $processToken.UserSid -ProcessIsAdministrator ([bool]$processToken.IsAdministrator)

    Assert-TestThrows {
        Assert-WeDecentScmIdentity -StartName "NT SERVICE\$serviceName" -ExpectedServiceSid $serviceSid -ProcessSid $serviceSid -ProcessIsAdministrator:$false
    } 'SCM identity validation treated a virtual NT SERVICE identity as a dedicated local account.'
    $unknownLocalStartName = "$env:COMPUTERNAME\$($name)-wrong"
    Assert-TestThrows {
        Assert-WeDecentScmIdentity -StartName $unknownLocalStartName -ExpectedServiceSid $serviceSid -ProcessSid $serviceSid -ProcessIsAdministrator:$false
    } 'SCM identity validation accepted a configured local account that did not resolve to the intended service SID.'
    Assert-TestThrows {
        Assert-WeDecentScmIdentity -StartName $accountArg -ExpectedServiceSid $serviceSid -ProcessSid $installerSid -ProcessIsAdministrator:$false
    } 'SCM identity validation accepted a process-token SID that differed from the configured service account.'
    Assert-TestThrows {
        Assert-WeDecentScmIdentity -StartName $accountArg -ExpectedServiceSid $serviceSid -ProcessSid $serviceSid -ProcessIsAdministrator:$true
    } 'SCM identity validation accepted an administrative service process token.'
    Write-Host "SCM StartName '$($scmService.StartName)' and process token SID '$($processToken.UserSid)' both match the dedicated non-administrative service account."

    & $agentExe service stop "--service-name=$serviceName" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SCM service stop before cleanup regression failed with exit code $LASTEXITCODE." }
    & $agentExe service uninstall "--service-name=$serviceName" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SCM service uninstall before cleanup regression failed with exit code $LASTEXITCODE." }
    $uninstallDeadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $remainingService = @(Get-Service -ErrorAction Stop | Where-Object Name -eq $serviceName)
        $remainingService | ForEach-Object { $_.Dispose() }
        if ($remainingService.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $uninstallDeadline)
    if ($remainingService.Count -ne 0) { throw 'SCM service remained installed before fixture cleanup regression.' }

    # A hidden descendant journal must preserve the entire temporary tree and account.
    $nestedRecoveryDirectory = Join-Path $stateDir 'nested\recovery'
    $null = [IO.Directory]::CreateDirectory($nestedRecoveryDirectory)
    $nestedRecoveryJournal = Join-Path $nestedRecoveryDirectory '.wedecent-state-acl-migration.json'
    [IO.File]::WriteAllText($nestedRecoveryJournal, '{"pending":true}', [Text.UTF8Encoding]::new($false))
    [IO.File]::SetAttributes($nestedRecoveryJournal, [IO.FileAttributes]::Hidden)
    $nestedRecoveryAliasDirectory = Join-Path $programDataRoot 'journal-alias'
    $null = [IO.Directory]::CreateDirectory($nestedRecoveryAliasDirectory)
    $nestedRecoveryJournalAlias = Join-Path $nestedRecoveryAliasDirectory '.wedecent-state-acl-migration.json'
    [WeDecentInstallerNative]::CreateHardLinkForTest($nestedRecoveryJournalAlias, $nestedRecoveryJournal)
    Assert-TestThrows {
        Get-TestServiceStateRecoveryJournals -Root $testProgramData -ExpectedRootIdentity $testProgramDataIdentity -ExpectedParentIdentity $testProgramDataParentIdentity
    } 'Service-state recovery scan accepted a multiply-linked migration journal.'
    Assert-True (Test-Path -LiteralPath $nestedRecoveryJournal) 'Multiply-linked journal rejection lost the original recovery journal.'
    $hardLinkRetainedUser = Get-LocalUser -Name $name -ErrorAction Stop
    Assert-True ($hardLinkRetainedUser.SID.Value -eq $serviceSid) 'Multiply-linked journal rejection removed the service account.'
    Remove-Item -LiteralPath $nestedRecoveryJournalAlias -Force -ErrorAction Stop
    Remove-Item -LiteralPath $nestedRecoveryAliasDirectory -Force -ErrorAction Stop

    $nestedCleanupResult = Remove-TestServiceStateFixtureAndAccount -Root $testProgramData -ExpectedRootIdentity $testProgramDataIdentity -ExpectedParentIdentity $testProgramDataParentIdentity -ServiceAccountName $name -User $user -HadServiceLogonRight $hadServiceLogonRight
    Assert-True (-not $nestedCleanupResult) 'Nested service-state recovery journal did not block fixture cleanup.'
    Assert-True (Test-Path -LiteralPath $testProgramData) 'Nested service-state recovery journal did not preserve the complete fixture tree.'
    Assert-True (Test-Path -LiteralPath $nestedRecoveryJournal) 'Nested service-state recovery journal was deleted during cleanup.'
    $retainedServiceUser = Get-LocalUser -Name $name -ErrorAction Stop
    Assert-True ($retainedServiceUser.SID.Value -eq $serviceSid) 'Nested service-state recovery cleanup removed the service account.'
    [IO.File]::SetAttributes($nestedRecoveryJournal, [IO.FileAttributes]::Normal)
    Remove-Item -LiteralPath $nestedRecoveryJournal -Force -ErrorAction Stop

} catch {
    $primaryError = $_
    throw
} finally {
    $env:WEDECENT_SERVICE_STATE_DIR = $oldStateDir
    $env:ProgramData = $originalProgramData
    $cleanupErrors = [Collections.Generic.List[string]]::new()
    if ($serviceInstallAttempted) {
        try {
            $existing = @(Get-Service -ErrorAction Stop | Where-Object Name -eq $serviceName)
            if ($existing.Count -gt 0) {
                if ($existing[0].Status -ne 'Stopped') {
                    & $agentExe service stop "--service-name=$serviceName" | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "SCM stop failed: $LASTEXITCODE" }
                }
                $existing | ForEach-Object { $_.Dispose() }
                & $agentExe service uninstall "--service-name=$serviceName" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "SCM uninstall failed: $LASTEXITCODE" }
            }
            $deadline = [DateTime]::UtcNow.AddSeconds(15)
            do {
                $remaining = @(Get-Service -ErrorAction Stop | Where-Object Name -eq $serviceName)
                $remaining | ForEach-Object { $_.Dispose() }
                if ($remaining.Count -eq 0) { break }
                Start-Sleep -Milliseconds 250
            } while ([DateTime]::UtcNow -lt $deadline)
            if ($remaining.Count -ne 0) { throw 'SCM service still exists.' }
        } catch {
            $cleanupErrors.Add("SCM cleanup: $($_.Exception.Message)")
        }
    }
    if ($cleanupErrors.Count -eq 0 -and $rootCreated) {
        try {
            $cleanupComplete = Remove-TestServiceStateFixtureAndAccount -Root $testProgramData -ExpectedRootIdentity $testProgramDataIdentity -ExpectedParentIdentity $testProgramDataParentIdentity -ServiceAccountName $name -User $user -HadServiceLogonRight $hadServiceLogonRight
            if (-not $cleanupComplete) {
                $cleanupErrors.Add("Recovery journals remain; preserving complete test root '$testProgramData' and service identity '$name' (SID '$($user.SID.Value)').")
            }
        } catch {
            $cleanupErrors.Add("Recovery-aware temporary root and account cleanup: $($_.Exception.Message)")
        }
    }
    $passwordText = $null
    $password = $null
    $credential = $null
    $pairSecret = $null
    $installOutput = $null
    $pairSecretMatches = $null
    if ($cleanupErrors.Count -gt 0) {
        throw "Cleanup incomplete: $($cleanupErrors -join '; '). Test root: $programDataRoot. Service: $serviceName. Original failure: $primaryError"
    }
    Write-Host 'Temporary service, account and test state cleanup completed.'
}
