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

try {
    $null = New-Item -ItemType Directory -Path $programDataRoot -ErrorAction Stop
    $rootCreated = $true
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

    $installerPath = Join-Path $repoRoot 'installer/windows/Install-WeDecent.ps1'
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -ne 0) {
        throw ('Installer PowerShell syntax errors: ' + (($parseErrors | ForEach-Object { $_.Message }) -join '; '))
    }
    $scriptTokens = $null
    $scriptErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$scriptTokens, [ref]$scriptErrors)
    if ($scriptErrors.Count -ne 0) {
        throw ('Test PowerShell syntax errors: ' + (($scriptErrors | ForEach-Object { $_.Message }) -join '; '))
    }

    $installerAst = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
    $functionNames = @(
        'Protect-WeDecentMetadataAcl',
        'Get-WeDecentHardLinkCount',
        'Get-WeDecentFileIdentity',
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
} catch {
    $primaryError = $_
    throw
} finally {
    $env:WEDECENT_SERVICE_STATE_DIR = $oldStateDir
    $env:ProgramData = $originalProgramData
    $recoveryJournalPath = Join-Path $programDataRoot '.wedecent-state-acl-migration.json'
    $cleanupErrors = [Collections.Generic.List[string]]::new()
    try {
        if (Test-Path -LiteralPath $pairSecretFile) {
            Remove-Item -LiteralPath $pairSecretFile -Force -ErrorAction Stop
        }
    } catch {
        $cleanupErrors.Add("Pairing secret handoff cleanup: $($_.Exception.Message)")
    }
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
    if ($cleanupErrors.Count -eq 0) {
        try {
            if ($null -ne $hadServiceLogonRight -and -not $hadServiceLogonRight -and $user) {
                Set-ServiceLogonRight -Sid $user.SID.Value -Present $false
                if (Test-ServiceLogonRight -Sid $user.SID.Value) { throw 'Service logon right remains.' }
            }
        } catch { $cleanupErrors.Add("Service logon right: $($_.Exception.Message)") }

        $recoveryPending = $false
        try {
            $recoveryPending = Test-Path -LiteralPath $recoveryJournalPath -ErrorAction Stop
        } catch {
            $recoveryPending = $true
            $cleanupErrors.Add("Recovery journal status: $($_.Exception.Message)")
        }
        if ($recoveryPending) {
            $sidText = if ($user) { $user.SID.Value } else { 'unknown' }
            $cleanupErrors.Add("Preserving service identity '$name' (SID '$sidText') and isolated test root '$testProgramData' for migration recovery.")
        } else {
            try {
                if ($user) {
                    $profile = @(Get-CimInstance Win32_UserProfile -Filter "SID='$($user.SID.Value)'" -ErrorAction Stop)
                    foreach ($entry in $profile) {
                        if ($entry.Loaded) { throw 'Temporary profile is still loaded.' }
                        Remove-CimInstance -InputObject $entry -ErrorAction Stop
                    }
                }
            } catch { $cleanupErrors.Add("Account profile cleanup: $($_.Exception.Message)") }
            if ($cleanupErrors.Count -eq 0 -and $rootCreated) {
                try {
                    if (Test-Path -LiteralPath $recoveryJournalPath -ErrorAction Stop) {
                        throw 'Recovery journal appeared before isolated test-root cleanup.'
                    }
                    Remove-Item -LiteralPath $testProgramData -Recurse -Force -ErrorAction Stop
                    if (Test-Path -LiteralPath $testProgramData) { throw 'Isolated ProgramData test root remains.' }
                } catch { $cleanupErrors.Add("Temporary root: $($_.Exception.Message)") }
            }
            if ($cleanupErrors.Count -eq 0 -and $user) {
                try {
                    Remove-LocalUser -Name $name -ErrorAction Stop
                    if (@(Get-LocalUser -ErrorAction Stop | Where-Object Name -eq $name).Count -ne 0) { throw 'Temporary user remains.' }
                } catch { $cleanupErrors.Add("Account cleanup: $($_.Exception.Message)") }
            }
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
