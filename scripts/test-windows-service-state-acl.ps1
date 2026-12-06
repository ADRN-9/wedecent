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
$programDataRoot = Join-Path $env:ProgramData ('WeDecent-Acceptance-' + [Guid]::NewGuid().ToString('N'))
$stateDir = Join-Path $programDataRoot 'state'
$probeRoot = Join-Path $programDataRoot 'hardlink-probe'
$probeAlias = Join-Path $programDataRoot 'hardlink-alias'
$binDir = Join-Path $programDataRoot 'bin'
$testBinary = Join-Path $binDir 'service-state.test.exe'
$agentExe = Join-Path $binDir 'wd-agent.exe'
$wrapper = Join-Path $binDir 'service-state-test.ps1'
$stdout = Join-Path $stateDir 'service-state-test.out'
$stderr = Join-Path $stateDir 'service-state-test.err'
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
    foreach ($path in @($stateDir, $nested, (Join-Path $stateDir 'pairing-secret.sha256'), (Join-Path $stateDir 'pairing-secret.sha256.lock'), (Join-Path $nested 'existing-state.json'))) {
        $acl = Get-Acl -LiteralPath $path
        if (-not $acl.AreAccessRulesProtected) { throw "Migrated state ACL is not protected: $path" }
        $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value })
        if ($sids -notcontains $serviceSid -or $sids -notcontains 'S-1-5-18' -or $sids -notcontains 'S-1-5-32-544') {
            throw "Migrated state ACL is missing a required principal: $path"
        }
    }

    $quotedState = $stateDir.Replace("'", "''")
    $quotedBinary = $testBinary.Replace("'", "''")
    $wrapperLines = @(
        ('$env:WEDECENT_SERVICE_STATE_DIR = ' + "'" + $quotedState + "'"),
        ("& '" + $quotedBinary + "' '-test.run=^TestPairingTrustLifecycleAsServiceAccount$' '-test.count=1' '-test.v'"),
        'exit $LASTEXITCODE'
    )
    Set-Content -LiteralPath $wrapper -Value ($wrapperLines -join [Environment]::NewLine) -Encoding UTF8
    $process = Start-Process -FilePath $childPowerShell -Credential $credential -LoadUserProfile -WorkingDirectory $stateDir -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $wrapper + '"')) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru
    if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout }
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr }
    if ($process.ExitCode -ne 0) {
        throw "Service-account pairing/trust lifecycle test failed with exit code $($process.ExitCode)."
    }
    if (-not (Test-Path -LiteralPath $stdout) -or
        -not (Select-String -LiteralPath $stdout -Pattern '^--- PASS: TestPairingTrustLifecycleAsServiceAccount\s' -Quiet)) {
        throw 'Service-account regression did not report an explicit PASS.'
    }
    Write-Host "Service-account process-token pairing, trust persistence, and revocation passed for SID $serviceSid."

    # Exercise the real agent binary and SCM service lifecycle under the same account.
    & $go build -o $agentExe ./cmd/wd-agent
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build wd-agent for SCM integration.' }

    $hadServiceLogonRight = Test-ServiceLogonRight -Sid $serviceSid
    if (-not $hadServiceLogonRight) { Set-ServiceLogonRight -Sid $serviceSid -Present $true }

    $installArgs = @(
        'service', 'install',
        "--service-name=$serviceName",
        "--account=.\$name",
        '--account-password-stdin',
        "--state=$stateDir",
        '--listen=127.0.0.1:0',
        '--web-relay=',
        '--automatic=false',
        '--start=false'
    )
    $serviceInstallAttempted = $true
    $passwordText | & $agentExe @installArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SCM service installation failed with exit code $LASTEXITCODE." }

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
    Write-Host "SCM service $serviceName reached running state and opened the migrated state directory under SID $serviceSid."
} catch {
    $primaryError = $_
    throw
} finally {
    $env:WEDECENT_SERVICE_STATE_DIR = $oldStateDir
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
    if ($cleanupErrors.Count -eq 0) {
        try {
            if ($null -ne $hadServiceLogonRight -and -not $hadServiceLogonRight -and $user) {
                Set-ServiceLogonRight -Sid $user.SID.Value -Present $false
                if (Test-ServiceLogonRight -Sid $user.SID.Value) { throw 'Service logon right remains.' }
            }
        } catch { $cleanupErrors.Add("Service logon right: $($_.Exception.Message)") }
        try {
            if ($user) {
                $profile = @(Get-CimInstance Win32_UserProfile -Filter "SID='$($user.SID.Value)'" -ErrorAction Stop)
                foreach ($entry in $profile) {
                    if ($entry.Loaded) { throw 'Temporary profile is still loaded.' }
                    Remove-CimInstance -InputObject $entry -ErrorAction Stop
                }
                Remove-LocalUser -Name $name -ErrorAction Stop
                if (@(Get-LocalUser -ErrorAction Stop | Where-Object Name -eq $name).Count -ne 0) { throw 'Temporary user remains.' }
            }
        } catch { $cleanupErrors.Add("Account/profile: $($_.Exception.Message)") }
        try {
            if ($rootCreated) {
                if (Test-Path -LiteralPath (Join-Path $programDataRoot '.wedecent-state-acl-migration.json')) {
                    throw 'Preserving incomplete migration journal for recovery.'
                }
                Remove-Item -LiteralPath $programDataRoot -Recurse -Force -ErrorAction Stop
                if (Test-Path -LiteralPath $programDataRoot) { throw 'Temporary test root remains.' }
            }
        } catch { $cleanupErrors.Add("Temporary root: $($_.Exception.Message)") }
    }
    $passwordText = $null
    $password = $null
    $credential = $null
    if ($cleanupErrors.Count -gt 0) {
        throw "Cleanup incomplete: $($cleanupErrors -join '; '). Test root: $programDataRoot. Service: $serviceName. Original failure: $primaryError"
    }
    Write-Host 'Temporary service, account and test state cleanup completed.'
}