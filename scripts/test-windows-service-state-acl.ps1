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
$programDataRoot = Join-Path $env:ProgramData 'WeDecent'
$stateDir = Join-Path $programDataRoot ('service-state-test-' + [Guid]::NewGuid().ToString('N'))
$probeRoot = Join-Path $programDataRoot ('hardlink-probe-' + [Guid]::NewGuid().ToString('N'))
$probeAlias = Join-Path $programDataRoot ('hardlink-alias-' + [Guid]::NewGuid().ToString('N'))
$testBinary = Join-Path $stateDir 'service-state.test.exe'
$stdout = Join-Path $stateDir 'service-state-test.out'
$stderr = Join-Path $stateDir 'service-state-test.err'
$user = $null
$oldStateDir = $env:WEDECENT_SERVICE_STATE_DIR

try {
    $null = New-Item -ItemType Directory -Force -Path $programDataRoot
    $user = New-LocalUser -Name $name -Password $password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'Temporary WeDecent service identity integration test'
    $credential = [PSCredential]::new(".\$name", $password)
    $serviceSid = $user.SID.Value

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
        'Restore-WeDecentServiceStateAclJournal',
        'Initialize-WeDecentServiceState'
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

    $env:WEDECENT_SERVICE_STATE_DIR = $stateDir
    $process = Start-Process -FilePath $testBinary -Credential $credential -LoadUserProfile -WorkingDirectory $stateDir -ArgumentList @('-test.run=^TestPairingTrustLifecycleAsServiceAccount$', '-test.count=1') -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru
    if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout }
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr | Write-Error }
    if ($process.ExitCode -ne 0) {
        throw "Service-account pairing/trust lifecycle test failed with exit code $($process.ExitCode)."
    }
    Write-Host "Service-account process-token pairing, trust persistence, and revocation passed for SID $serviceSid."
    Write-Warning 'This validates the dedicated account process token and installer ACL initializer; it does not yet start the native WeDecentAgent SCM service.'
} finally {
    $env:WEDECENT_SERVICE_STATE_DIR = $oldStateDir
    Remove-Item -LiteralPath $testBinary, $stdout, $stderr -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stateDir, $probeRoot, $probeAlias -Recurse -Force -ErrorAction SilentlyContinue
    if ($user) { Remove-LocalUser -Name $name -ErrorAction SilentlyContinue }
    $passwordText = $null
    $password = $null
    $credential = $null
}
