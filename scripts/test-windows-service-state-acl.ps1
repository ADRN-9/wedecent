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
$stateDir = Join-Path (Join-Path $env:ProgramData 'WeDecent') ('service-state-test-' + [Guid]::NewGuid().ToString('N'))
$wrapper = Join-Path $stateDir 'service-state-test.ps1'
$stdout = Join-Path $stateDir 'service-state-test.out'
$stderr = Join-Path $stateDir 'service-state-test.err'
$testBinary = Join-Path $stateDir 'service-state.test.exe'
$user = $null

try {
    $user = New-LocalUser -Name $name -Password $password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'Temporary WeDecent service identity integration test'
    $credential = [PSCredential]::new(".\$name", $password)
    $serviceSid = $user.SID
    $installerPath = Join-Path $repoRoot 'installer/windows/Install-WeDecent.ps1'
    $tokens = $null
    $parseErrors = $null
    $installerAst = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -ne 0) { throw 'Installer PowerShell syntax validation failed.' }
    $stateAclFunction = $installerAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Initialize-WeDecentServiceState'
    }, $true)
    if (-not $stateAclFunction) { throw 'Installer state ACL initializer was not found.' }
    . ([scriptblock]::Create($stateAclFunction.Extent.Text))
    Initialize-WeDecentServiceState -Path $stateDir -ServiceSid $serviceSid.Value

    & $go test -c -o $testBinary ./internal/trust
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build the service-account pairing integration test binary.' }

    $quotedState = $stateDir.Replace("'", "''")
    $quotedTestBinary = $testBinary.Replace("'", "''")
    $wrapperBody = '$env:WEDECENT_SERVICE_STATE_DIR = ' + "'$quotedState'" + [Environment]::NewLine +
        "& '$quotedTestBinary' -test.run '^TestPairingTrustLifecycleAsServiceAccount

    $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Credential $credential -LoadUserProfile -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $wrapper) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru
    if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout }
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr | Write-Error }
    if ($process.ExitCode -ne 0) { throw "Service-account pairing/trust lifecycle test failed with exit code $($process.ExitCode)." }
    Write-Host "Service-account pairing redemption, trust persistence, and revocation passed for SID $($serviceSid.Value)."
    Write-Warning 'The test uses a process token for the dedicated local account; SCM service-logon integration is not exercised by this harness.'
} finally {
    Remove-Item -LiteralPath $wrapper, $stdout, $stderr, $testBinary -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($user) { Remove-LocalUser -Name $name -ErrorAction SilentlyContinue }
    $passwordText = $null
    $password = $null
    $credential = $null
}
 -test.count=1" + [Environment]::NewLine +
        'exit $LASTEXITCODE'
    Set-Content -LiteralPath $wrapper -Value $wrapperBody -Encoding UTF8

    $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Credential $credential -LoadUserProfile -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $wrapper) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru
    if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout }
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr | Write-Error }
    if ($process.ExitCode -ne 0) { throw "Service-account pairing/trust lifecycle test failed with exit code $($process.ExitCode)." }
    Write-Host "Service-account pairing redemption, trust persistence, and revocation passed for SID $($serviceSid.Value)."
    Write-Warning 'The test uses a process token for the dedicated local account; SCM service-logon integration is not exercised by this harness.'
} finally {
    Remove-Item -LiteralPath $wrapper, $stdout, $stderr -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($user) { Remove-LocalUser -Name $name -ErrorAction SilentlyContinue }
    $passwordText = $null
    $password = $null
    $credential = $null
}
