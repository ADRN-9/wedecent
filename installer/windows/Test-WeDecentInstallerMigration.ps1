[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Throws([scriptblock]$Action, [string]$Message) {
    $threw = $false
    try {
        & $Action
    } catch {
        $threw = $true
    }
    Assert-True $threw $Message
}

function Assert-TestProtectedMigrationParent([string]$Path, [string]$ServiceSid) {
    $identity = Get-WeDecentFileIdentity -Path $Path
    $sddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity($Path, $identity, $true)
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    Assert-True ($descriptor.Owner.Value -eq 'S-1-5-32-544') "Trusted parent owner is not BUILTIN\Administrators: $Path"
    Assert-True ($descriptor.Group.Value -eq 'S-1-5-32-544') "Trusted parent group is not BUILTIN\Administrators: $Path"
    Assert-True (($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0) "Trusted parent DACL is not protected: $Path"

    $serviceRead = [uint32](
        [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
        [Security.AccessControl.FileSystemRights]::ReadPermissions
    )
    $expectedRights = @{}
    $expectedRights['S-1-5-18'] = [uint32][Security.AccessControl.FileSystemRights]::FullControl
    $expectedRights['S-1-5-32-544'] = [uint32][Security.AccessControl.FileSystemRights]::FullControl
    $expectedRights[$ServiceSid] = $serviceRead
    Assert-True ($descriptor.DiscretionaryAcl.Count -eq $expectedRights.Count) "Trusted parent DACL has an unexpected ACE count: $Path"
    $seen = @{}
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        Assert-True ($ace -is [Security.AccessControl.CommonAce]) "Trusted parent DACL contains a non-canonical ACE: $Path"
        Assert-True (-not $ace.IsCallback) "Trusted parent DACL contains a callback ACE: $Path"
        Assert-True ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed) "Trusted parent DACL contains a non-allow ACE: $Path"
        Assert-True ($ace.AceFlags -eq [Security.AccessControl.AceFlags]::None) "Trusted parent ACE has unexpected inheritance flags: $Path"
        $sid = $ace.SecurityIdentifier.Value
        Assert-True ($expectedRights.ContainsKey($sid)) "Trusted parent DACL contains an unexpected SID: $sid"
        Assert-True (-not $seen.ContainsKey($sid)) "Trusted parent DACL duplicates SID: $sid"
        Assert-True ([uint32]$ace.AccessMask -eq $expectedRights[$sid]) "Trusted parent DACL has incorrect rights for SID $sid"
        $seen[$sid] = $true
    }
    Assert-True ($seen.Count -eq $expectedRights.Count) "Trusted parent DACL is missing a required SID: $Path"
    Assert-True ((Get-WeDecentFileIdentity -Path $Path) -eq $identity) "Trusted parent identity changed during ACL verification: $Path"
    return $identity
}

function Assert-TestStateRootAcl([string]$Path, [string]$ServiceSid) {
    $identity = Get-WeDecentFileIdentity -Path $Path
    $sddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity($Path, $identity, $true)
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    Assert-True ($descriptor.Owner.Value -eq 'S-1-5-32-544') "State root owner is not BUILTIN\Administrators: $Path"
    Assert-True ($descriptor.Group.Value -eq 'S-1-5-32-544') "State root group is not BUILTIN\Administrators: $Path"
    Assert-True (($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0) "State root DACL is not protected: $Path"

    $inherit = [Security.AccessControl.AceFlags]::ObjectInherit -bor [Security.AccessControl.AceFlags]::ContainerInherit
    $expected = @{}
    $expected['S-1-3-4'] = @{ Rights = [uint32][Security.AccessControl.FileSystemRights]::ReadPermissions; Flags = $inherit }
    $expected['S-1-5-18'] = @{ Rights = [uint32][Security.AccessControl.FileSystemRights]::FullControl; Flags = $inherit }
    $expected['S-1-5-32-544'] = @{ Rights = [uint32][Security.AccessControl.FileSystemRights]::FullControl; Flags = $inherit }
    $expected[$ServiceSid] = @{ Rights = [uint32][Security.AccessControl.FileSystemRights]::FullControl; Flags = $inherit }
    Assert-True ($descriptor.DiscretionaryAcl.Count -eq $expected.Count) "State root DACL has an unexpected ACE count: $Path"
    $seen = @{}
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        Assert-True ($ace -is [Security.AccessControl.CommonAce]) "State root DACL contains a non-canonical ACE: $Path"
        Assert-True (-not $ace.IsCallback) "State root DACL contains a callback ACE: $Path"
        Assert-True ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed) "State root DACL contains a non-allow ACE: $Path"
        $sid = $ace.SecurityIdentifier.Value
        Assert-True ($expected.ContainsKey($sid)) "State root DACL contains an unexpected SID: $sid"
        Assert-True (-not $seen.ContainsKey($sid)) "State root DACL duplicates SID: $sid"
        Assert-True ($ace.AceFlags -eq $expected[$sid].Flags) "State root ACE has incorrect inheritance flags for SID $sid"
        Assert-True ([uint32]$ace.AccessMask -eq $expected[$sid].Rights) "State root ACE has incorrect rights for SID $sid"
        $seen[$sid] = $true
    }
    Assert-True ($seen.Count -eq $expected.Count) "State root DACL is missing a required SID: $Path"
    Assert-True ((Get-WeDecentFileIdentity -Path $Path) -eq $identity) "State root identity changed during ACL verification: $Path"
}

function Assert-TestServiceTokenAccess([string]$ParentPath, [string]$StateRoot, [PSCredential]$Credential) {
    $probeScript = Join-Path $StateRoot ('.service-token-probe-' + [Guid]::NewGuid().ToString('N') + '.ps1')
    $probeParent = $ParentPath.Replace("'", "''")
    $probeState = $StateRoot.Replace("'", "''")
    $probeSource = @'
$ErrorActionPreference = 'Stop'
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Migration service identity unexpectedly has an administrator token.'
    }
    Get-ChildItem -LiteralPath '__PARENT__' -Force | Out-Null
    $parentProbe = Join-Path '__PARENT__' ('service-write-' + [Guid]::NewGuid().ToString('N'))
    $writeDenied = $false
    try {
        [IO.File]::WriteAllText($parentProbe, 'unexpected')
    } catch [UnauthorizedAccessException] {
        $writeDenied = $true
    }
    if (-not $writeDenied) { throw 'Service token unexpectedly wrote to the protected parent.' }

    $stateProbe = Join-Path '__STATE__' ('service-write-' + [Guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($stateProbe, 'service-token')
    if ([IO.File]::ReadAllText($stateProbe) -ne 'service-token') { throw 'Service token could not read its state file.' }
    Remove-Item -LiteralPath $stateProbe -Force -ErrorAction Stop
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
'@
    $probeSource = $probeSource.Replace('__PARENT__', $probeParent).Replace('__STATE__', $probeState)
    [IO.File]::WriteAllText($probeScript, $probeSource, [Text.UTF8Encoding]::new($false))
    $childPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $process = Start-Process -FilePath $childPowerShell -Credential $Credential -LoadUserProfile -WorkingDirectory $StateRoot -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $probeScript + '"')) -Wait -PassThru
    Remove-Item -LiteralPath $probeScript -Force -ErrorAction Stop
    if ($process.ExitCode -ne 0) {
        throw "Effective service-token access check failed for state root '$StateRoot' (exit=$($process.ExitCode))."
    }
}

function New-TestJournalEntry([string]$Path) {
    $attributes = [IO.File]::GetAttributes($Path)
    $isDirectory = ($attributes -band [IO.FileAttributes]::Directory) -ne 0
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    $acl = Get-Acl -LiteralPath $Path
    return [pscustomobject]@{
        path = [IO.Path]::GetFullPath($Path)
        sddl = $acl.GetSecurityDescriptorSddlForm($sections)
        identity = Get-WeDecentFileIdentity -Path $Path
        isDirectory = [bool]$isDirectory
    }
}

function Write-TestJournal([string]$Path, [object[]]$Entries) {
    if (Test-Path -LiteralPath $Path) {
        Remove-Item -LiteralPath $Path -Force
    }
    [pscustomobject]@{
        version = 2
        entries = @($Entries)
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
    Protect-WeDecentMetadataAcl -Path $Path
    return Assert-WeDecentJournalFile -Path $Path
}

function Set-TestPrivateFileAcl([string]$Path) {
    $identity = Get-WeDecentFileIdentity -Path $Path
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    $sddl = $acl.GetSecurityDescriptorSddlForm($sections)
    Set-WeDecentAclByHandle -Path $Path -Sddl $sddl -Identity $identity -IsDirectory:$false
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
Assert-True $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) 'Run this isolated installer migration test elevated.'
$installerSid = $identity.User.Value
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop

$installerPath = Join-Path $PSScriptRoot 'Install-WeDecent.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    throw "Installer script parse failed: $($parseErrors -join '; ')"
}
$functionAsts = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $true)
foreach ($functionAst in $functionAsts) {
    . ([scriptblock]::Create($functionAst.Extent.Text))
}

$originalProgramData = $env:ProgramData
$testProgramData = Join-Path $env:TEMP ('WeDecent-MigrationTest-' + [Guid]::NewGuid().ToString('N'))
$env:ProgramData = $testProgramData
$trustedRoot = Join-Path $testProgramData 'WeDecent'
$stateRoot = Join-Path $trustedRoot 'agent'
$parent = Split-Path -Parent $stateRoot
$journalPath = Join-Path $parent '.wedecent-state-acl-migration.json'
$nestedParent = Join-Path $trustedRoot 'nested'
$nestedStateRoot = Join-Path $nestedParent 'agent'
$replaceParent = Join-Path $trustedRoot 'replace-parent'
$replaceState = Join-Path $replaceParent 'agent'
$replaceJournal = Join-Path $replaceParent '.wedecent-state-acl-migration.json'
$freshParent = Join-Path $trustedRoot 'fresh-install-recovery'
$freshStateRoot = Join-Path $freshParent 'agent'
$freshJournalPath = Join-Path $freshParent '.wedecent-state-acl-migration.json'
$serviceAccountName = 'WdMig' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$serviceUser = $null
$servicePassword = $null
$servicePasswordText = $null
$serviceCredential = $null
$serviceSid = ''
$parentIdentity = ''
$nestedParentIdentity = ''
$capturedParentIdentities = @{}
$originalRestore = $null

try {
    $null = [IO.Directory]::CreateDirectory($testProgramData)
    $randomPasswordBytes = New-Object byte[] 32
    $randomGenerator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $randomGenerator.GetBytes($randomPasswordBytes)
        $servicePasswordText = [Convert]::ToBase64String($randomPasswordBytes) + 'aA1!'
    } finally {
        $randomGenerator.Dispose()
        [Array]::Clear($randomPasswordBytes, 0, $randomPasswordBytes.Length)
    }
    $servicePassword = ConvertTo-SecureString $servicePasswordText -AsPlainText -Force
    $servicePasswordText = $null
    $serviceUser = New-LocalUser -Name $serviceAccountName -Password $servicePassword -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'WeDecent installer migration regression test'
    $serviceSid = $serviceUser.SID.Value
    Assert-True ($serviceSid -ne $installerSid) 'Migration test service identity must differ from the elevated installer identity.'
    $serviceCredential = [PSCredential]::new(".\$serviceAccountName", $servicePassword)

    # Capture the parent identity supplied to recovery independently for each layout.
    $originalRestore = (Get-Command Restore-WeDecentServiceStateAclJournal -CommandType Function).ScriptBlock
    $capturingRestore = {
        param([string]$JournalPath, [string]$StateRoot, [string]$ParentIdentity, [string]$ServiceSid)
        $key = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\', '/')
        $capturedParentIdentities[$key] = $ParentIdentity
        & $originalRestore -JournalPath $JournalPath -StateRoot $StateRoot -ParentIdentity $ParentIdentity -ServiceSid $ServiceSid
    }.GetNewClosure()
    Set-Item -Path Function:\Restore-WeDecentServiceStateAclJournal -Value $capturingRestore
    try {
        # Default ProgramData layout. The test script runs with StrictMode Latest.
        Initialize-WeDecentServiceState -Path $stateRoot -ServiceSid $serviceSid
        $parentIdentity = Assert-TestProtectedMigrationParent -Path $trustedRoot -ServiceSid $serviceSid
        Assert-TestStateRootAcl -Path $stateRoot -ServiceSid $serviceSid
        $defaultKey = [IO.Path]::GetFullPath($stateRoot).TrimEnd('\', '/')
        Assert-True ($capturedParentIdentities.ContainsKey($defaultKey)) 'Default layout did not pass its parent identity into recovery.'
        Assert-True ($capturedParentIdentities[$defaultKey] -eq $parentIdentity) 'Default layout did not retain the trusted-root identity for recovery.'
        Assert-TestServiceTokenAccess -ParentPath $trustedRoot -StateRoot $stateRoot -Credential $serviceCredential

        # Nested ProgramData layout is initialized and checked independently.
        Initialize-WeDecentServiceState -Path $nestedStateRoot -ServiceSid $serviceSid
        $nestedParentIdentity = Assert-TestProtectedMigrationParent -Path $nestedParent -ServiceSid $serviceSid
        Assert-TestStateRootAcl -Path $nestedStateRoot -ServiceSid $serviceSid
        $nestedKey = [IO.Path]::GetFullPath($nestedStateRoot).TrimEnd('\', '/')
        Assert-True ($capturedParentIdentities.ContainsKey($nestedKey)) 'Nested layout did not pass its parent identity into recovery.'
        Assert-True ($capturedParentIdentities[$nestedKey] -eq $nestedParentIdentity) 'Nested layout did not retain its nested-parent identity for recovery.'
        Assert-TestServiceTokenAccess -ParentPath $nestedParent -StateRoot $nestedStateRoot -Credential $serviceCredential
    } finally {
        Set-Item -Path Function:\Restore-WeDecentServiceStateAclJournal -Value $originalRestore
    }

    # Existing state remains bound to a newly configured service SID after migration succeeds.
    $null = Invoke-WeDecentFreshInstallStateCleanup -StateDir $stateRoot -StateExisted $true -StateParentExisted $true -StateInitializationComplete $true -CreatedAccount $true -ServiceAccountName $serviceAccountName -ServiceAccountSid $serviceSid -FailureMessage 'Later install step failed after state migration.'
    Assert-True (Test-Path -LiteralPath $stateRoot) 'Cleanup deleted an existing state root after successful migration.'
    $retainedMigratedUser = Get-LocalUser -Name $serviceAccountName -ErrorAction Stop
    Assert-True ($retainedMigratedUser.SID.Value -eq $serviceSid) 'Cleanup removed the service identity still referenced by migrated state.'

    $null = Invoke-WeDecentFreshInstallStateCleanup -StateDir ([string][char]0) -StateExisted $false -StateParentExisted $false -StateInitializationComplete $false -CreatedAccount $true -ServiceAccountName $serviceAccountName -ServiceAccountSid $serviceSid -FailureMessage ''
    Assert-True (Test-Path -LiteralPath $stateRoot) 'Unknown recovery status deleted existing state.'
    $failClosedUser = Get-LocalUser -Name $serviceAccountName -ErrorAction Stop
    Assert-True ($failClosedUser.SID.Value -eq $serviceSid) 'Unknown recovery status removed the service identity.'

    # Replacing the default trusted root must fail against its captured identity.
    $movedTrustedRoot = "$trustedRoot.moved"
    Move-Item -LiteralPath $trustedRoot -Destination $movedTrustedRoot -ErrorAction Stop
    $null = [IO.Directory]::CreateDirectory($trustedRoot)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a replaced default trusted root.'
    Remove-Item -LiteralPath $trustedRoot -Force -Recurse -ErrorAction Stop
    Move-Item -LiteralPath $movedTrustedRoot -Destination $trustedRoot -ErrorAction Stop

    # Consistency-status failures are fail-closed even when the path is invalid.
    Assert-True (Test-WeDecentServiceStateRecoveryPending -StateDir ([string][char]0)) 'Recovery-status path failure did not fail closed.'

    # Outside-tree targets must be rejected before any recovery write.
    $outsideFile = Join-Path $testProgramData 'outside-state.json'
    [IO.File]::WriteAllText($outsideFile, 'outside')
    $outsideEntries = @(
        (New-TestJournalEntry $stateRoot),
        (New-TestJournalEntry $outsideFile)
    )
    $null = Write-TestJournal $journalPath $outsideEntries
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a target outside the exact service-state root.'
    Assert-True (Test-Path -LiteralPath $journalPath) 'Outside-tree rejection removed the recovery journal.'
    Remove-Item -LiteralPath $journalPath -Force

    # Malformed SDDL must be rejected before any target is changed.
    $rootEntry = New-TestJournalEntry $stateRoot
    $badSddl = [pscustomobject]@{
        path = $rootEntry.path
        sddl = 'not-an-sddl'
        identity = $rootEntry.identity
        isDirectory = $true
    }
    $null = Write-TestJournal $journalPath @($badSddl)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted malformed SDDL.'
    Assert-True (Test-Path -LiteralPath $journalPath) 'Malformed-SDDL rejection removed the recovery journal.'
    Remove-Item -LiteralPath $journalPath -Force

    # Unknown or missing journal entry fields are rejected.
    $rootEntry = New-TestJournalEntry $stateRoot
    $malformedEntry = [pscustomobject]@{
        path = $rootEntry.path
        sddl = $rootEntry.sddl
        identity = $rootEntry.identity
        isDirectory = $true
        untrustedTarget = $outsideFile
    }
    $null = Write-TestJournal $journalPath @($malformedEntry)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted an entry with an unknown schema field.'
    Assert-True (Test-Path -LiteralPath $journalPath) 'Malformed-entry rejection removed the recovery journal.'
    Remove-Item -LiteralPath $journalPath -Force

    # A hard-linked journal must never be used as recovery authority.
    $rootEntry = New-TestJournalEntry $stateRoot
    $null = Write-TestJournal $journalPath @($rootEntry)
    $journalAlias = Join-Path $parent 'journal-alias.json'
    [WeDecentInstallerNative]::CreateHardLinkForTest($journalAlias, $journalPath)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a hard-linked journal.'
    Assert-True (Test-Path -LiteralPath $journalPath) 'Hard-link rejection removed the recovery journal.'
    Remove-Item -LiteralPath $journalAlias -Force
    Remove-Item -LiteralPath $journalPath -Force

    # Journal path reparse substitutions are rejected.
    $journalTargetDirectory = Join-Path $testProgramData 'journal-target'
    $null = [IO.Directory]::CreateDirectory($journalTargetDirectory)
    & $env:ComSpec /c ('mklink /J "' + $journalPath + '" "' + $journalTargetDirectory + '"') | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Could not create the journal reparse-point fixture.'
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a reparse-point journal path.'
    & $env:ComSpec /c ('rmdir "' + $journalPath + '"') | Out-Null

    # Replacing the journal after its identity is captured must be detected.
    $rootEntry = New-TestJournalEntry $stateRoot
    $null = Write-TestJournal $journalPath @($rootEntry)
    $replacementJournalPath = Join-Path $parent 'replacement-journal.json'
    $null = Write-TestJournal $replacementJournalPath @($rootEntry)
    $didReplaceJournal = $false
    $interceptGetContent = {
        [CmdletBinding()]
        param([string]$LiteralPath, [switch]$Raw)
        if ($LiteralPath -eq $journalPath -and -not $didReplaceJournal) {
            $didReplaceJournal = $true
            Move-Item -LiteralPath $replacementJournalPath -Destination $journalPath -Force
        }
        Microsoft.PowerShell.Management\Get-Content -LiteralPath $LiteralPath -Raw:$Raw -ErrorAction Stop
    }.GetNewClosure()
    Set-Item -Path Function:\Get-Content -Value $interceptGetContent
    try {
        Assert-Throws {
            Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
        } 'Recovery did not detect replacement of its journal during read.'
        Assert-True (Test-Path -LiteralPath $journalPath) 'Journal replacement rejection lost the replacement journal.'
    } finally {
        Remove-Item -Path Function:\Get-Content -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $journalPath -Force

    # Reparse-point targets are rejected before restoration.
    $outsideDirectory = Join-Path $testProgramData 'outside-directory'
    $null = [IO.Directory]::CreateDirectory($outsideDirectory)
    $junction = Join-Path $stateRoot 'junction'
    & $env:ComSpec /c ('mklink /J "' + $junction + '" "' + $outsideDirectory + '"') | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Could not create the reparse-point fixture.'
    $rootEntry = New-TestJournalEntry $stateRoot
    $junctionEntry = [pscustomobject]@{
        path = [IO.Path]::GetFullPath($junction)
        sddl = $rootEntry.sddl
        identity = '00000000:0000000000000000'
        isDirectory = $true
    }
    $null = Write-TestJournal $journalPath @($rootEntry, $junctionEntry)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a reparse-point target.'
    Assert-True (Test-Path -LiteralPath $journalPath) 'Reparse-point rejection removed the recovery journal.'
    Remove-Item -LiteralPath $journalPath -Force
    & $env:ComSpec /c ('rmdir "' + $junction + '"') | Out-Null

    # Hard-linked state files are rejected even when their path is inside root.
    $linkedFile = Join-Path $stateRoot 'linked-state.json'
    [IO.File]::WriteAllText($linkedFile, 'state')
    $linkedAlias = Join-Path $testProgramData 'linked-state-alias.json'
    [WeDecentInstallerNative]::CreateHardLinkForTest($linkedAlias, $linkedFile)
    $rootEntry = New-TestJournalEntry $stateRoot
    $linkedEntry = New-TestJournalEntry $linkedFile
    $null = Write-TestJournal $journalPath @($rootEntry, $linkedEntry)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a hard-linked state file.'
    Assert-True (Test-Path -LiteralPath $journalPath) 'Hard-linked target rejection removed the recovery journal.'
    Remove-Item -LiteralPath $journalPath -Force
    Remove-Item -LiteralPath $linkedAlias -Force
    Remove-Item -LiteralPath $linkedFile -Force

    # A replaced journal parent must not be accepted under the old identity.
    Initialize-WeDecentServiceState -Path $replaceState -ServiceSid $serviceSid
    $replaceParentIdentity = Get-WeDecentFileIdentity -Path $replaceParent
    $replaceRootEntry = New-TestJournalEntry $replaceState
    $null = Write-TestJournal $replaceJournal @($replaceRootEntry)
    $movedParent = "$replaceParent.moved"
    Move-Item -LiteralPath $replaceParent -Destination $movedParent
    $null = [IO.Directory]::CreateDirectory($replaceParent)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $replaceJournal -StateRoot $replaceState -ParentIdentity $replaceParentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a replaced journal parent directory.'
    Remove-Item -LiteralPath $replaceParent -Force -Recurse
    Remove-Item -LiteralPath $movedParent -Force -Recurse

    # Remove earlier fixture trees before exercising cleanup of a newly created install root.
    Remove-Item -LiteralPath $stateRoot -Recurse -Force -ErrorAction Stop
    Remove-Item -LiteralPath $nestedParent -Recurse -Force -ErrorAction Stop

    # Failed rollback must survive the fresh-install cleanup boundary.
    $freshParentExisted = Test-Path -LiteralPath $freshParent
    $freshStateExisted = Test-Path -LiteralPath $freshStateRoot
    Initialize-WeDecentServiceState -Path $freshStateRoot -ServiceSid $serviceSid
    $freshRollbackFile = Join-Path $freshStateRoot 'rollback-state.json'
    [IO.File]::WriteAllText($freshRollbackFile, 'rollback')
    $freshRootEntry = New-TestJournalEntry $freshStateRoot
    $freshFileEntry = New-TestJournalEntry $freshRollbackFile
    $freshOriginalSddl = $freshFileEntry.sddl
    Set-TestPrivateFileAcl -Path $freshRollbackFile
    $null = Write-TestJournal $freshJournalPath @($freshRootEntry, $freshFileEntry)

    $originalSetter = (Get-Command Set-WeDecentAclByHandle -CommandType Function).ScriptBlock
    $targetPath = $freshRollbackFile
    $injectedSetter = {
        param([string]$Path, [string]$Sddl, [string]$Identity, [bool]$IsDirectory)
        if ($Path -eq $targetPath) { throw 'injected recovery ACL write failure' }
        & $originalSetter -Path $Path -Sddl $Sddl -Identity $Identity -IsDirectory:$IsDirectory
    }.GetNewClosure()
    Set-Item -Path Function:\Set-WeDecentAclByHandle -Value $injectedSetter
    try {
        Assert-Throws {
            Restore-WeDecentServiceStateAclJournal -JournalPath $freshJournalPath -StateRoot $freshStateRoot -ParentIdentity (Get-WeDecentFileIdentity -Path $freshParent) -ServiceSid $serviceSid
        } 'Recovery failure injection did not fail.'
        Assert-True (Test-Path -LiteralPath $freshJournalPath) 'Failed rollback removed its recovery journal.'

        $pending = Test-WeDecentServiceStateRecoveryPending -StateDir $freshStateRoot -FailureMessage "Rollback remains journaled at $freshJournalPath"
        Assert-True $pending 'Failed rollback was not classified as recovery-pending.'
        $null = Invoke-WeDecentFreshInstallStateCleanup -StateDir $freshStateRoot -StateExisted $freshStateExisted -StateParentExisted $freshParentExisted -StateInitializationComplete $false -CreatedAccount $true -ServiceAccountName $serviceAccountName -ServiceAccountSid $serviceSid -FailureMessage "Rollback remains journaled at $freshJournalPath"
        Assert-True (Test-Path -LiteralPath $freshStateRoot) 'Fresh-install cleanup deleted state required for recovery.'
        Assert-True (Test-Path -LiteralPath $freshJournalPath) 'Fresh-install cleanup deleted the retained recovery journal.'
        $retainedUser = Get-LocalUser -Name $serviceAccountName -ErrorAction Stop
        Assert-True ($retainedUser.SID.Value -eq $serviceSid) 'Fresh-install cleanup removed or replaced the recovery service identity.'
    } finally {
        Set-Item -Path Function:\Set-WeDecentAclByHandle -Value $originalSetter
    }

    # A later recovery attempt succeeds; only then may normal cleanup remove state and identity.
    Restore-WeDecentServiceStateAclJournal -JournalPath $freshJournalPath -StateRoot $freshStateRoot -ParentIdentity (Get-WeDecentFileIdentity -Path $freshParent) -ServiceSid $serviceSid
    Assert-True (-not (Test-Path -LiteralPath $freshJournalPath)) 'Successful subsequent recovery did not remove the journal.'
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    $restoredSddl = (Get-Acl -LiteralPath $freshRollbackFile).GetSecurityDescriptorSddlForm($sections)
    Assert-True $restoredSddl.Equals($freshOriginalSddl, [StringComparison]::OrdinalIgnoreCase) 'Subsequent recovery did not restore the original file ACL.'

    $null = Invoke-WeDecentFreshInstallStateCleanup -StateDir $freshStateRoot -StateExisted $freshStateExisted -StateParentExisted $freshParentExisted -StateInitializationComplete $false -CreatedAccount $true -ServiceAccountName $serviceAccountName -ServiceAccountSid $serviceSid -FailureMessage 'Later install step failed after verified recovery.'
    Assert-True (-not (Test-Path -LiteralPath $freshStateRoot)) 'Normal cleanup did not remove state after verified recovery.'
    Assert-True (-not (Test-Path -LiteralPath $freshParent)) 'Normal cleanup did not remove the empty installer-created state parent.'
    Assert-True ($null -eq (Get-LocalUser -Name $serviceAccountName -ErrorAction SilentlyContinue)) 'Normal cleanup did not remove the installer-created service account after recovery.'

    Write-Host 'WeDecent installer migration security tests PASS'
} finally {
    $env:ProgramData = $originalProgramData
    $pendingJournals = [Collections.Generic.List[string]]::new()
    foreach ($candidate in @($journalPath, $replaceJournal, $freshJournalPath)) {
        try {
            if (Test-Path -LiteralPath $candidate -ErrorAction Stop) { $pendingJournals.Add($candidate) }
        } catch {
            $pendingJournals.Add($candidate)
        }
    }
    if ($pendingJournals.Count -gt 0) {
        Write-Warning "Preserving isolated migration fixtures and service identity because recovery material remains or its status is unknown: $($pendingJournals -join ', '). Test root: $testProgramData. Service SID: $serviceSid"
    } else {
        try {
            if (Test-Path -LiteralPath $testProgramData) {
                Remove-Item -LiteralPath $testProgramData -Force -Recurse -ErrorAction Stop
            }
            if ($serviceSid) {
                $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$serviceSid'" -ErrorAction Stop)
                foreach ($profile in $profiles) {
                    if ($profile.Loaded) { throw 'Migration test service profile is still loaded; preserving the service identity.' }
                    Remove-CimInstance -InputObject $profile -ErrorAction Stop
                }
                if (Get-LocalUser -Name $serviceAccountName -ErrorAction SilentlyContinue) {
                    Remove-LocalUser -Name $serviceAccountName -ErrorAction Stop
                }
            }
        } catch {
            Write-Warning "Migration test cleanup incomplete; preserving service identity where possible: $($_.Exception.Message)"
        }
    }
}
