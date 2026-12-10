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
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    Assert-True (($item.Attributes -band [IO.FileAttributes]::Directory) -ne 0) "Protected parent is not a directory: $Path"
    Assert-True (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) "Protected parent is a reparse point: $Path"

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    Assert-True $acl.AreAccessRulesProtected "Protected parent DACL is inheritable: $Path"
    $ownerSid = ([Security.Principal.NTAccount]::new($acl.Owner)).Translate(
        [Security.Principal.SecurityIdentifier]
    ).Value
    $groupSid = ([Security.Principal.NTAccount]::new($acl.Group)).Translate(
        [Security.Principal.SecurityIdentifier]
    ).Value
    Assert-True ($ownerSid -eq 'S-1-5-32-544') "Protected parent owner is not BUILTIN\Administrators: $Path"
    Assert-True ($groupSid -eq 'S-1-5-32-544') "Protected parent group is not BUILTIN\Administrators: $Path"

    $serviceRead = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
        [Security.AccessControl.FileSystemRights]::ReadPermissions
    $expectedRights = @{}
    $expectedRights['S-1-5-18'] = [Security.AccessControl.FileSystemRights]::FullControl
    $expectedRights['S-1-5-32-544'] = [Security.AccessControl.FileSystemRights]::FullControl
    $expectedRights[$ServiceSid] = $serviceRead
    $rules = @($acl.Access)
    Assert-True ($rules.Count -eq $expectedRights.Count) "Protected parent DACL has an unexpected ACE count: $Path"

    $seen = @{}
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Translate(
            [Security.Principal.SecurityIdentifier]
        ).Value
        Assert-True ($expectedRights.ContainsKey($sid)) "Protected parent DACL contains an unexpected principal: $sid"
        Assert-True (-not $seen.ContainsKey($sid)) "Protected parent DACL duplicates a principal: $sid"
        Assert-True (-not $rule.IsInherited) "Protected parent DACL contains an inherited ACE: $Path"
        Assert-True ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) "Protected parent DACL contains a non-allow ACE: $Path"
        Assert-True ($rule.InheritanceFlags -eq [Security.AccessControl.InheritanceFlags]::None) "Protected parent ACE inherits permissions: $Path"
        Assert-True ($rule.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::None) "Protected parent ACE has propagation flags: $Path"
        Assert-True ($rule.FileSystemRights -eq $expectedRights[$sid]) "Protected parent ACE has unexpected rights for $sid : $Path"
        $seen[$sid] = $true
    }
    Assert-True ($seen.Count -eq $expectedRights.Count) "Protected parent DACL is missing a required principal: $Path"
    Assert-True ((Get-WeDecentFileIdentity -Path $Path) -eq $identity) "Protected parent identity changed while checking its ACL: $Path"
    return $identity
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
$serviceSid = $identity.User.Value
$capturedParentIdentities = @{}

try {
    $null = [IO.Directory]::CreateDirectory($testProgramData)

    # Capture the exact parent identity passed into recovery for each layout.
    $originalRestore = (Get-Command Restore-WeDecentServiceStateAclJournal -CommandType Function).ScriptBlock
    $capturingRestore = {
        param(
            [string]$JournalPath,
            [string]$StateRoot,
            [string]$ParentIdentity,
            [string]$ServiceSid
        )
        $key = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\', '/')
        $capturedParentIdentities[$key] = $ParentIdentity
        & $originalRestore -JournalPath $JournalPath -StateRoot $StateRoot -ParentIdentity $ParentIdentity -ServiceSid $ServiceSid
    }.GetNewClosure()
    Set-Item -Path Function:\Restore-WeDecentServiceStateAclJournal -Value $capturingRestore
    try {
        # Default layout: ProgramData\WeDecent\agent.
        Initialize-WeDecentServiceState -Path $stateRoot -ServiceSid $serviceSid
        $parentIdentity = Assert-TestProtectedMigrationParent -Path $trustedRoot -ServiceSid $serviceSid
        $defaultParentKey = [IO.Path]::GetFullPath($stateRoot).TrimEnd('\', '/')
        Assert-True ($capturedParentIdentities.ContainsKey($defaultParentKey)) 'Default layout did not pass a parent identity into recovery.'
        Assert-True ($capturedParentIdentities[$defaultParentKey] -eq $parentIdentity) 'Default layout did not retain the trusted-root identity for recovery.'

        # Nested layout: ProgramData\WeDecent\nested\agent.
        Initialize-WeDecentServiceState -Path $nestedStateRoot -ServiceSid $serviceSid
        $nestedParentIdentity = Assert-TestProtectedMigrationParent -Path $nestedParent -ServiceSid $serviceSid
        $nestedParentKey = [IO.Path]::GetFullPath($nestedStateRoot).TrimEnd('\', '/')
        Assert-True ($capturedParentIdentities.ContainsKey($nestedParentKey)) 'Nested layout did not pass a parent identity into recovery.'
        Assert-True ($capturedParentIdentities[$nestedParentKey] -eq $nestedParentIdentity) 'Nested layout did not retain the nested-parent identity for recovery.'
    } finally {
        Set-Item -Path Function:\Restore-WeDecentServiceStateAclJournal -Value $originalRestore
    }

    # A replacement default parent must fail against the identity captured during initialization.
    $movedTrustedRoot = "$trustedRoot.moved"
    Move-Item -LiteralPath $trustedRoot -Destination $movedTrustedRoot -ErrorAction Stop
    $null = [IO.Directory]::CreateDirectory($trustedRoot)
    Assert-Throws {
        Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    } 'Recovery accepted a replaced default trusted root.'
    Remove-Item -LiteralPath $trustedRoot -Force -Recurse -ErrorAction Stop
    Move-Item -LiteralPath $movedTrustedRoot -Destination $trustedRoot -ErrorAction Stop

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
    $replaceParent = Join-Path $trustedRoot 'replace-parent'
    $replaceState = Join-Path $replaceParent 'agent'
    Initialize-WeDecentServiceState -Path $replaceState -ServiceSid $serviceSid
    $replaceParentIdentity = Get-WeDecentFileIdentity -Path $replaceParent
    $replaceJournal = Join-Path $replaceParent '.wedecent-state-acl-migration.json'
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

    # An interrupted migration is rolled back from a validated journal.
    $rollbackFile = Join-Path $stateRoot 'rollback-state.json'
    [IO.File]::WriteAllText($rollbackFile, 'rollback')
    $rollbackRootEntry = New-TestJournalEntry $stateRoot
    $rollbackFileEntry = New-TestJournalEntry $rollbackFile
    $originalFileSddl = $rollbackFileEntry.sddl
    Set-TestPrivateFileAcl -Path $rollbackFile
    $null = Write-TestJournal $journalPath @($rollbackRootEntry, $rollbackFileEntry)

    # Inject a recovery write failure. The journal must remain available for
    # a later successful retry rather than being discarded.
    $originalSetter = (Get-Command Set-WeDecentAclByHandle -CommandType Function).ScriptBlock
    $targetPath = $rollbackFile
    $injectedSetter = {
        param([string]$Path, [string]$Sddl, [string]$Identity, [bool]$IsDirectory)
        if ($Path -eq $targetPath) { throw 'injected recovery ACL write failure' }
        & $originalSetter -Path $Path -Sddl $Sddl -Identity $Identity -IsDirectory:$IsDirectory
    }.GetNewClosure()
    Set-Item -Path Function:\Set-WeDecentAclByHandle -Value $injectedSetter
    try {
        Assert-Throws {
            Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
        } 'Recovery failure injection did not fail.'
        Assert-True (Test-Path -LiteralPath $journalPath) 'Failed recovery removed its journal.'
    } finally {
        Set-Item -Path Function:\Set-WeDecentAclByHandle -Value $originalSetter
    }

    Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $stateRoot -ParentIdentity $parentIdentity -ServiceSid $serviceSid
    Assert-True (-not (Test-Path -LiteralPath $journalPath)) 'Successful rollback did not remove the recovery journal.'
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    $restoredSddl = (Get-Acl -LiteralPath $rollbackFile).GetSecurityDescriptorSddlForm($sections)
    Assert-True $restoredSddl.Equals($originalFileSddl, [StringComparison]::OrdinalIgnoreCase) 'Interrupted migration did not restore the original file ACL.'

    Write-Host 'WeDecent installer migration security tests PASS'
} finally {
    $env:ProgramData = $originalProgramData
    Remove-Item -LiteralPath $testProgramData -Force -Recurse -ErrorAction SilentlyContinue
}
