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
$serviceSid = $identity.User.Value

try {
    $null = [IO.Directory]::CreateDirectory($testProgramData)
    Initialize-WeDecentServiceState -Path $stateRoot -ServiceSid $serviceSid
    $parentIdentity = Get-WeDecentFileIdentity -Path $parent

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
