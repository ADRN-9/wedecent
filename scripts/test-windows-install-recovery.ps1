$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$recoveryScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'installer\windows\Recover-WeDecentInstall.ps1'
$binaryNames = @('wd.exe', 'wd-agent.exe', 'wd-routerctl.exe', 'wd-core.exe', 'wd-ui.exe')
$installerScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'installer\windows\Install-WeDecent.ps1'
$migrationModulePath = Join-Path (Split-Path -Parent $installerScript) 'StateMigration.psm1'
$migrationAgentPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\wedecent-windows-amd64\wd-agent.exe'
Import-Module $migrationModulePath -Global -Force -ErrorAction Stop
$installerText = Get-Content -LiteralPath $installerScript -Raw
$backupStage = $installerText.IndexOf('All previous binaries are backed up and verified before any replacement.')
$replacementStage = $installerText.IndexOf('Install-Binary (Join-Path $SourceDirectory $name)')
if ($backupStage -lt 0 -or $replacementStage -lt 0 -or $backupStage -ge $replacementStage) {
    throw 'Installer must verify all five transaction backups before replacing the first binary.'
}
$identityHelperStart = $installerText.IndexOf('function Assert-WeDecentRecoveryServiceIdentity')
$recoveryFunctionStart = $installerText.IndexOf('function Recover-InterruptedInstallerTransactions')
$recoveryFunctionEnd = $installerText.IndexOf("`nfunction ", $recoveryFunctionStart + 1)
if ($recoveryFunctionEnd -lt 0) { $recoveryFunctionEnd = $installerText.Length }
$recoveryFunctionText = $installerText.Substring($recoveryFunctionStart, $recoveryFunctionEnd - $recoveryFunctionStart)
$identityPreflight = $recoveryFunctionText.IndexOf('Assert-WeDecentRecoveryServiceIdentity -ServiceConfig $recoveryServiceConfig')
$identityRecheck = $recoveryFunctionText.IndexOf('Assert-WeDecentRecoveryServiceIdentity -ServiceConfig $serviceConfig')
$firstRecoveryMutation = [int]::MaxValue
foreach ($mutation in @('Stop-Service ', 'Remove-Item ', 'Copy-Item ', 'Move-Item ', 'Write-InstallJournal ')) {
    $mutationIndex = $recoveryFunctionText.IndexOf($mutation)
    if ($mutationIndex -ge 0 -and $mutationIndex -lt $firstRecoveryMutation) { $firstRecoveryMutation = $mutationIndex }
}
$stopIndex = $recoveryFunctionText.IndexOf('Stop-Service -Name $ServiceName')
if ($identityHelperStart -lt 0 -or $recoveryFunctionStart -lt 0 -or
    $identityPreflight -lt 0 -or $identityPreflight -ge $firstRecoveryMutation -or
    $identityRecheck -lt 0 -or $stopIndex -lt 0 -or $identityRecheck -ge $stopIndex -or
    -not $installerText.Contains('Test-WeDecentMetadataTrusted -Path $metadataPath') -or
    -not $installerText.Contains('$ServiceConfig.StartName') -or
    -not $installerText.Contains('SCM service account SID does not match protected installer metadata.')) {
    throw 'Main-installer recovery must authenticate protected SCM service-account identity before any recovery mutation and recheck it immediately before Stop-Service.'
}

if (-not $installerText.Contains('$Destination.$($script:InstallTransactionId).bak') -or
    -not $installerText.Contains('installed-awaiting-sequence-commit') -or
    -not $installerText.Contains('param([Parameter(Mandatory = $true)]$Journal, [string]$Path, [switch]$CreateNew, [scriptblock]$CrashHook)') -or
    -not $installerText.Contains('Installer journal path must match its transaction ID inside the protected journal directory.') -or
    -not $installerText.Contains('Installer transaction journal already exists; exclusive transaction creation rejected replay.') -or
    -not $installerText.Contains('Publish-WeDecentBinaryBackup -Source $destination') -or
    -not $installerText.Contains('CopyTo($output); $output.Flush($true)') -or
    -not $installerText.Contains('Flush-WeDecentFileToDisk -Path $BackupPath') -or
    -not $installerText.Contains('Write($bytes, 0, $bytes.Length); $stream.Flush($true)') -or
    -not $installerText.Contains('FileShare]::None') -or
    -not $installerText.Contains('function Acquire-WeDecentInstallerLock')) {
    throw 'Installer must use exclusive transaction creation, durable verified backups, and an OS-released machine-wide lock.'
}
if (-not $installerText.Contains('service_existed = [bool]$script:InstallServiceExisted') -or
    -not $installerText.Contains('Fresh-install recovery expected no pre-existing SCM service') -or
    -not $installerText.Contains('if ($serviceExisted) {') -or
    -not $installerText.Contains('Publish-TransactionRecoveryScriptBackup')) {
    throw 'Interrupted fresh-install recovery must be independent of a service that has not yet been created.'
}
$lockCall = $installerText.IndexOf('Acquire-WeDecentInstallerLock', $installerText.IndexOf('Assert-Administrator'))
$transactionCall = $installerText.IndexOf('Invoke-WeDecentMigrationInstallerTransaction -Action {', $lockCall, [StringComparison]::Ordinal)
$recoveryCall = $installerText.IndexOf('Recover-InterruptedInstallerTransactions -Destinations')
if ($lockCall -lt 0 -or $transactionCall -lt $lockCall -or $recoveryCall -lt 0 -or $transactionCall -ge $recoveryCall) {
    throw 'Installer-wide lock must scope the entire transaction before recovery or any install-state mutation.'
}
$functionNames = @([regex]::Matches($installerText, '(?m)^function\s+([^\s{]+)') | ForEach-Object { $_.Groups[1].Value })
if (($functionNames | Sort-Object -Unique).Count -ne $functionNames.Count) {
    throw 'Installer contains duplicate top-level function definitions.'
}
if (-not $installerText.Contains("'removal-pending'") -or
    -not $installerText.Contains('Persist a valid removal identity before deleting the file.') -or
    -not $installerText.Contains("if (`$state -eq 'absent')")) {
    throw 'Fresh-install rollback must preserve an already-absent state and authenticate removal intent before deleting the published script.'
}
$installBinariesStart = $installerText.IndexOf('function Install-Binaries')
$firstServiceStop = $installerText.IndexOf('Stop-Service -Name $ServiceName -Force -ErrorAction Stop', $installBinariesStart)
$firstReplacement = $installerText.IndexOf('Install-Binary (Join-Path $SourceDirectory $name)', $installBinariesStart)
$lastDurableJournalBeforeStop = $installerText.LastIndexOf('Write-InstallJournal -Journal $script:InstallJournal', $firstServiceStop)
if ($installBinariesStart -lt 0 -or $firstServiceStop -lt 0 -or $firstReplacement -lt 0 -or
    $lastDurableJournalBeforeStop -lt $installBinariesStart -or
    $lastDurableJournalBeforeStop -ge $firstServiceStop -or $firstServiceStop -ge $firstReplacement) {
    throw 'Installer must durably journal the transaction and verify original backups before stopping SCM or replacing binaries.'
}
$upgradeStart = $installerText.IndexOf('Upgrading existing $ServiceName service')
$upgradeInstallCall = -1
$prematureUpgradeStop = -1
if ($upgradeStart -ge 0) {
    $upgradeInstallCall = $installerText.IndexOf('Install-Binaries -SourceDirectory $BundlePath', $upgradeStart)
    if ($upgradeInstallCall -ge $upgradeStart) {
        $prematureUpgradeStop = $installerText.IndexOf('Stop-Service -Name $ServiceName -Force', $upgradeStart, $upgradeInstallCall - $upgradeStart)
    }
}
if ($upgradeStart -lt 0 -or $upgradeInstallCall -lt 0 -or $prematureUpgradeStop -ge 0) {
    throw 'Managed upgrade must not stop the service before the durable installer transaction exists.'
}
$removalIntent = $installerText.IndexOf("recovery_script_state = 'removal-pending'")
$removalAction = $installerText.IndexOf('Remove-Item -LiteralPath $target -Force -ErrorAction Stop', $removalIntent)
$removalCommitted = $installerText.IndexOf("recovery_script_state = 'absent'", $removalAction)
if ($removalIntent -lt 0 -or $removalAction -lt 0 -or $removalCommitted -lt 0 -or
    $removalIntent -ge $removalAction -or $removalAction -ge $removalCommitted) {
    throw 'Fresh-install recovery-script removal intent, deletion, and completion journal ordering is invalid.'
}
if (-not $installerText.Contains('recovery_script_state = $recoveryScriptState') -or
    -not $installerText.Contains('Unexpected recovery script appeared after the initial-install transaction snapshot.') -or
    -not $installerText.Contains('Unexpected previous recovery-script backup exists for a new installation.')) {
    throw 'Fresh-install recovery-script publication must handle absent prior script state and reject unexpected files.'
}
$initialPublish = $installerText.LastIndexOf('Publish-WeDecentRecoveryScript')
$initialServiceInstall = $installerText.LastIndexOf('Invoke-AgentServiceInstall')
$initialRollback = $installerText.LastIndexOf('Restore-TransactionRecoveryScript -Journal $script:InstallJournal')
$freshFailure = $installerText.LastIndexOf('Fresh installation failed; rollback was attempted')
$initialCommit = $installerText.LastIndexOf('$script:InstallJournal.phase = ''committed''')
if ($initialPublish -lt 0 -or $initialPublish -gt $initialServiceInstall -or
    $initialRollback -lt 0 -or $initialRollback -gt $freshFailure -or
    $initialCommit -lt $freshFailure) {
    throw 'Fresh installation must publish and roll back its recovery script, and commit only after rollback handling has completed.'
}
$cleanupHelper = $installerText.IndexOf('function Remove-CommittedTransactionBackups')
$cleanupCommit = $installerText.IndexOf('Remove-CommittedTransactionBackups -Journal $journal')
$cleanupGate = $installerText.IndexOf('Cannot clean transaction backups before the exact transaction is durably committed.')
if ($cleanupHelper -lt 0 -or $cleanupCommit -lt 0 -or $cleanupGate -lt 0 -or
    $cleanupHelper -ge $cleanupGate -or $cleanupGate -ge $cleanupCommit) {
    throw 'Committed backup cleanup must be gated by durable updater state and invoked from committed recovery.'
}
$rolledBackBranch = $installerText.IndexOf("if (`$journal.phase -eq 'rolled-back') {")
$rolledBackContinue = -1
if ($rolledBackBranch -ge 0) { $rolledBackContinue = $installerText.IndexOf('continue', $rolledBackBranch) }
$rollbackServiceStart = $installerText.IndexOf('$serviceBefore = Get-Service')
if (-not $installerText.Contains('$historical = $superseded -or $journal.phase -eq ''rolled-back''') -or
    -not $installerText.Contains('$journal.phase -ne ''rolled-back'' -and') -or
    $rolledBackBranch -lt 0 -or $rolledBackContinue -lt 0 -or $rollbackServiceStart -lt 0 -or
    $rolledBackContinue -gt $rollbackServiceStart) {
    throw 'Installer must treat completed rollback journals as historical and never replay them over a later installation.'
}
if (-not $installerText.Contains('$stableSequence -gt [UInt64]$journal.sequence') -or
    -not $installerText.Contains('Superseded committed transaction has unfinished backup cleanup:')) {
    throw 'Installer must finish cleanup for the current committed journal and fail closed on superseded journals with retained backups.'
}
if (-not $installerText.Contains('Committed installation remains valid; refusing another installation until backup cleanup completes.') -or
    -not $installerText.Contains('$superseded') -or
    -not $installerText.Contains('Superseded committed transaction has unfinished backup cleanup')) {
    throw 'Interrupted post-commit cleanup must fail closed and recognize only fully cleaned historical transactions.'
}
$recoveryText = Get-Content -LiteralPath $recoveryScript -Raw
if (-not $recoveryText.Contains('FinalizeCommitted') -or
    -not $recoveryText.Contains('function Get-TransactionRecoveryScriptBackupForCleanup') -or
    -not $recoveryText.Contains('Recovery-script backup disappeared before durable committed journal publication.') -or
    -not $recoveryText.Contains('Transaction recovery-script backup failed its original digest check.') -or
    -not $recoveryText.Contains('Protected updater state changed before committed backup cleanup.') -or
    -not $recoveryText.Contains('Backup disappeared before durable committed journal publication') -or
    -not $recoveryText.Contains('Refusing to clean a corrupted committed metadata snapshot:') -or
    -not $recoveryText.Contains('metadata_backup_path') -or
    -not $recoveryText.Contains('function Assert-AuthenticatedRecoveryServiceIdentity') -or
    -not $recoveryText.Contains('Live SCM service account name does not exactly match protected installer metadata.') -or
    -not $recoveryText.Contains('Live SCM service account SID does not match the dedicated account authenticated by protected installer metadata.') -or
    -not $recoveryText.Contains('Live SCM executable path does not match protected installer metadata.') -or
    -not $recoveryText.Contains('Live SCM state path does not match protected installer metadata.') -or
    -not $recoveryText.Contains('Live SCM service start mode changed during the authenticated recovery transaction.') -or
    -not $recoveryText.Contains('Live SCM service start mode is unsupported for authenticated recovery.') -or
    -not $recoveryText.Contains('$ServiceConfig.StartName') -or
    -not $recoveryText.Contains('SCM did not confirm the service stopped.') -or
    $recoveryText.Contains('WeDecentRecoveryScmDatabaseLock') -or
    $recoveryText.Contains('Enter-RecoveryScmMutationLock') -or
    -not $recoveryText.Contains('LockServiceDatabase is a compatibility no-op on Windows Vista and later.') -or
    -not $recoveryText.Contains('journalMetadataBackup') -or
    -not $recoveryText.Contains('Older transaction journal is not durably committed.') -or
    -not $recoveryText.Contains('Restored installer metadata failed its original digest check.')) {
    throw 'Committed cleanup and interrupted recovery must authenticate metadata and verify SCM before restart.'
}
if (-not $recoveryText.Contains('function Acquire-WeDecentRecoveryLock') -or
    -not $recoveryText.Contains('Join-Path $env:ProgramData ''WeDecent\install-transactions''') -or
    -not $recoveryText.Contains('[IO.FileShare]::None') -or
    -not $recoveryText.Contains('$recoveryLock.Dispose()')) {
    throw 'Updater recovery must share the installer-wide exclusive lock and release it on every exit.'
}
$recoveryMarker = $recoveryText.IndexOf('$journal.phase = ''rolled-back''')
$recoveryStart = $recoveryText.LastIndexOf('Start-AuthenticatedRecoveryService -Metadata $metadata')
if ($recoveryMarker -lt 0 -or $recoveryStart -lt 0 -or $recoveryMarker -ge $recoveryStart) {
    throw 'Recovery must persist the rolled-back journal before attempting to restart the service.'
}
if (-not $installerText.Contains('$binariesRestored = Invoke-RollbackStep') -or
    -not $installerText.Contains('if ($binariesRestored -and $recoveryScriptRestored -and $metadataRestored -and $journalPersisted -and $script:InstallServiceStoppedForTransaction)') -or
    -not $installerText.Contains('if ($script:InstallServiceWasRunning)') -or
    -not $installerText.Contains('restore previous agent service state') -or
    -not $installerText.Contains('service is intentionally left stopped for recovery')) {
    throw 'Upgrade rollback must not restart unless binary, metadata and journal restoration all succeed.'
}
if (-not $installerText.Contains('metadata_original_sha256') -or
    -not $installerText.Contains('metadata_path = $metadataPath') -or
    -not $installerText.Contains('metadata_backup_path = $metadataBackupPath') -or
    -not $installerText.Contains('Assert-TransactionMetadataSnapshot -Journal $journal') -or
    -not $installerText.Contains('Restore-TransactionMetadata -Journal') -or
    -not $installerText.Contains('metadataBackup = [string]$Journal.metadata_backup_path') -or
    -not $installerText.Contains('persist completed rollback journal') -or
    -not $installerText.Contains('SCM service identity does not match the authenticated installer paths.') -or
    -not $installerText.Contains('SCM did not confirm the service stopped before interrupted-install recovery.')) {
    throw 'Installer recovery must preserve prior metadata and verify the expected SCM identity/state.'
}
if ($installerText -match '(?s)\$journal\.phase = ''rolled-back''.*?finally\s*\{\s*if \(\$restartService\)') {
    throw 'Interrupted transaction recovery must not restart the service from a finally block after rollback failure.'
}
if (-not $installerText.Contains('Legacy committed and rolled-back journals predate recovery-script transaction fields.') -or
    -not $installerText.Contains("@('committed', 'rolled-back')") -or
    -not $installerText.Contains('Legacy installer transaction cannot clean backups before durable commit.')) {
    throw 'Installer must accept only terminal legacy journals and fail closed for incomplete legacy transactions.'
}
if (-not $installerText.Contains('function Assert-TransactionRecoveryScript') -or
    -not $installerText.Contains('Assert-TransactionRecoveryScript -Journal $journal') -or
    -not $installerText.Contains('Previous recovery-script backup is unsafe, ACL-untrusted, or corrupted.') -or
    -not $installerText.Contains('Refusing committed cleanup because the installed recovery script identity or ACL is invalid.')) {
    throw 'Installer recovery must authenticate the recovery script and its backup before rollback or committed cleanup.'
}
$publicationCalls = [regex]::Matches($installerText, 'Publish-WeDecentRecoveryScript').Count - 1
if ($publicationCalls -ne 2) {
    throw "Installer must publish its recovery script once on upgrade and once on fresh install; found $publicationCalls invocations."
}
if (-not $installerText.Contains('recovery_script_backup_path') -or
    -not $installerText.Contains('Restore-TransactionRecoveryScript -Journal') -or
    -not $recoveryText.Contains('recovery_script_original_sha256') -or
    -not $recoveryText.Contains('Restore-TransactionRecoveryScript -Journal $journal') -or
    -not $recoveryText.Contains('Previous recovery script backup failed integrity verification.')) {
    throw 'Recovery-script preservation, integrity validation, and interrupted rollback restoration are required.'
}
$trustedSids = @('S-1-5-18', 'S-1-5-32-544')
$serviceSid = $null
$originalProgramData = $env:ProgramData
$root = Join-Path ([IO.Path]::GetTempPath()) ('wedecent-recovery-' + [Guid]::NewGuid().ToString('N'))
$installDir = Join-Path $env:ProgramFiles ('WeDecent-Recovery-' + [Guid]::NewGuid().ToString('N'))
$stateDir = Join-Path $installDir 'data\agent'
$journalRoot = Join-Path $root 'WeDecent\install-transactions'
$serviceName = 'WeDecentRecoveryTestSvc'

function Set-TestTrustedAcl {
    param([Parameter(Mandatory = $true)][string]$Path, [string[]]$ExtraSids = @())
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
    foreach ($sidText in @($trustedSids + $ExtraSids | Sort-Object -Unique)) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-TestHash {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-TestJson {
    param([string]$Path, $Value, [string[]]$ExtraSids = @())
    $Value | ConvertTo-Json -Depth 10 -Compress | Set-Content -LiteralPath $Path -Encoding UTF8
    Set-TestTrustedAcl -Path $Path -ExtraSids $ExtraSids
}

function New-TransactionFixture {
    param(
        [string]$Id = ([Guid]::NewGuid().ToString('N')),
        [bool]$Committed = $false,
        [bool]$ServiceWasRunning = $false
    )
    $manifestDigest = 'a' * 64
    $packageDigest = 'b' * 64
    $sequence = [UInt64]42
    $previousVersion = 'v0.3.9'
    $targetVersion = 'v0.4.0'
    $metadataPath = Join-Path $root 'WeDecent\installer.json'
    $metadataBackupPath = "$metadataPath.$Id.metadata.bak"
    if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) { throw 'Recovery fixture prior metadata is missing.' }
    $metadataOriginalHash = Get-TestHash $metadataPath
    Copy-Item -LiteralPath $metadataPath -Destination $metadataBackupPath
    Set-TestTrustedAcl -Path $metadataBackupPath
    if ((Get-TestHash $metadataBackupPath) -ne $metadataOriginalHash) { throw 'Recovery fixture metadata snapshot failed integrity verification.' }
    $recoveryScriptPath = Join-Path $installDir 'Recover-WeDecentInstall.ps1'
    $recoveryScriptBackupPath = "$recoveryScriptPath.$Id.previous"
    [IO.File]::WriteAllText($recoveryScriptPath, "published recovery script:$Id")
    [IO.File]::WriteAllText($recoveryScriptBackupPath, "original recovery script:$Id")
    Set-TestTrustedAcl -Path $recoveryScriptPath
    Set-TestTrustedAcl -Path $recoveryScriptBackupPath
    $recoveryScriptOriginalHash = Get-TestHash $recoveryScriptBackupPath
    $recoveryScriptHash = Get-TestHash $recoveryScriptPath
    $entries = @()
    foreach ($name in $binaryNames) {
        $destination = Join-Path $installDir $name
        $backup = "$destination.$Id.bak"
        $originalBytes = [Text.Encoding]::UTF8.GetBytes("original:$name")
        $targetBytes = [Text.Encoding]::UTF8.GetBytes("target:$name")
        [IO.File]::WriteAllBytes($destination, $targetBytes)
        [IO.File]::WriteAllBytes($backup, $originalBytes)
        $entries += [ordered]@{
            name = $name
            destination = $destination
            had_original = $true
            original_sha256 = (Get-TestHash $backup)
            replacement_sha256 = (Get-TestHash $destination)
            backup_path = $backup
            state = 'replaced'
        }
    }
    $journal = [ordered]@{
        schema = 1
        transaction_id = $Id
        package_sha256 = $packageDigest
        manifest_sha256 = $manifestDigest
        previous_version = $previousVersion
        sequence = $sequence
        service_was_running = $ServiceWasRunning
        metadata_path = $metadataPath
        metadata_had_original = $true
        metadata_original_sha256 = $metadataOriginalHash
        metadata_backup_path = $metadataBackupPath
        recovery_script_path = $recoveryScriptPath
        recovery_script_had_original = $true
        recovery_script_original_sha256 = $recoveryScriptOriginalHash
        recovery_script_backup_path = $recoveryScriptBackupPath
        recovery_script_sha256 = $recoveryScriptHash
        recovery_script_state = 'published'
        version = $targetVersion
        phase = 'replacing'
        entries = $entries
        updated_at = [DateTime]::UtcNow.ToString('o')
    }
    $journalPath = Join-Path $journalRoot ($Id + '.json')
    Write-TestJson -Path $journalPath -Value $journal

    $pending = [ordered]@{
        id = $Id
        sequence = $sequence
        manifest_digest = $manifestDigest
        package_digest = $packageDigest
        previous_version = $previousVersion
        target_version = $targetVersion
        phase = 'recovery-required'
    }
    $state = [ordered]@{
        version = 3
        stable_sequence = if ($Committed) { $sequence } else { 41 }
        keyset_epoch = 1
        keyset_digest = ('c' * 64)
        installed_version = if ($Committed) { $targetVersion } else { $previousVersion }
        pending_install = if ($Committed) { $null } else { $pending }
    }
    $statePath = Join-Path $stateDir 'update-state.json'
    Write-TestJson -Path $statePath -Value $state -ExtraSids @($serviceSid)
    return [pscustomobject]@{
        id = $Id
        journal = $journal
        journalPath = $journalPath
        statePath = $statePath
        manifestDigest = $manifestDigest
        packageDigest = $packageDigest
        sequence = $sequence
        previousVersion = $previousVersion
        targetVersion = $targetVersion
        metadataPath = $metadataPath
        metadataBackupPath = $metadataBackupPath
        metadataOriginalHash = $metadataOriginalHash
        recoveryScriptPath = $recoveryScriptPath
        recoveryScriptBackupPath = $recoveryScriptBackupPath
        recoveryScriptOriginalHash = $recoveryScriptOriginalHash
    }
}

function Invoke-TestRecovery {
    param($Fixture)
    & $recoveryScript -TransactionId $Fixture.id -InstallDir $installDir -StateDir $stateDir -ServiceName $serviceName -ExpectedManifestSHA256 $Fixture.manifestDigest -ExpectedPackageSHA256 $Fixture.packageDigest -Sequence $Fixture.sequence -PreviousVersion $Fixture.previousVersion -TargetVersion $Fixture.targetVersion
}

function Get-RecoverySideEffectSnapshot {
    param($Fixture)
    $binaryHashes = @{}
    foreach ($entry in @($Fixture.journal.entries)) { $binaryHashes[[string]$entry.name] = Get-TestHash ([string]$entry.destination) }
    $config = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    return [pscustomobject]@{
        BinaryHashes = $binaryHashes
        JournalHash = Get-TestHash $Fixture.journalPath
        MetadataHash = Get-TestHash $Fixture.metadataPath
        MetadataBackupHash = Get-TestHash $Fixture.metadataBackupPath
        RecoveryScriptHash = Get-TestHash $Fixture.recoveryScriptPath
        RecoveryScriptBackupHash = Get-TestHash $Fixture.recoveryScriptBackupPath
        StateHash = Get-TestHash $Fixture.statePath
        ServiceState = (Get-Service -Name $serviceName -ErrorAction Stop).Status.ToString()
        ServiceStartName = [string]$config.StartName
        ServiceStartMode = [string]$config.StartMode
        ServicePathName = [string]$config.PathName
    }
}

function Assert-RecoveryNoSideEffects {
    param($Fixture, $Before, [string]$Case)
    $after = Get-RecoverySideEffectSnapshot -Fixture $Fixture
    foreach ($property in @('JournalHash', 'MetadataHash', 'MetadataBackupHash', 'RecoveryScriptHash',
        'RecoveryScriptBackupHash', 'StateHash', 'ServiceState', 'ServiceStartName', 'ServiceStartMode', 'ServicePathName')) {
        if ([string]$after.$property -cne [string]$Before.$property) {
            throw "Rejected $Case changed protected recovery state ($property)."
        }
    }
    foreach ($name in $Before.BinaryHashes.Keys) {
        if ($after.BinaryHashes[$name] -cne $Before.BinaryHashes[$name]) {
            throw "Rejected $Case changed protected binary $name."
        }
    }
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Synthetic recovery contract tests require an elevated Windows runner.'
    }
    if (-not (Test-Path -LiteralPath $recoveryScript -PathType Leaf)) {
        throw 'Windows recovery script is missing.'
    }
    New-Item -ItemType Directory -Force -Path $root, $installDir, $stateDir, $journalRoot | Out-Null
    Set-TestTrustedAcl -Path $root
    Set-TestTrustedAcl -Path (Join-Path $root 'WeDecent')
    Set-TestTrustedAcl -Path $journalRoot
    Set-TestTrustedAcl -Path $installDir
    Set-TestTrustedAcl -Path (Join-Path $installDir 'data')
    Set-TestTrustedAcl -Path $stateDir
    $env:ProgramData = $root

    $serviceName = 'WeDecentRecoveryTestSvc' + [Guid]::NewGuid().ToString('N')
    $serviceAccountName = 'wdrec' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $servicePasswordPlain = ([Guid]::NewGuid().ToString('N')) + 'Aa1!'
    $servicePassword = ConvertTo-SecureString $servicePasswordPlain -AsPlainText -Force
    $serviceCredential = [pscredential]::new("$env:COMPUTERNAME\$serviceAccountName", $servicePassword)
    $serviceUser = New-LocalUser -Name $serviceAccountName -Password $servicePassword -PasswordNeverExpires -UserMayNotChangePassword -ErrorAction Stop
    $serviceSid = $serviceUser.SID.Value
    $metadataPath = Join-Path $root 'WeDecent\installer.json'
    Write-TestJson -Path $metadataPath -Value ([ordered]@{
        schema = 1
        product = 'WeDecent'
        version = 'v0.3.9'
        service_name = $serviceName
        service_account_name = $serviceAccountName
        service_account_sid = $serviceSid
        install_dir = $installDir
        state_dir = $stateDir
    })

    $agentPath = Join-Path $installDir 'wd-agent.exe'
    $serviceImage = '"' + $agentPath + '" --service --state="' + $stateDir + '"'
    New-Service -Name $serviceName -BinaryPathName $serviceImage -Credential $serviceCredential -StartupType Automatic -ErrorAction Stop | Out-Null
    $serviceCheck = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ($null -eq $serviceCheck -or $serviceCheck.State -ne 'Stopped') { throw 'SCM service fixture was not created stopped.' }
    $actualServiceStartName = ([string]$serviceCheck.StartName).Trim()
    if ($actualServiceStartName.StartsWith('.\', [StringComparison]::Ordinal)) {
        $actualServiceStartName = "$env:COMPUTERNAME\$($actualServiceStartName.Substring(2))"
    }
    $actualServiceSid = (New-Object Security.Principal.NTAccount -ArgumentList $actualServiceStartName).Translate([Security.Principal.SecurityIdentifier]).Value
    if (-not [string]::Equals($actualServiceSid, $serviceSid, [StringComparison]::OrdinalIgnoreCase)) {
        throw "SCM test service account SID does not match its provisioned local account ($actualServiceSid != $serviceSid)."
    }

    # Execute production identity predicates against a real temporary local account.
    $recoverySource = Get-Content -LiteralPath $recoveryScript -Raw
    $recoveryTokens = $null
    $recoveryParseErrors = $null
    $recoveryAst = [System.Management.Automation.Language.Parser]::ParseInput($recoverySource, [ref]$recoveryTokens, [ref]$recoveryParseErrors)
    if ($recoveryParseErrors.Count -ne 0) { throw 'Standalone recovery script has PowerShell parse errors.' }
    $identityFunctionNames = @('Resolve-ServiceAccountSid', 'Normalize-ServiceAccountName', 'Assert-AuthenticatedRecoveryServiceIdentity', 'Get-AuthenticatedRecoveryServiceSnapshot')
    $identityFunctions = $recoveryAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $identityFunctionNames -contains $node.Name
    }, $true)
    if ($identityFunctions.Count -ne $identityFunctionNames.Count) { throw 'Standalone recovery identity functions are missing.' }
    foreach ($functionAst in $identityFunctions) { Invoke-Expression $functionAst.Extent.Text }

    $ServiceName = $serviceName
    $script:RecoveryExpectedServiceStartMode = 'Auto'
    $InstallDir = $installDir
    $StateDir = $stateDir
    $identityMetadata = [pscustomobject]@{
        service_name = $serviceName
        install_dir = $installDir
        state_dir = $stateDir
        service_account_name = $serviceAccountName
        service_account_sid = $serviceSid
    }
    $validIdentityConfig = [pscustomobject]@{
        Name = $serviceName
        StartName = $actualServiceStartName
        StartMode = 'Auto'
        PathName = '"' + $agentPath + '" --service --state="' + $stateDir + '"'
    }
    [void](Assert-AuthenticatedRecoveryServiceIdentity -Metadata $identityMetadata -ServiceConfig $validIdentityConfig)

    function Assert-RecoveryIdentityRejected {
        param([string]$Case, $Metadata, $Config)
        $rejected = $false
        try { [void](Assert-AuthenticatedRecoveryServiceIdentity -Metadata $Metadata -ServiceConfig $Config) } catch { $rejected = $true }
        if (-not $rejected) { throw "Standalone recovery accepted mismatched $Case." }

        $snapshotProbe = {
            param($ProbeMetadata, $ProbeConfig)
            $script:RecoveryProbeConfig = $ProbeConfig
            $script:RecoveryProbeServiceReads = 0
            $script:RecoveryProbeScmMutations = 0
            $script:RecoveryProbeFileMutations = 0
            function Get-CimInstance { return $script:RecoveryProbeConfig }
            function Get-Service {
                $script:RecoveryProbeServiceReads++
                return [pscustomobject]@{ Status = 'Running' }
            }
            function Stop-Service { $script:RecoveryProbeScmMutations++ }
            function Start-Service { $script:RecoveryProbeScmMutations++ }
            function Copy-Item { $script:RecoveryProbeFileMutations++ }
            function Move-Item { $script:RecoveryProbeFileMutations++ }
            function Remove-Item { $script:RecoveryProbeFileMutations++ }
            function Set-Acl { $script:RecoveryProbeFileMutations++ }
            function Write-TransactionJournal { $script:RecoveryProbeFileMutations++ }
            $snapshotRejected = $false
            try { [void](Get-AuthenticatedRecoveryServiceSnapshot -Metadata $ProbeMetadata) } catch { $snapshotRejected = $true }
            if (-not $snapshotRejected -or $script:RecoveryProbeServiceReads -ne 0 -or
                $script:RecoveryProbeScmMutations -ne 0 -or $script:RecoveryProbeFileMutations -ne 0) {
                throw "Mismatched $Case caused or passed SCM/file side effects during recovery admission."
            }
        }
        & $snapshotProbe $Metadata $Config
    }
    $bad = $validIdentityConfig.PSObject.Copy()
    $bad.StartName = "$env:COMPUTERNAME\other-service-account"
    Assert-RecoveryIdentityRejected -Case 'service account name' -Metadata $identityMetadata -Config $bad
    $bad = $validIdentityConfig.PSObject.Copy()
    $bad.PathName = '"' + (Join-Path $installDir 'untrusted-agent.exe') + '" --service --state="' + $stateDir + '"'
    Assert-RecoveryIdentityRejected -Case 'executable path' -Metadata $identityMetadata -Config $bad
    $bad = $validIdentityConfig.PSObject.Copy()
    $bad.PathName = '"' + $agentPath + '" --service --state="' + (Join-Path $installDir 'other-state') + '"'
    Assert-RecoveryIdentityRejected -Case 'state path' -Metadata $identityMetadata -Config $bad
    $bad = $validIdentityConfig.PSObject.Copy()
    $bad.StartMode = 'Manual'
    Assert-RecoveryIdentityRejected -Case 'start mode' -Metadata $identityMetadata -Config $bad
    $badMetadata = $identityMetadata.PSObject.Copy()
    $badMetadata.service_account_sid = 'S-1-5-21-111111111-222222222-333333333-4444'
    Assert-RecoveryIdentityRejected -Case 'service SID' -Metadata $badMetadata -Config $validIdentityConfig
    $badMetadata = $identityMetadata.PSObject.Copy()
    $badMetadata.service_name = 'DifferentService'
    Assert-RecoveryIdentityRejected -Case 'service name' -Metadata $badMetadata -Config $validIdentityConfig
    $builtInMetadata = $identityMetadata.PSObject.Copy()
    $builtInMetadata.service_account_name = 'NT AUTHORITY\SYSTEM'
    $builtInMetadata.service_account_sid = 'S-1-5-18'
    $builtInConfig = $validIdentityConfig.PSObject.Copy()
    $builtInConfig.StartName = 'NT AUTHORITY\SYSTEM'
    Assert-RecoveryIdentityRejected -Case 'built-in service identity' -Metadata $builtInMetadata -Config $builtInConfig

    $pendingRecoveryStart = $recoverySource.IndexOf('$pending = $state.pending_install', [StringComparison]::Ordinal)
    $initialIdentityIndex = $recoverySource.IndexOf('$initialServiceSnapshot = Get-AuthenticatedRecoveryServiceSnapshot -Metadata $metadata', $pendingRecoveryStart, [StringComparison]::Ordinal)
    $stopWrapperIndex = $recoverySource.IndexOf('Stop-AuthenticatedRecoveryService -Metadata $metadata', $initialIdentityIndex, [StringComparison]::Ordinal)
    $firstRecoveryFileMutation = [int]::MaxValue
    foreach ($mutation in @('Copy-Item ', 'Move-Item ', 'Remove-Item ', 'Write-TransactionJournal ')) {
        $mutationIndex = $recoverySource.IndexOf($mutation, $initialIdentityIndex, [StringComparison]::Ordinal)
        if ($mutationIndex -ge 0 -and $mutationIndex -lt $firstRecoveryFileMutation) { $firstRecoveryFileMutation = $mutationIndex }
    }
    if ($pendingRecoveryStart -lt 0 -or $initialIdentityIndex -lt 0 -or $stopWrapperIndex -lt 0 -or
        $initialIdentityIndex -ge $stopWrapperIndex -or $initialIdentityIndex -ge $firstRecoveryFileMutation) {
        throw 'Standalone recovery must reject a mismatched live service identity before SCM or protected-file side effects.'
    }
    if ($recoverySource.Contains('WeDecentRecoveryScmDatabaseLock') -or
        $recoverySource.Contains('Enter-RecoveryScmMutationLock') -or
        $recoverySource.Contains('UnlockServiceDatabase')) {
        throw 'Standalone recovery must not rely on the obsolete SCM database lock as an external configuration fence.'
    }
    $serviceRestartCall = $recoverySource.IndexOf('Start-AuthenticatedRecoveryService -Metadata $metadata', $initialIdentityIndex, [StringComparison]::Ordinal)
    if ($serviceRestartCall -lt 0 -or $initialIdentityIndex -ge $firstRecoveryFileMutation) {
        throw 'Standalone recovery must authenticate the service before protected rollback mutations and restart.'
    }
    foreach ($mutationFunction in @(
        @{ Name = 'Stop-AuthenticatedRecoveryService'; Mutation = 'Stop-Service -Name $ServiceName' },
        @{ Name = 'Start-AuthenticatedRecoveryService'; Mutation = 'Start-Service -Name $ServiceName' }
    )) {
        $functionStart = $recoverySource.IndexOf("function $($mutationFunction.Name)", [StringComparison]::Ordinal)
        $functionEnd = $recoverySource.IndexOf(([Environment]::NewLine + 'function '), $functionStart + 1, [StringComparison]::Ordinal)
        if ($functionEnd -lt 0) { $functionEnd = $recoverySource.Length }
        $functionBody = $recoverySource.Substring($functionStart, $functionEnd - $functionStart)
        $freshIdentityIndex = $functionBody.IndexOf('Get-AuthenticatedRecoveryServiceSnapshot -Metadata $Metadata', [StringComparison]::Ordinal)
        $scmMutationIndex = $functionBody.IndexOf($mutationFunction.Mutation, [StringComparison]::Ordinal)
        if ($freshIdentityIndex -lt 0 -or $scmMutationIndex -lt $freshIdentityIndex) {
            throw "Standalone recovery $($mutationFunction.Name) must revalidate the complete live identity immediately before mutation."
        }
    }
    $successful = New-TransactionFixture
    $metadataBefore = Get-TestHash $successful.metadataBackupPath
    $targetMetadata = Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
    $targetMetadata.version = $successful.targetVersion
    Write-TestJson -Path $metadataPath -Value $targetMetadata
    [IO.File]::WriteAllText("$metadataPath.$($successful.id).restore", 'interrupted restore temp')
    Invoke-TestRecovery -Fixture $successful | Out-Null
    if ((Get-Service -Name $serviceName -ErrorAction Stop).Status -ne 'Stopped') {
        throw 'Recovery did not preserve the originally stopped SCM service state.'
    }
    if ((Get-TestHash $metadataPath) -ne $metadataBefore) { throw 'Recovery did not restore exact prior installer metadata bytes.' }
    if ((Get-TestHash $successful.recoveryScriptPath) -ne $successful.recoveryScriptOriginalHash) {
        throw 'Interrupted recovery did not restore the exact previous privileged recovery script.'
    }
    if (Test-Path -LiteralPath $successful.recoveryScriptBackupPath) {
        throw 'Interrupted recovery did not clean its transaction-specific recovery-script backup after durable rollback.'
    }
    $recovered = Get-Content -LiteralPath $successful.journalPath -Raw | ConvertFrom-Json
    if ($recovered.phase -ne 'rolled-back') { throw 'Recovery did not persist the rolled-back phase.' }
    foreach ($entry in $successful.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $entry.original_sha256) {
            throw "Rollback failed to restore the original binary: $($entry.name)"
        }
    }

    # Repeating the same recovery transaction must remain safe and idempotent.
    Invoke-TestRecovery -Fixture $successful | Out-Null
    if (Test-Path -LiteralPath $successful.recoveryScriptBackupPath) {
        throw 'Repeated recovery recreated a previously cleaned recovery-script backup.'
    }
    $replayed = Get-Content -LiteralPath $successful.journalPath -Raw | ConvertFrom-Json
    if ($replayed.phase -ne 'rolled-back') { throw 'Repeated recovery changed the completed rollback phase.' }
    foreach ($entry in $successful.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $entry.original_sha256) {
            throw "Repeated recovery changed the restored original binary: $($entry.name)"
        }
    }
    $metadataOriginalBytes = [IO.File]::ReadAllBytes($metadataPath)

    # Simulate recovery interrupted after the original recovery-script state was journaled but before backup deletion.
    $interruptedCleanup = New-TransactionFixture
    $interruptedJournal = Get-Content -LiteralPath $interruptedCleanup.journalPath -Raw | ConvertFrom-Json
    [IO.File]::Copy($interruptedCleanup.recoveryScriptBackupPath, $interruptedCleanup.recoveryScriptPath, $true)
    Set-TestTrustedAcl -Path $interruptedCleanup.recoveryScriptPath
    $interruptedJournal.recovery_script_state = 'original'
    $interruptedJournal.recovery_script_sha256 = $interruptedJournal.recovery_script_original_sha256
    Write-TestJson -Path $interruptedCleanup.journalPath -Value $interruptedJournal
    Invoke-TestRecovery -Fixture $interruptedCleanup | Out-Null
    if (Test-Path -LiteralPath $interruptedCleanup.recoveryScriptBackupPath) {
        throw 'Interrupted recovery did not finish cleanup after the original recovery-script state was already durable.'
    }
    Invoke-TestRecovery -Fixture $interruptedCleanup | Out-Null
    if (Test-Path -LiteralPath $interruptedCleanup.recoveryScriptBackupPath) {
        throw 'Repeated interrupted recovery recreated a cleaned recovery-script backup.'
    }

    # A process death during recovery-script backup copy leaves only a staging file; recovery must retain the intact original.
    $interruptedRecoveryBackup = New-TransactionFixture
    $interruptedJournal = Get-Content -LiteralPath $interruptedRecoveryBackup.journalPath -Raw | ConvertFrom-Json
    [IO.File]::Copy($interruptedRecoveryBackup.recoveryScriptBackupPath, $interruptedRecoveryBackup.recoveryScriptPath, $true)
    Set-TestTrustedAcl -Path $interruptedRecoveryBackup.recoveryScriptPath
    Remove-Item -LiteralPath $interruptedRecoveryBackup.recoveryScriptBackupPath -Force
    $interruptedStaging = "$($interruptedRecoveryBackup.recoveryScriptBackupPath).staging"
    [IO.File]::WriteAllText($interruptedStaging, 'partial recovery backup bytes')
    Set-TestTrustedAcl -Path $interruptedStaging
    $interruptedJournal.recovery_script_state = 'original'
    $interruptedJournal.recovery_script_sha256 = $interruptedJournal.recovery_script_original_sha256
    Write-TestJson -Path $interruptedRecoveryBackup.journalPath -Value $interruptedJournal
    Invoke-TestRecovery -Fixture $interruptedRecoveryBackup | Out-Null
    if (Test-Path -LiteralPath $interruptedStaging) {
        throw 'Recovery did not remove the incomplete recovery-script staging file after authenticating the intact original.'
    }
    if ((Get-TestHash $interruptedRecoveryBackup.recoveryScriptPath) -ne $interruptedRecoveryBackup.recoveryScriptOriginalHash) {
        throw 'Recovery changed the intact original recovery script while cleaning an interrupted backup staging file.'
    }

    $corruptRecoveryScript = New-TransactionFixture
    $beforeCorruptRecovery = @{}
    foreach ($entry in $corruptRecoveryScript.journal.entries) { $beforeCorruptRecovery[$entry.name] = Get-TestHash $entry.destination }
    [IO.File]::WriteAllText($corruptRecoveryScript.recoveryScriptBackupPath, 'corrupt recovery-script backup')
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $corruptRecoveryScript | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted a corrupted privileged recovery-script backup.' }
    foreach ($entry in $corruptRecoveryScript.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $beforeCorruptRecovery[$entry.name]) {
            throw 'Corrupted recovery-script backup rejection mutated an installed binary.'
        }
    }

    $corruptMetadata = New-TransactionFixture
    $beforeCorruptMetadata = @{}
    foreach ($entry in $corruptMetadata.journal.entries) { $beforeCorruptMetadata[$entry.name] = Get-TestHash $entry.destination }
    [IO.File]::WriteAllText($corruptMetadata.metadataBackupPath, 'corrupt metadata snapshot')
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $corruptMetadata | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted a corrupted metadata snapshot.' }
    foreach ($entry in $corruptMetadata.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $beforeCorruptMetadata[$entry.name]) { throw 'Corrupt metadata rejection mutated a binary.' }
    }

    $missingMetadata = New-TransactionFixture
    Remove-Item -LiteralPath $missingMetadata.metadataBackupPath -Force
    [IO.File]::WriteAllText($metadataPath, 'incomplete current metadata')
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $missingMetadata | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted missing snapshot plus corrupt current metadata.' }
    [IO.File]::WriteAllBytes($metadataPath, $metadataOriginalBytes)
    Set-TestTrustedAcl -Path $metadataPath

    $inconsistentMetadata = New-TransactionFixture
    $inconsistentJournal = Get-Content -LiteralPath $inconsistentMetadata.journalPath -Raw | ConvertFrom-Json
    $inconsistentJournal.metadata_path = (Join-Path $root 'forged-installer.json')
    Write-TestJson -Path $inconsistentMetadata.journalPath -Value $inconsistentJournal
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $inconsistentMetadata | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted an inconsistent metadata journal path.' }

    $missingScm = New-TransactionFixture
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 1
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $missingScm | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted a missing SCM service.' }
    New-Service -Name $serviceName -BinaryPathName $serviceImage -Credential $serviceCredential -StartupType Automatic -ErrorAction Stop | Out-Null

    $mismatchedScm = New-TransactionFixture
    & sc.exe config $serviceName binPath= 'C:\Windows\System32\svchost.exe -k netsvcs' | Out-Null
    $beforeMismatch = Get-RecoverySideEffectSnapshot -Fixture $mismatchedScm
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $mismatchedScm | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted an SCM service with a mismatched image path.' }
    Assert-RecoveryNoSideEffects -Fixture $mismatchedScm -Before $beforeMismatch -Case 'SCM executable path mismatch'
    & sc.exe config $serviceName binPath= $serviceImage | Out-Null

    $mismatchedStatePath = New-TransactionFixture
    $wrongStateImage = '"' + $agentPath + '" --service --state="' + (Join-Path $stateDir 'untrusted-state') + '"'
    & sc.exe config $serviceName binPath= $wrongStateImage | Out-Null
    $beforeStateMismatch = Get-RecoverySideEffectSnapshot -Fixture $mismatchedStatePath
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $mismatchedStatePath | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted an SCM service with a mismatched state path.' }
    Assert-RecoveryNoSideEffects -Fixture $mismatchedStatePath -Before $beforeStateMismatch -Case 'SCM state path mismatch'
    & sc.exe config $serviceName binPath= $serviceImage | Out-Null

    $mismatchedStartMode = New-TransactionFixture
    & sc.exe config $serviceName start= disabled | Out-Null
    $beforeStartModeMismatch = Get-RecoverySideEffectSnapshot -Fixture $mismatchedStartMode
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $mismatchedStartMode | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted an unsupported disabled SCM start mode.' }
    Assert-RecoveryNoSideEffects -Fixture $mismatchedStartMode -Before $beforeStartModeMismatch -Case 'unsupported SCM start mode'
    & sc.exe config $serviceName start= auto | Out-Null

    $manualStartMode = New-TransactionFixture
    & sc.exe config $serviceName start= demand | Out-Null
    Invoke-TestRecovery -Fixture $manualStartMode | Out-Null
    $manualServiceConfig = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ([string]$manualServiceConfig.StartMode -cne 'Manual' -or (Get-Service -Name $serviceName).Status -ne 'Stopped') {
        throw 'Recovery did not preserve an authenticated manual SCM start mode and stopped service state.'
    }
    & sc.exe config $serviceName start= auto | Out-Null

    $localSystemSubstitution = New-TransactionFixture
    & sc.exe config $serviceName obj= LocalSystem | Out-Null
    $beforeLocalSystem = Get-RecoverySideEffectSnapshot -Fixture $localSystemSubstitution
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $localSystemSubstitution | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted LocalSystem in place of the protected service account.' }
    Assert-RecoveryNoSideEffects -Fixture $localSystemSubstitution -Before $beforeLocalSystem -Case 'built-in service identity mismatch'
    & sc.exe config $serviceName obj= "$env:COMPUTERNAME\$serviceAccountName" password= $servicePasswordPlain | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore the isolated service account after LocalSystem mismatch test.' }

    $syntheticMetadataMismatch = New-TransactionFixture
    $mismatchMetadata = Get-Content -LiteralPath $syntheticMetadataMismatch.metadataBackupPath -Raw | ConvertFrom-Json
    $mismatchMetadata.service_account_sid = 'S-1-5-21-100-200-300-1001'
    Write-TestJson -Path $syntheticMetadataMismatch.metadataBackupPath -Value $mismatchMetadata
    $mismatchJournal = Get-Content -LiteralPath $syntheticMetadataMismatch.journalPath -Raw | ConvertFrom-Json
    $mismatchJournal.metadata_original_sha256 = Get-TestHash $syntheticMetadataMismatch.metadataBackupPath
    Write-TestJson -Path $syntheticMetadataMismatch.journalPath -Value $mismatchJournal
    $beforeSyntheticMismatch = @{}
    foreach ($entry in $syntheticMetadataMismatch.journal.entries) { $beforeSyntheticMismatch[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $syntheticMetadataMismatch | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted a mismatched synthetic protected metadata SID.' }
    if ((Get-Service -Name $serviceName).Status -ne 'Stopped') { throw 'Metadata SID mismatch changed the stopped service state.' }
    foreach ($entry in $syntheticMetadataMismatch.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $beforeSyntheticMismatch[$entry.name]) { throw 'Metadata SID mismatch mutated a previous binary.' }
    }

    $malformedMetadata = New-TransactionFixture
    $malformedMetadataObject = Get-Content -LiteralPath $malformedMetadata.metadataBackupPath -Raw | ConvertFrom-Json
    $malformedMetadataObject.service_account_sid = 'not-a-sid'
    Write-TestJson -Path $malformedMetadata.metadataBackupPath -Value $malformedMetadataObject
    $malformedMetadataJournal = Get-Content -LiteralPath $malformedMetadata.journalPath -Raw | ConvertFrom-Json
    $malformedMetadataJournal.metadata_original_sha256 = Get-TestHash $malformedMetadata.metadataBackupPath
    Write-TestJson -Path $malformedMetadata.journalPath -Value $malformedMetadataJournal
    $beforeMalformedMetadata = @{}
    foreach ($entry in $malformedMetadata.journal.entries) { $beforeMalformedMetadata[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $malformedMetadata | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery accepted a malformed protected service account SID.' }
    if ((Get-Service -Name $serviceName).Status -ne 'Stopped') { throw 'Malformed metadata SID changed the stopped service state.' }
    foreach ($entry in $malformedMetadata.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $beforeMalformedMetadata[$entry.name]) { throw 'Malformed metadata SID mutated a previous binary.' }
    }

    $restartFailure = New-TransactionFixture -ServiceWasRunning $true
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $restartFailure | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Updater recovery reported success when SCM could not restart the previous service.' }
    if ((Get-Service -Name $serviceName).Status -ne 'Stopped') { throw 'Failed SCM restart did not leave the service stopped.' }
    $restartJournal = Get-Content -LiteralPath $restartFailure.journalPath -Raw | ConvertFrom-Json
    if ($restartJournal.phase -ne 'rolled-back') { throw 'Rollback journal was not persisted before failed service restart.' }
    foreach ($entry in $restartFailure.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $entry.original_sha256) { throw "Restart failure lost previous binary $($entry.name)." }
    }

    $partialStage = New-TransactionFixture
    $partialJournal = Get-Content -LiteralPath $partialStage.journalPath -Raw | ConvertFrom-Json
    $partialJournal.phase = 'backups-verified'
    for ($i = 0; $i -lt $partialJournal.entries.Count; $i++) {
        $entry = $partialJournal.entries[$i]
        [IO.File]::WriteAllBytes([string]$entry.destination, [Text.Encoding]::UTF8.GetBytes("original:$($entry.name)"))
        if ($i -lt 2) {
            $entry.state = 'backup-verified'
        } else {
            $entry.state = 'planned'
            Remove-Item -LiteralPath $entry.backup_path -Force
        }
    }
    Write-TestJson -Path $partialStage.journalPath -Value $partialJournal
    Invoke-TestRecovery -Fixture $partialStage | Out-Null
    $partialRecovered = Get-Content -LiteralPath $partialStage.journalPath -Raw | ConvertFrom-Json
    if ($partialRecovered.phase -ne 'rolled-back') { throw 'Partial staging recovery did not persist the rolled-back phase.' }
    for ($i = 0; $i -lt $partialRecovered.entries.Count; $i++) {
        $entry = $partialRecovered.entries[$i]
        if ((Get-TestHash $entry.destination) -ne $entry.original_sha256) {
            throw "Partial staging recovery changed the original binary: $($entry.name)"
        }
        if ($i -lt 2) {
            if (-not (Test-Path -LiteralPath $entry.backup_path -PathType Leaf) -or
                (Get-TestHash $entry.backup_path) -ne $entry.original_sha256) {
                throw "Partial staging recovery lost a verified backup: $($entry.name)"
            }
        } elseif (Test-Path -LiteralPath $entry.backup_path) {
            throw "Partial staging fixture unexpectedly retained an uncreated backup: $($entry.name)"
        }
    }

    $corrupted = New-TransactionFixture
    $badBackup = [string]$corrupted.journal.entries[3].backup_path
    [IO.File]::WriteAllText($badBackup, 'corrupted backup')
    $before = @{}
    foreach ($entry in $corrupted.journal.entries) { $before[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $corrupted | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery accepted a corrupted backup.' }
    foreach ($entry in $corrupted.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $before[$entry.name]) {
            throw "Corrupted-backup preflight mutated a binary before failing: $($entry.name)"
        }
    }

    $missing = New-TransactionFixture
    Remove-Item -LiteralPath $missing.journal.entries[2].backup_path -Force
    $before = @{}
    foreach ($entry in $missing.journal.entries) { $before[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $missing | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery accepted a missing backup when the destination had changed.' }
    foreach ($entry in $missing.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $before[$entry.name]) {
            throw "Missing-backup preflight mutated a binary before failing: $($entry.name)"
        }
    }

    $rollbackFailure = New-TransactionFixture
    $blockedDestination = [string]$rollbackFailure.journal.entries[4].destination
    Remove-Item -LiteralPath $blockedDestination -Force
    New-Item -ItemType Directory -Path $blockedDestination | Out-Null
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $rollbackFailure | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery unexpectedly succeeded with a non-file destination blocking rollback.' }
    $failedJournal = Get-Content -LiteralPath $rollbackFailure.journalPath -Raw | ConvertFrom-Json
    if ($failedJournal.phase -ne 'replacing') { throw 'Failed rollback incorrectly advanced its durable journal phase.' }
    $failedState = Get-Content -LiteralPath $rollbackFailure.statePath -Raw | ConvertFrom-Json
    if ($null -eq $failedState.pending_install -or $failedState.stable_sequence -ne 41) {
        throw 'Failed rollback cleared pending authorization or advanced the stable sequence.'
    }
    foreach ($entry in $rollbackFailure.journal.entries) {
        if (-not (Test-Path -LiteralPath $entry.backup_path -PathType Leaf) -or
            (Get-TestHash $entry.backup_path) -ne $entry.original_sha256) {
            throw "Failed rollback did not retain the verified original backup: $($entry.name)"
        }
    }
    Remove-Item -LiteralPath $blockedDestination -Recurse -Force
    Invoke-TestRecovery -Fixture $rollbackFailure | Out-Null
    foreach ($entry in $rollbackFailure.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $entry.original_sha256) {
            throw "Recovery retry did not restore the original binary: $($entry.name)"
        }
    }

    $mismatched = New-TransactionFixture
    $forgedJournal = Get-Content -LiteralPath $mismatched.journalPath -Raw | ConvertFrom-Json
    $forgedJournal.package_sha256 = 'd' * 64
    Write-TestJson -Path $mismatched.journalPath -Value $forgedJournal
    $before = @{}
    foreach ($entry in $mismatched.journal.entries) { $before[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $mismatched | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery accepted a journal bound to a different package digest.' }
    foreach ($entry in $mismatched.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $before[$entry.name]) {
            throw "Mismatched-journal rejection mutated a protected binary: $($entry.name)"
        }
    }

    $replaced = New-TransactionFixture
    $replacedBackup = [string]$replaced.journal.entries[1].backup_path
    Remove-Item -LiteralPath $replacedBackup -Force
    [IO.File]::WriteAllText($replacedBackup, 'replacement backup from another transaction')
    $before = @{}
    foreach ($entry in $replaced.journal.entries) { $before[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $replaced | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery accepted a replaced transaction backup.' }
    foreach ($entry in $replaced.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $before[$entry.name]) {
            throw "Replaced-backup rejection mutated an installed binary: $($entry.name)"
        }
    }

    $wrongAssociation = New-TransactionFixture
    $forgedAssociation = Get-Content -LiteralPath $wrongAssociation.journalPath -Raw | ConvertFrom-Json
    $forgedAssociation.entries[0].backup_path = [string]$forgedAssociation.entries[1].backup_path
    Write-TestJson -Path $wrongAssociation.journalPath -Value $forgedAssociation
    $before = @{}
    foreach ($entry in $wrongAssociation.journal.entries) { $before[$entry.name] = Get-TestHash $entry.destination }
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $wrongAssociation | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery accepted a backup associated with a different binary.' }
    foreach ($entry in $wrongAssociation.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $before[$entry.name]) {
            throw "Mismatched-backup association rejection mutated an installed binary: $($entry.name)"
        }
    }

    $committed = New-TransactionFixture -Committed $true
    # Simulate cleanup being interrupted after deleting only part of the backups.
    Remove-Item -LiteralPath $committed.journal.entries[0].backup_path -Force
    Remove-Item -LiteralPath $committed.journal.entries[2].backup_path -Force
    Invoke-TestRecovery -Fixture $committed | Out-Null
    $committedJournal = Get-Content -LiteralPath $committed.journalPath -Raw | ConvertFrom-Json
    if ($committedJournal.phase -ne 'committed') { throw 'Recovery did not recognize a committed sequence.' }
    foreach ($entry in $committed.journal.entries) {
        if ((Get-TestHash $entry.destination) -ne $entry.replacement_sha256) {
            throw "Committed recovery replaced a target binary: $($entry.name)"
        }
        if (Test-Path -LiteralPath $entry.backup_path) {
            throw "Committed backup cleanup left a stale backup: $($entry.name)"
        }
    }
    # Repeated recovery after complete cleanup must remain idempotent.
    Invoke-TestRecovery -Fixture $committed | Out-Null
    $replayedCommitted = Get-Content -LiteralPath $committed.journalPath -Raw | ConvertFrom-Json
    if ($replayedCommitted.phase -ne 'committed') { throw 'Repeated committed recovery changed the committed phase.' }

    $tamperedCommitted = New-TransactionFixture -Committed $true
    [IO.File]::WriteAllText([string]$tamperedCommitted.journal.entries[0].destination, 'tampered target')
    $rejected = $false
    try { Invoke-TestRecovery -Fixture $tamperedCommitted | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Committed recovery accepted a changed installed binary.' }
    foreach ($entry in $tamperedCommitted.journal.entries) {
        if (-not (Test-Path -LiteralPath $entry.backup_path -PathType Leaf) -or
            (Get-TestHash $entry.backup_path) -ne $entry.original_sha256) {
            throw "Unverified committed target caused premature backup cleanup: $($entry.name)"
        }
    }

    # Exercise the dedicated post-commit finalizer in an isolated ProgramData/install root.
    $finalizeProgramData = Join-Path $root 'finalizer-programdata'
    $finalizeWeDecent = Join-Path $finalizeProgramData 'WeDecent'
    $finalizeJournalRoot = Join-Path $finalizeWeDecent 'install-transactions'
    $finalizeInstallDir = Join-Path $env:ProgramFiles ('WeDecent-C334-Finalizer-' + [Guid]::NewGuid().ToString('N'))
    $finalizeStateDir = Join-Path $finalizeInstallDir 'data\agent'
    New-Item -ItemType Directory -Force -Path $finalizeJournalRoot, $finalizeInstallDir, (Join-Path $finalizeInstallDir 'data'), $finalizeStateDir | Out-Null
    Set-TestTrustedAcl -Path $finalizeProgramData
    Set-TestTrustedAcl -Path $finalizeWeDecent
    Set-TestTrustedAcl -Path $finalizeJournalRoot
    Set-TestTrustedAcl -Path $finalizeInstallDir
    Set-TestTrustedAcl -Path (Join-Path $finalizeInstallDir 'data')
    Set-TestTrustedAcl -Path $finalizeStateDir

    $finalizeTransactionId = [Guid]::NewGuid().ToString('N')
    $finalizeEntries = @()
    foreach ($name in $binaryNames) {
        $destination = Join-Path $finalizeInstallDir $name
        $backup = "$destination.$finalizeTransactionId.bak"
        [IO.File]::WriteAllBytes($destination, [Text.Encoding]::UTF8.GetBytes("target:$name"))
        [IO.File]::WriteAllBytes($backup, [Text.Encoding]::UTF8.GetBytes("original:$name"))
        $finalizeEntries += [ordered]@{
            name = $name
            destination = $destination
            had_original = $true
            original_sha256 = Get-TestHash $backup
            replacement_sha256 = Get-TestHash $destination
            backup_path = $backup
            state = 'replaced'
        }
    }
    $finalizeJournalPath = Join-Path $finalizeJournalRoot ($finalizeTransactionId + '.json')
    $finalizeJournal = [ordered]@{
        schema = 1
        transaction_id = $finalizeTransactionId
        package_sha256 = 'b' * 64
        manifest_sha256 = 'a' * 64
        previous_version = 'v0.3.9'
        sequence = [UInt64]42
        service_was_running = $false
        version = 'v0.4.0'
        phase = 'installed-awaiting-sequence-commit'
        entries = $finalizeEntries
        updated_at = [DateTime]::UtcNow.ToString('o')
    }
    $finalizeRecoveryScriptPath = Join-Path $finalizeInstallDir 'Recover-WeDecentInstall.ps1'
    $finalizeRecoveryBackup = "$finalizeRecoveryScriptPath.$finalizeTransactionId.previous"
    [IO.File]::WriteAllText($finalizeRecoveryScriptPath, 'current published recovery script')
    [IO.File]::WriteAllText($finalizeRecoveryBackup, 'prior recovery script')
    Set-TestTrustedAcl -Path $finalizeRecoveryScriptPath
    Set-TestTrustedAcl -Path $finalizeRecoveryBackup
    $finalizeJournal.recovery_script_path = $finalizeRecoveryScriptPath
    $finalizeJournal.recovery_script_backup_path = $finalizeRecoveryBackup
    $finalizeJournal.recovery_script_had_original = $true
    $finalizeJournal.recovery_script_original_sha256 = Get-TestHash $finalizeRecoveryBackup
    $finalizeJournal.recovery_script_sha256 = Get-TestHash $finalizeRecoveryScriptPath
    $finalizeJournal.recovery_script_state = 'published'
    Write-TestJson -Path $finalizeJournalPath -Value $finalizeJournal
    $finalizeMetadataPath = Join-Path $finalizeWeDecent 'installer.json'
    Write-TestJson -Path $finalizeMetadataPath -Value ([ordered]@{
        schema = 1
        product = 'WeDecent'
        service_name = $serviceName
        service_account_name = $serviceAccountName
        service_account_sid = $serviceSid
        install_dir = $finalizeInstallDir
        state_dir = $finalizeStateDir
    })
    $finalizeMetadataBackup = "$finalizeMetadataPath.$finalizeTransactionId.metadata.bak"
    Copy-Item -LiteralPath $finalizeMetadataPath -Destination $finalizeMetadataBackup
    Set-TestTrustedAcl -Path $finalizeMetadataBackup
    $finalizeJournal.metadata_original_sha256 = Get-TestHash $finalizeMetadataBackup
    $finalizeJournal.metadata_path = $finalizeMetadataPath
    $finalizeJournal.metadata_had_original = $true
    $finalizeJournal.metadata_backup_path = $finalizeMetadataBackup
    Write-TestJson -Path $finalizeJournalPath -Value $finalizeJournal

    # A superseded committed journal may retain only its metadata snapshot after binary cleanup.
    $olderTransactionId = [Guid]::NewGuid().ToString('N')
    $olderEntries = @()
    foreach ($entry in $finalizeEntries) {
        $olderEntries += [ordered]@{
            name = $entry.name
            destination = $entry.destination
            had_original = $true
            original_sha256 = $entry.original_sha256
            replacement_sha256 = $entry.replacement_sha256
            backup_path = "$($entry.destination).$olderTransactionId.bak"
            state = 'replaced'
        }
    }
    $olderMetadataBackup = "$finalizeMetadataPath.$olderTransactionId.metadata.bak"
    Copy-Item -LiteralPath $finalizeMetadataPath -Destination $olderMetadataBackup
    Set-TestTrustedAcl -Path $olderMetadataBackup
    $olderJournal = [ordered]@{
        schema = 1
        transaction_id = $olderTransactionId
        package_sha256 = 'd' * 64
        manifest_sha256 = 'e' * 64
        previous_version = 'v0.3.8'
        sequence = [UInt64]41
        service_was_running = $false
        version = 'v0.3.9'
        phase = 'committed'
        entries = $olderEntries
        metadata_path = $finalizeMetadataPath
        metadata_had_original = $true
        metadata_original_sha256 = Get-TestHash $olderMetadataBackup
        metadata_backup_path = $olderMetadataBackup
        updated_at = [DateTime]::UtcNow.ToString('o')
    }
    $olderRecoveryBackup = "$finalizeRecoveryScriptPath.$olderTransactionId.previous"
    [IO.File]::WriteAllText($olderRecoveryBackup, 'older prior recovery script')
    Set-TestTrustedAcl -Path $olderRecoveryBackup
    $olderJournal.recovery_script_path = $finalizeRecoveryScriptPath
    $olderJournal.recovery_script_backup_path = $olderRecoveryBackup
    $olderJournal.recovery_script_had_original = $true
    $olderJournal.recovery_script_original_sha256 = Get-TestHash $olderRecoveryBackup
    $olderJournal.recovery_script_sha256 = Get-TestHash $olderRecoveryBackup
    $olderJournal.recovery_script_state = 'published'
    $olderJournalPath = Join-Path $finalizeJournalRoot ($olderTransactionId + '.json')
    Write-TestJson -Path $olderJournalPath -Value $olderJournal

    # A completed rollback is unrelated to this committed transaction; its binary backups must survive cleanup.
    $rolledBackTransactionId = [Guid]::NewGuid().ToString('N')
    $rolledBackEntries = @()
    $rolledBackBackupHashes = @{}
    foreach ($entry in $finalizeEntries) {
        $unrelatedBackup = "$($entry.destination).$rolledBackTransactionId.bak"
        [IO.File]::WriteAllBytes($unrelatedBackup, [Text.Encoding]::UTF8.GetBytes("unrelated:$($entry.name)"))
        Set-TestTrustedAcl -Path $unrelatedBackup
        $rolledBackBackupHashes[$entry.name] = Get-TestHash $unrelatedBackup
        $rolledBackEntries += [ordered]@{
            name = $entry.name
            destination = $entry.destination
            had_original = $true
            original_sha256 = $rolledBackBackupHashes[$entry.name]
            replacement_sha256 = $entry.replacement_sha256
            backup_path = $unrelatedBackup
            state = 'replaced'
        }
    }
    $rolledBackMetadataBackup = "$finalizeMetadataPath.$rolledBackTransactionId.metadata.bak"
    Copy-Item -LiteralPath $finalizeMetadataPath -Destination $rolledBackMetadataBackup
    Set-TestTrustedAcl -Path $rolledBackMetadataBackup
    $rolledBackJournal = [ordered]@{
        schema = 1
        transaction_id = $rolledBackTransactionId
        package_sha256 = 'f' * 64
        manifest_sha256 = '9' * 64
        previous_version = 'v0.3.7'
        sequence = [UInt64]40
        service_was_running = $false
        version = 'v0.3.8'
        phase = 'rolled-back'
        entries = $rolledBackEntries
        metadata_path = $finalizeMetadataPath
        metadata_had_original = $true
        metadata_original_sha256 = Get-TestHash $rolledBackMetadataBackup
        metadata_backup_path = $rolledBackMetadataBackup
        updated_at = [DateTime]::UtcNow.ToString('o')
    }
    $rolledBackJournalPath = Join-Path $finalizeJournalRoot ($rolledBackTransactionId + '.json')
    Write-TestJson -Path $rolledBackJournalPath -Value $rolledBackJournal
    $finalizeStatePath = Join-Path $finalizeStateDir 'update-state.json'
    Write-TestJson -Path $finalizeStatePath -Value ([ordered]@{
        version = 3
        stable_sequence = [UInt64]42
        keyset_epoch = 1
        keyset_digest = ('c' * 64)
        installed_version = 'v0.4.0'
        pending_install = $null
    }) -ExtraSids @($serviceSid)

    $env:ProgramData = $finalizeProgramData
    & $recoveryScript -FinalizeCommitted -InstallDir $finalizeInstallDir -StateDir $finalizeStateDir -ServiceName $serviceName -ExpectedStableSequence 42 -ExpectedInstalledVersion 'v0.4.0' | Out-Null
    $finalizedJournal = Get-Content -LiteralPath $finalizeJournalPath -Raw | ConvertFrom-Json
    if ($finalizedJournal.phase -ne 'committed') { throw 'Post-commit finalizer did not durably mark the journal committed.' }
    if (Test-Path -LiteralPath $finalizeMetadataBackup) { throw 'Post-commit finalizer did not remove the verified metadata snapshot.' }
    $olderFinalizedJournal = Get-Content -LiteralPath $olderJournalPath -Raw | ConvertFrom-Json
    if ($olderFinalizedJournal.phase -ne 'committed' -or (Test-Path -LiteralPath $olderMetadataBackup)) {
        throw 'Multi-journal finalizer did not preserve the older committed journal and clean its associated metadata snapshot.'
    }
    if (Test-Path -LiteralPath $rolledBackMetadataBackup) { throw 'Rolled-back journal metadata snapshot was not cleaned.' }
    if (Test-Path -LiteralPath $finalizeRecoveryBackup) { throw 'Current committed recovery-script backup was not cleaned.' }
    if (Test-Path -LiteralPath $olderRecoveryBackup) { throw 'Superseded committed recovery-script backup was not cleaned.' }
    foreach ($entry in $rolledBackEntries) {
        if (-not (Test-Path -LiteralPath $entry.backup_path -PathType Leaf) -or
            (Get-TestHash $entry.backup_path) -ne $rolledBackBackupHashes[$entry.name]) {
            throw "Finalizer deleted or changed an unrelated rolled-back transaction backup: $($entry.name)"
        }
    }
    foreach ($entry in $finalizeEntries) {
        if (Test-Path -LiteralPath $entry.backup_path) {
            throw "Post-commit finalizer did not remove a verified backup: $($entry.name)"
        }
    }

    # Recreate only the superseded metadata snapshot to simulate interruption after binary cleanup.
    Copy-Item -LiteralPath $finalizeMetadataPath -Destination $olderMetadataBackup
    Set-TestTrustedAcl -Path $olderMetadataBackup
    [IO.File]::WriteAllText($finalizeRecoveryBackup, 'prior recovery script')
    [IO.File]::WriteAllText($olderRecoveryBackup, 'older prior recovery script')
    Set-TestTrustedAcl -Path $finalizeRecoveryBackup
    Set-TestTrustedAcl -Path $olderRecoveryBackup
    & $recoveryScript -FinalizeCommitted -InstallDir $finalizeInstallDir -StateDir $finalizeStateDir -ServiceName $serviceName -ExpectedStableSequence 42 -ExpectedInstalledVersion 'v0.4.0' | Out-Null
    if (Test-Path -LiteralPath $olderMetadataBackup) { throw 'Interrupted superseded metadata cleanup was not resumed.' }
    if (Test-Path -LiteralPath $finalizeRecoveryBackup) { throw 'Interrupted current recovery-script backup cleanup was not resumed.' }
    if (Test-Path -LiteralPath $olderRecoveryBackup) { throw 'Interrupted superseded recovery-script backup cleanup was not resumed.' }

    # A second pass simulates process termination after only some backups were deleted.
    foreach ($entry in $finalizeEntries) {
        [IO.File]::WriteAllBytes([string]$entry.backup_path, [Text.Encoding]::UTF8.GetBytes("original:$($entry.name)"))
    }
    Remove-Item -LiteralPath $finalizeEntries[0].backup_path -Force
    Remove-Item -LiteralPath $finalizeEntries[3].backup_path -Force
    & $recoveryScript -FinalizeCommitted -InstallDir $finalizeInstallDir -StateDir $finalizeStateDir -ServiceName $serviceName -ExpectedStableSequence 42 -ExpectedInstalledVersion 'v0.4.0' | Out-Null
    foreach ($entry in $finalizeEntries) {
        if (Test-Path -LiteralPath $entry.backup_path) {
            throw "Interrupted post-commit cleanup was not resumed: $($entry.name)"
        }
    }

    # A corrupted transaction-specific recovery-script backup must fail closed and remain for diagnosis.
    [IO.File]::WriteAllText($finalizeRecoveryBackup, 'corrupted prior recovery script')
    Set-TestTrustedAcl -Path $finalizeRecoveryBackup
    $rejectedRecoveryBackup = $false
    try {
        & $recoveryScript -FinalizeCommitted -InstallDir $finalizeInstallDir -StateDir $finalizeStateDir -ServiceName $serviceName -ExpectedStableSequence 42 -ExpectedInstalledVersion 'v0.4.0' | Out-Null
    } catch { $rejectedRecoveryBackup = $true }
    if (-not $rejectedRecoveryBackup -or -not (Test-Path -LiteralPath $finalizeRecoveryBackup)) {
        throw 'Committed cleanup did not fail closed and retain a corrupted recovery-script backup.'
    }
    Remove-Item -LiteralPath $finalizeRecoveryBackup -Force

    # Changed target bytes must prevent every remaining backup from being deleted.
    foreach ($entry in $finalizeEntries) {
        [IO.File]::WriteAllBytes([string]$entry.backup_path, [Text.Encoding]::UTF8.GetBytes("original:$($entry.name)"))
    }
    [IO.File]::WriteAllText([string]$finalizeEntries[2].destination, 'tampered committed target')
    [IO.File]::WriteAllText($finalizeRecoveryScriptPath, 'tampered committed recovery script')
    [IO.File]::WriteAllText($finalizeRecoveryBackup, 'prior recovery script')
    Set-TestTrustedAcl -Path $finalizeRecoveryBackup
    $rejected = $false
    try {
        & $recoveryScript -FinalizeCommitted -InstallDir $finalizeInstallDir -StateDir $finalizeStateDir -ServiceName $serviceName -ExpectedStableSequence 42 -ExpectedInstalledVersion 'v0.4.0' | Out-Null
    } catch { $rejected = $true }
    if (-not $rejected) { throw 'Post-commit finalizer accepted a changed target binary.' }
    foreach ($entry in $finalizeEntries) {
        if (-not (Test-Path -LiteralPath $entry.backup_path -PathType Leaf)) {
            throw "Changed target caused premature backup deletion: $($entry.name)"
        }
    }
    if (-not (Test-Path -LiteralPath $finalizeRecoveryBackup -PathType Leaf)) {
        throw 'Changed recovery-script target caused premature transaction backup deletion.'
    }

    # Execute the installer's metadata transaction helpers against an isolated ACL-protected fixture.
    $helperProgramData = Join-Path $root 'metadata-helper-programdata'
    $helperWeDecent = Join-Path $helperProgramData 'WeDecent'
    New-Item -ItemType Directory -Force -Path $helperWeDecent | Out-Null
    $helperMetadataPath = Join-Path $helperWeDecent 'installer.json'
    $helperTransactionId = [Guid]::NewGuid().ToString('N')
    $helperBackupPath = "$helperMetadataPath.$helperTransactionId.metadata.bak"
    $helperOriginalMetadata = [ordered]@{
        schema = 1
        product = 'WeDecent'
        version = 'v0.3.9'
        service_name = $serviceName
        service_account_sid = $serviceSid
        install_dir = $installDir
        state_dir = $stateDir
    }
    Write-TestJson -Path $helperMetadataPath -Value $helperOriginalMetadata
    Set-TestTrustedAcl -Path $helperMetadataPath
    $helperOriginalHash = Get-TestHash $helperMetadataPath
    Copy-Item -LiteralPath $helperMetadataPath -Destination $helperBackupPath
    Set-TestTrustedAcl -Path $helperBackupPath
    $helperJournal = [ordered]@{
        transaction_id = $helperTransactionId
        version = 'v0.4.0'
        metadata_path = $helperMetadataPath
        metadata_had_original = $true
        metadata_original_sha256 = $helperOriginalHash
        metadata_backup_path = $helperBackupPath
    }
    $tokens = $null
    $parseErrors = $null
    $installerAst = [System.Management.Automation.Language.Parser]::ParseFile($installerScript, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -ne 0) { throw 'Installer source did not parse for metadata helper tests.' }
    function Get-WeDecentMetadataPath { Join-Path $env:ProgramData 'WeDecent\installer.json' }
    function Get-Sha256FileHash { param([string]$Path) Get-TestHash $Path }
    function Protect-WeDecentMetadataAcl { param([string]$Path) Set-TestTrustedAcl -Path $Path }
    $writerFunction = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Write-InstallJournal'
    }, $true)
    if ($writerFunction.Count -ne 1) { throw 'Could not locate the production installer journal writer.' }
    Invoke-Expression $writerFunction[0].Extent.Text
    $metadataFunctions = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -in @('Assert-TransactionMetadataSnapshot', 'Restore-TransactionMetadata')
    }, $true)
    if ($metadataFunctions.Count -ne 2) { throw 'Could not locate both installer metadata transaction helpers.' }
    foreach ($functionAst in $metadataFunctions) { Invoke-Expression $functionAst.Extent.Text }
    $powerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $snapshotFunctionNames = @('Copy-WeDecentFileDurably', 'Flush-WeDecentFileToDisk', 'Publish-WeDecentMetadataSnapshot',
        'Protect-WeDecentMetadataAcl', 'Test-WeDecentMetadataTrusted')
    $snapshotFunctionAsts = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $snapshotFunctionNames
    }, $true)
    if ($snapshotFunctionAsts.Count -ne $snapshotFunctionNames.Count) { throw 'Could not locate durable metadata snapshot helpers.' }
    $snapshotChildFunctionNames = @('Copy-WeDecentFileDurably', 'Flush-WeDecentFileToDisk', 'Publish-WeDecentMetadataSnapshot')
    $snapshotChildFunctionAsts = $snapshotFunctionAsts | Where-Object { $_.Name -in $snapshotChildFunctionNames }
    if (@($snapshotChildFunctionAsts).Count -ne $snapshotChildFunctionNames.Count) { throw 'Could not locate isolated metadata snapshot child helpers.' }
    $snapshotFunctionText = ($snapshotChildFunctionAsts | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
    $trustedAclFunctionAsts = $snapshotFunctionAsts | Where-Object { $_.Name -in @('Protect-WeDecentMetadataAcl', 'Test-WeDecentMetadataTrusted') }
    foreach ($functionAst in $trustedAclFunctionAsts) { Invoke-Expression $functionAst.Extent.Text }

    $mainRecoveryFunctionNames = @(
        'Assert-WeDecentMetadataShape',
        'Read-WeDecentMetadata',
        'Assert-WeDecentRecoveryServiceIdentity',
        'Recover-InterruptedInstallerTransactions'
    )
    $mainRecoveryFunctionAsts = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -in $mainRecoveryFunctionNames
    }, $true)
    if ($mainRecoveryFunctionAsts.Count -ne $mainRecoveryFunctionNames.Count) {
        throw 'Could not locate the production main-installer recovery entrypoint and its identity helpers.'
    }
    foreach ($functionAst in $mainRecoveryFunctionAsts) { Invoke-Expression $functionAst.Extent.Text }
    $script:BinaryNames = $binaryNames

    # Exercise the actual main-installer recovery function against a real SCM service query.
    $mainMismatchName = 'wdmis' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $mainMismatchPasswordPlain = ([Guid]::NewGuid().ToString('N')) + 'Aa1!'
    $mainMismatchPassword = ConvertTo-SecureString $mainMismatchPasswordPlain -AsPlainText -Force
    New-LocalUser -Name $mainMismatchName -Password $mainMismatchPassword -PasswordNeverExpires -UserMayNotChangePassword -ErrorAction Stop | Out-Null
    & sc.exe config $serviceName obj= "$env:COMPUTERNAME\$mainMismatchName" password= $mainMismatchPasswordPlain | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure the isolated SCM service with a mismatched local identity.' }

    $mainInstallerMismatch = New-TransactionFixture
    $mainProgramData = Join-Path ([IO.Path]::GetTempPath()) ('wedecent-main-installer-recovery-' + [Guid]::NewGuid().ToString('N'))
    $mainMetadataDir = Join-Path $mainProgramData 'WeDecent'
    $mainJournalRoot = Join-Path $mainMetadataDir 'install-transactions'
    New-Item -ItemType Directory -Force -Path $mainMetadataDir, $mainJournalRoot | Out-Null
    $mainMetadataPath = Join-Path $mainMetadataDir 'installer.json'
    Copy-Item -LiteralPath $metadataPath -Destination $mainMetadataPath
    Set-TestTrustedAcl -Path $mainMetadataPath
    $mainJournalPath = Join-Path $mainJournalRoot ($mainInstallerMismatch.id + '.json')
    Copy-Item -LiteralPath $mainInstallerMismatch.journalPath -Destination $mainJournalPath
    Set-TestTrustedAcl -Path $mainJournalPath

    $savedProgramData = $env:ProgramData
    $env:ProgramData = $mainProgramData
    $mainServiceBefore = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    $mainServiceStateBefore = (Get-Service -Name $serviceName -ErrorAction Stop).Status
    $mainServiceStartNameBefore = [string]$mainServiceBefore.StartName
    $mainFileHashesBefore = @{}
    foreach ($path in @(Get-ChildItem -LiteralPath $installDir -File -Recurse -Force | ForEach-Object { $_.FullName }) +
        @(Get-ChildItem -LiteralPath $mainProgramData -File -Recurse -Force | ForEach-Object { $_.FullName })) {
        $mainFileHashesBefore[$path] = Get-TestHash $path
    }
    $script:mainInstallerScmMutationCalls = 0
    function Get-Service { [pscustomobject]@{ Status = 'Running' } }
    function Stop-Service { $script:mainInstallerScmMutationCalls++ }
    function Start-Service { $script:mainInstallerScmMutationCalls++ }
    $mainMismatchRejected = $false
    try {
        $destinations = @{}
        foreach ($name in $binaryNames) { $destinations[$name] = Join-Path $installDir $name }
        Recover-InterruptedInstallerTransactions -Destinations $destinations
    } catch {
        $mainMismatchRejected = $true
    } finally {
        Remove-Item Function:\Get-Service -ErrorAction SilentlyContinue
        Remove-Item Function:\Stop-Service -ErrorAction SilentlyContinue
        Remove-Item Function:\Start-Service -ErrorAction SilentlyContinue
        $env:ProgramData = $savedProgramData
    }
    if (-not $mainMismatchRejected) {
        throw 'The production main-installer recovery entrypoint accepted a service account that differs from protected metadata.'
    }
    if ($script:mainInstallerScmMutationCalls -ne 0) {
        throw 'Mismatched SCM identity caused a service stop/start side effect in the production main-installer recovery entrypoint.'
    }
    $mainServiceAfter = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ((Get-Service -Name $serviceName -ErrorAction Stop).Status -ne $mainServiceStateBefore -or
        [string]$mainServiceAfter.StartName -cne $mainServiceStartNameBefore) {
        throw 'Mismatched SCM identity changed the actual service state or configured account.'
    }
    foreach ($path in $mainFileHashesBefore.Keys) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-TestHash $path) -ne $mainFileHashesBefore[$path]) {
            throw "Mismatched SCM identity mutated protected installer/recovery state: $path"
        }
    }
    if (@(Get-ChildItem -LiteralPath $installDir -File -Recurse -Force).Count +
        @(Get-ChildItem -LiteralPath $mainProgramData -File -Recurse -Force).Count -ne $mainFileHashesBefore.Count) {
        throw 'Mismatched SCM identity created or removed protected installer/recovery files.'
    }
    & sc.exe config $serviceName obj= "$env:COMPUTERNAME\$serviceAccountName" password= $servicePasswordPlain | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore the isolated service account after the main-installer mismatch test.' }

    $mainOriginalMetadataBytes = [IO.File]::ReadAllBytes($mainMetadataPath)
    $env:ProgramData = $mainProgramData
    foreach ($sidCase in @('missing', 'malformed')) {
        $caseMetadata = Get-Content -LiteralPath $mainMetadataPath -Raw | ConvertFrom-Json
        if ($sidCase -eq 'missing') { $caseMetadata.service_account_sid = '' }
        else { $caseMetadata.service_account_sid = 'not-a-sid' }
        Write-TestJson -Path $mainMetadataPath -Value $caseMetadata
        $script:mainInstallerScmMutationCalls = 0
        function Get-Service { [pscustomobject]@{ Status = 'Running' } }
        function Stop-Service { $script:mainInstallerScmMutationCalls++ }
        function Start-Service { $script:mainInstallerScmMutationCalls++ }
        $caseRejected = $false
        try {
            Recover-InterruptedInstallerTransactions -Destinations $destinations
        } catch {
            $caseRejected = $true
        } finally {
            Remove-Item Function:\Get-Service -ErrorAction SilentlyContinue
            Remove-Item Function:\Stop-Service -ErrorAction SilentlyContinue
            Remove-Item Function:\Start-Service -ErrorAction SilentlyContinue
        }
        if (-not $caseRejected -or $script:mainInstallerScmMutationCalls -ne 0) {
            throw "Production main-installer recovery did not fail closed without SCM side effects for $sidCase service-account metadata."
        }
        [IO.File]::WriteAllBytes($mainMetadataPath, $mainOriginalMetadataBytes)
        Set-TestTrustedAcl -Path $mainMetadataPath
    }
    foreach ($path in $mainFileHashesBefore.Keys) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-TestHash $path) -ne $mainFileHashesBefore[$path]) {
            throw "Missing/malformed SCM SID rejection mutated protected installer/recovery state: $path"
        }
    }
    if ($script:mainInstallerScmMutationCalls -ne 0) {
        throw 'Missing/malformed SCM SID rejection caused an SCM stop/start side effect.'
    }
    $env:ProgramData = $savedProgramData
    Write-Host 'Production main-installer recovery rejected missing, malformed, and mismatched service identities before SCM or filesystem side effects.'
    $snapshotSource = Join-Path $helperWeDecent 'snapshot-source.json'
    [IO.File]::WriteAllText($snapshotSource, ($helperOriginalMetadata | ConvertTo-Json -Depth 5 -Compress))
    Set-TestTrustedAcl -Path $snapshotSource
    $snapshotHash = Get-TestHash $snapshotSource
    $snapshotCrashPoints = @('after-backup-flush', 'after-backup-hash', 'after-backup-acl', 'after-metadata-publish')
    foreach ($snapshotCrashPoint in $snapshotCrashPoints) {
        $snapshotBackup = Join-Path $helperWeDecent ("snapshot-" + $snapshotCrashPoint + ".bak")
        $snapshotError = Join-Path $helperWeDecent ("snapshot-" + $snapshotCrashPoint + ".error")
        $snapshotChild = @'
$ErrorActionPreference = 'Stop'
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
__SNAPSHOT_FUNCTIONS__
try {
    Publish-WeDecentMetadataSnapshot -Source '__SOURCE__' -BackupPath '__BACKUP__' -ExpectedSHA256 '__HASH__' -CrashHook {
        param($point)
        if ($point -eq '__CRASH_POINT__') { [IO.File]::WriteAllText('__MARKER__', 'terminated'); [Environment]::Exit(79) }
    }
} catch {
    [IO.File]::WriteAllText('__ERROR__', (($_ | Out-String) + [Environment]::NewLine + $_.ScriptStackTrace))
    exit 1
}
'@
        $snapshotChild = $snapshotChild.Replace('__SNAPSHOT_FUNCTIONS__', $snapshotFunctionText).
            Replace('__SOURCE__', $snapshotSource.Replace("'", "''")).
            Replace('__BACKUP__', $snapshotBackup.Replace("'", "''")).
            Replace('__HASH__', $snapshotHash).
            Replace('__CRASH_POINT__', $snapshotCrashPoint).
            Replace('__MARKER__', $snapshotError.Replace("'", "''")).
            Replace('__ERROR__', $snapshotError.Replace("'", "''"))
        $snapshotChildPath = Join-Path $helperWeDecent ("snapshot-child-" + $snapshotCrashPoint + ".ps1")
        [IO.File]::WriteAllText($snapshotChildPath, $snapshotChild, [Text.Encoding]::Unicode)
        $snapshotProcess = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$snapshotChildPath`"" -PassThru -Wait -WindowStyle Hidden
        if ($snapshotProcess.ExitCode -ne 79 -or -not (Test-Path -LiteralPath $snapshotError)) {
            $detail = if (Test-Path -LiteralPath $snapshotError) { Get-Content -LiteralPath $snapshotError -Raw } else { 'child did not reach its termination marker' }
            throw "Metadata snapshot did not terminate at $snapshotCrashPoint (exit $($snapshotProcess.ExitCode)): $detail"
        }
        $retryChild = @'
$ErrorActionPreference = 'Stop'
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
__SNAPSHOT_FUNCTIONS__
try {
    Publish-WeDecentMetadataSnapshot -Source '__SOURCE__' -BackupPath '__BACKUP__' -ExpectedSHA256 '__HASH__'
} catch {
    [IO.File]::WriteAllText('__ERROR__', (($_ | Out-String) + [Environment]::NewLine + $_.ScriptStackTrace))
    exit 1
}
'@
        $retryChild = $retryChild.Replace('__SNAPSHOT_FUNCTIONS__', $snapshotFunctionText).
            Replace('__SOURCE__', $snapshotSource.Replace("'", "''")).
            Replace('__BACKUP__', $snapshotBackup.Replace("'", "''")).
            Replace('__HASH__', $snapshotHash).
            Replace('__ERROR__', $snapshotError.Replace("'", "''"))
        $retryChildPath = Join-Path $helperWeDecent ("snapshot-retry-" + $snapshotCrashPoint + ".ps1")
        [IO.File]::WriteAllText($retryChildPath, $retryChild, [Text.Encoding]::Unicode)
        $retryProcess = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$retryChildPath`"" -PassThru -Wait -WindowStyle Hidden
        if ($retryProcess.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $snapshotBackup) -or
            (Get-TestHash $snapshotBackup) -ne $snapshotHash) {
            $detail = if (Test-Path -LiteralPath $snapshotError) { Get-Content -LiteralPath $snapshotError -Raw } else { 'no retry error detail' }
            throw "Fresh-process metadata snapshot retry failed after $snapshotCrashPoint (exit $($retryProcess.ExitCode)): $detail"
        }
        Set-TestTrustedAcl -Path $snapshotBackup
        if (-not (Test-WeDecentMetadataTrusted -Path $snapshotBackup)) { throw 'Published metadata snapshot ACL was not trusted after fresh-process recovery.' }
    }
    $env:ProgramData = $helperProgramData
    $targetMetadata = [ordered]@{}
    foreach ($metadataKey in $helperOriginalMetadata.Keys) {
        $targetMetadata[$metadataKey] = $helperOriginalMetadata[$metadataKey]
    }
    $targetMetadata.version = 'v0.4.0'
    Write-TestJson -Path $helperMetadataPath -Value $targetMetadata
    Set-TestTrustedAcl -Path $helperMetadataPath
    [IO.File]::WriteAllText("$helperMetadataPath.$helperTransactionId.restore", 'interrupted restore temp')
    Restore-TransactionMetadata -Journal $helperJournal
    if ((Get-TestHash $helperMetadataPath) -ne $helperOriginalHash) { throw 'Installer metadata helper did not restore exact prior metadata bytes.' }
    Restore-TransactionMetadata -Journal $helperJournal
    if ((Get-TestHash $helperMetadataPath) -ne $helperOriginalHash) { throw 'Repeated installer metadata restoration was not idempotent.' }

    [IO.File]::WriteAllText($helperBackupPath, 'corrupted metadata backup')
    $rejected = $false
    try { Assert-TransactionMetadataSnapshot -Journal $helperJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Installer metadata helper accepted a corrupted snapshot.' }
    Remove-Item -LiteralPath $helperBackupPath -Force
    [IO.File]::WriteAllText($helperMetadataPath, 'incomplete current metadata')
    $rejected = $false
    try { Assert-TransactionMetadataSnapshot -Journal $helperJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Installer metadata helper accepted missing snapshot plus corrupted current metadata.' }
    $helperJournal.phase = 'rolled-back'
    Write-TestJson -Path $helperMetadataPath -Value $helperOriginalMetadata
    Set-TestTrustedAcl -Path $helperMetadataPath
    Remove-Item -LiteralPath $helperBackupPath -Force -ErrorAction SilentlyContinue
    $laterMetadata = [ordered]@{}
    foreach ($metadataKey in $helperOriginalMetadata.Keys) { $laterMetadata[$metadataKey] = $helperOriginalMetadata[$metadataKey] }
    $laterMetadata.version = 'v0.4.1'
    Write-TestJson -Path $helperMetadataPath -Value $laterMetadata
    Set-TestTrustedAcl -Path $helperMetadataPath
    Assert-TransactionMetadataSnapshot -Journal $helperJournal -Historical $true
    $rejected = $false
    try { Assert-TransactionMetadataSnapshot -Journal $helperJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Historical metadata admission compared a rolled-back journal against a later installation.' }
    $env:ProgramData = $root

    # Exercise recovery-script admission for upgrades, fresh installs, and legacy journals.
    $recoveryFunction = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Assert-TransactionRecoveryScript'
    }, $true)
    if ($recoveryFunction.Count -ne 1) { throw 'Could not locate the installer recovery-script admission helper.' }
    $script:recoveryTestAclTrusted = $true
    function Test-WeDecentMetadataTrusted { param([string]$Path) return [bool]$script:recoveryTestAclTrusted }
    Invoke-Expression $recoveryFunction[0].Extent.Text
    $durableFunctionNames = @('Copy-WeDecentFileDurably', 'Flush-WeDecentFileToDisk', 'Write-WeDecentTextDurably', 'Publish-WeDecentBinaryBackup', 'Publish-TransactionRecoveryScriptBackup', 'Acquire-WeDecentInstallerLock')
    $durableFunctions = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $durableFunctionNames
    }, $true)
    if ($durableFunctions.Count -ne $durableFunctionNames.Count) { throw 'Could not locate every production durable-backup and installer-lock helper.' }
    foreach ($functionAst in $durableFunctions) { Invoke-Expression $functionAst.Extent.Text }
    # Exercise all five durable backup paths and reject corrupted existing backups.
    $durableTestDir = Join-Path $root 'durable-backup-tests'
    New-Item -ItemType Directory -Force -Path $durableTestDir | Out-Null
    Set-TestTrustedAcl -Path $durableTestDir
    $powerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

    # Terminate a child at each durable journal boundary, then resume journal publication in a fresh process.
    $journalCrashPoints = @('after-journal-flush', 'after-journal-publish', 'after-journal-acl')
    foreach ($crashPoint in $journalCrashPoints) {
        $programData = Join-Path $durableTestDir ("journal-programdata-" + [Guid]::NewGuid().ToString('N'))
        $journalRootForCrash = Join-Path $programData 'WeDecent\install-transactions'
        New-Item -ItemType Directory -Force -Path $journalRootForCrash | Out-Null
        $id = [Guid]::NewGuid().ToString('N')
        $journalPathForCrash = Join-Path $journalRootForCrash ($id + '.json')
        $marker = Join-Path $durableTestDir ("journal-marker-" + $id)
        $markerQ = $marker.Replace("'", "''")
        $writerText = $writerFunction[0].Extent.Text
        $programDataQ = $programData.Replace("'", "''")
        $childCommand = @'
$env:ProgramData = '__PROGRAMDATA__'
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
__WRITER_FUNCTION__
$journal = [ordered]@{ transaction_id = '__ID__'; phase = 'prepared' }
Write-InstallJournal -Journal $journal -CreateNew -CrashHook {
    param($point)
    if ($point -eq '__CRASH_POINT__') { [IO.File]::WriteAllText('__MARKER__', 'crash'); [Environment]::Exit(79) }
}
'@
        $childCommand = $childCommand.Replace('__PROGRAMDATA__', $programDataQ).Replace('__WRITER_FUNCTION__', $writerText).Replace('__ID__', $id).Replace('__CRASH_POINT__', $crashPoint).Replace('__MARKER__', $markerQ)
        $childScriptPath = Join-Path $durableTestDir ("journal-child-" + $id + ".ps1")
        [IO.File]::WriteAllText($childScriptPath, $childCommand, [Text.Encoding]::Unicode)
        $child = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$childScriptPath`"" -PassThru -WindowStyle Hidden
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while (-not (Test-Path -LiteralPath $marker) -and -not $child.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100; $child.Refresh() }
        if (-not (Test-Path -LiteralPath $marker)) {
            if (-not $child.HasExited) { Stop-Process -Id $child.Id -Force }
            throw "Journal child process did not reach crash boundary: $crashPoint"
        }
        $child.WaitForExit()
        if ($child.ExitCode -ne 79) { throw "Journal child did not terminate at $crashPoint." }
        $journalWasPublished = Test-Path -LiteralPath $journalPathForCrash
        if (($crashPoint -eq 'after-journal-flush' -and $journalWasPublished) -or
            ($crashPoint -ne 'after-journal-flush' -and -not $journalWasPublished)) {
            throw "Journal state after process termination is inconsistent at $crashPoint."
        }
        $retryCommand = @'
$env:ProgramData = '__PROGRAMDATA__'
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
__WRITER_FUNCTION__
$journal = [ordered]@{ transaction_id = '__ID__'; phase = 'prepared' }
if (Test-Path -LiteralPath '__JOURNAL_PATH__') {
    Write-InstallJournal -Journal $journal
} else {
    Write-InstallJournal -Journal $journal -CreateNew
}
'@
        $retryCommand = $retryCommand.Replace('__PROGRAMDATA__', $programDataQ).Replace('__WRITER_FUNCTION__', $writerText).Replace('__ID__', $id).Replace('__JOURNAL_PATH__', $journalPathForCrash.Replace("'", "''"))
        $retryScriptPath = Join-Path $durableTestDir ("journal-retry-" + $id + ".ps1")
        [IO.File]::WriteAllText($retryScriptPath, $retryCommand, [Text.Encoding]::Unicode)
        $retry = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$retryScriptPath`"" -PassThru -Wait -WindowStyle Hidden
        if ($retry.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $journalPathForCrash)) {
            throw "Fresh-process journal recovery failed after $crashPoint."
        }
        $journalAfterRetry = Get-Content -LiteralPath $journalPathForCrash -Raw | ConvertFrom-Json
        if ($journalAfterRetry.transaction_id -ne $id -or $journalAfterRetry.phase -ne 'prepared') {
            throw "Fresh-process journal recovery changed transaction identity after $crashPoint."
        }
    }


    # Rehydrate a prepared fresh-install transaction in a new process while SCM has never been created.
    $freshProgramData = Join-Path $durableTestDir 'fresh-no-service-programdata'
    $freshInstallDir = Join-Path $durableTestDir 'fresh-no-service-install'
    $freshStateDir = Join-Path $freshInstallDir 'data\agent'
    $freshJournalRoot = Join-Path $freshProgramData 'WeDecent\install-transactions'
    New-Item -ItemType Directory -Force -Path $freshJournalRoot, $freshInstallDir, $freshStateDir | Out-Null
    $freshId = [Guid]::NewGuid().ToString('N')
    $freshRecoveryScript = Join-Path $freshInstallDir 'Recover-WeDecentInstall.ps1'
    [IO.File]::WriteAllText($freshRecoveryScript, 'fresh transaction recovery script')
    $freshRecoveryHash = Get-TestHash $freshRecoveryScript
    $freshEntries = @()
    $freshDestinations = @{}
    foreach ($name in $binaryNames) {
        $destination = Join-Path $freshInstallDir $name
        [IO.File]::WriteAllText($destination, "newly installed:$name")
        $freshHash = Get-TestHash $destination
        $freshDestinations[$name] = $destination
        $freshEntries += [ordered]@{
            name = $name
            destination = $destination
            had_original = $false
            original_sha256 = ''
            replacement_sha256 = $freshHash
            backup_path = "$destination.$freshId.bak"
            state = 'replaced'
        }
    }
    $freshMetadataPath = Join-Path $freshProgramData 'WeDecent\installer.json'
    $freshJournal = [ordered]@{
        schema = 1
        transaction_id = $freshId
        package_sha256 = ''
        manifest_sha256 = ''
        previous_version = ''
        sequence = [UInt64]0
        service_was_running = $false
        service_existed = $false
        metadata_path = $freshMetadataPath
        metadata_had_original = $false
        metadata_original_sha256 = ''
        metadata_backup_path = "$freshMetadataPath.$freshId.metadata.bak"
        recovery_script_path = $freshRecoveryScript
        recovery_script_had_original = $false
        recovery_script_original_sha256 = ''
        recovery_script_backup_path = "$freshRecoveryScript.$freshId.previous"
        recovery_script_sha256 = $freshRecoveryHash
        recovery_script_state = 'published'
        version = 'v0.4.0'
        phase = 'installed-awaiting-sequence-commit'
        entries = $freshEntries
        updated_at = [DateTime]::UtcNow.ToString('o')
    }
    $freshJournalPath = Join-Path $freshJournalRoot ($freshId + '.json')
    [IO.File]::WriteAllText($freshJournalPath, ($freshJournal | ConvertTo-Json -Depth 10 -Compress))
    $recoveryFlowNames = @('Write-InstallJournal', 'Assert-TransactionMetadataSnapshot', 'Assert-TransactionRecoveryScript',
        'Restore-TransactionMetadata', 'Restore-TransactionRecoveryScript', 'Recover-InterruptedInstallerTransactions')
    $recoveryFlowAsts = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $recoveryFlowNames
    }, $true)
    if ($recoveryFlowAsts.Count -ne $recoveryFlowNames.Count) { throw 'Could not locate the production fresh-install recovery transaction functions.' }
    $recoveryFlowText = ($recoveryFlowAsts | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
    $freshPaths = @()
    foreach ($name in $binaryNames) { $freshPaths += "'" + $freshDestinations[$name].Replace("'", "''") + "'" }
    $freshDestinationsLiteral = "@{ " + (($binaryNames | ForEach-Object -Begin { $n = 0 } -Process { $pair = "'" + $_ + "' = " + $freshPaths[$n]; $n = $n + 1; $pair }) -join '; ') + " }"
    $freshCommand = @'
$env:ProgramData = '__PROGRAMDATA__'
$InstallDir = '__INSTALLDIR__'
$StateDir = '__STATEDIR__'
$ServiceName = 'WeDecentAgent'
$script:BinaryNames = @('wd.exe', 'wd-agent.exe', 'wd-routerctl.exe', 'wd-core.exe', 'wd-ui.exe')
function Get-WeDecentMetadataPath { Join-Path $env:ProgramData 'WeDecent\installer.json' }
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Filter) return $null }
__RECOVERY_FLOW_FUNCTIONS__
$Destinations = __DESTINATIONS__
try {
    Recover-InterruptedInstallerTransactions -Destinations $Destinations
} catch {
    [IO.File]::WriteAllText('__ERROR_PATH__', (($_ | Out-String) + [Environment]::NewLine + $_.ScriptStackTrace))
    exit 1
}
'@
    $freshErrorPath = Join-Path $durableTestDir 'fresh-no-service-recovery-error.txt'
    $freshCommand = $freshCommand.Replace('__PROGRAMDATA__', $freshProgramData.Replace("'", "''")).Replace('__INSTALLDIR__', $freshInstallDir.Replace("'", "''")).Replace('__STATEDIR__', $freshStateDir.Replace("'", "''")).Replace('__RECOVERY_FLOW_FUNCTIONS__', $recoveryFlowText).Replace('__DESTINATIONS__', $freshDestinationsLiteral).Replace('__ERROR_PATH__', $freshErrorPath.Replace("'", "''"))
    $freshScriptPath = Join-Path $durableTestDir 'fresh-no-service-recovery-child.ps1'
    [IO.File]::WriteAllText($freshScriptPath, $freshCommand, [Text.Encoding]::Unicode)
    $freshProcess = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$freshScriptPath`"" -PassThru -Wait -WindowStyle Hidden
    if ($freshProcess.ExitCode -ne 0) {
        $freshError = if (Test-Path -LiteralPath $freshErrorPath) { Get-Content -LiteralPath $freshErrorPath -Raw } else { 'child produced no error detail' }
        throw "Fresh-process no-service recovery failed (exit $($freshProcess.ExitCode)): $freshError"
    }
    $freshRecovered = Get-Content -LiteralPath $freshJournalPath -Raw | ConvertFrom-Json
    if ($freshRecovered.phase -ne 'rolled-back' -or (Test-Path -LiteralPath $freshRecoveryScript)) {
        throw 'Fresh-install recovery did not persist rollback without requiring an SCM service.'
    }
    foreach ($name in $binaryNames) {
        if (Test-Path -LiteralPath $freshDestinations[$name]) {
            throw "Fresh-install recovery left a newly created binary before SCM service creation: $name"
        }
    }


    foreach ($name in $binaryNames) {
        $source = Join-Path $durableTestDir ("source-" + $name)
        $backup = Join-Path $durableTestDir ("backup-" + $name)
        [IO.File]::WriteAllBytes($source, [Text.Encoding]::UTF8.GetBytes("durable-original:$name"))
        $expected = Get-TestHash $source
        Publish-WeDecentBinaryBackup -Source $source -BackupPath $backup -ExpectedSHA256 $expected
        if ((Get-TestHash $backup) -ne $expected -or (Get-Content -LiteralPath "$backup.sha256" -Raw).Trim() -cne $expected) {
            throw "Durable backup helper did not persist and verify both payload and sidecar: $name"
        }
    }
    $corruptDurableSource = Join-Path $durableTestDir 'corrupt-source'
    $corruptDurableBackup = Join-Path $durableTestDir 'corrupt-backup'
    [IO.File]::WriteAllText($corruptDurableSource, 'trusted source')
    [IO.File]::WriteAllText($corruptDurableBackup, 'corrupt backup')
    Set-TestTrustedAcl -Path $corruptDurableBackup
    $rejected = $false
    try { Publish-WeDecentBinaryBackup -Source $corruptDurableSource -BackupPath $corruptDurableBackup -ExpectedSHA256 (Get-TestHash $corruptDurableSource) } catch { $rejected = $true }
    if (-not $rejected) { throw 'Durable backup helper accepted a corrupted existing backup.' }

    # Kill child PowerShell processes at each durable backup boundary, then retry in a fresh process.
    $powerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $backupCrashPoints = @('after-backup-flush', 'after-backup-hash', 'after-backup-acl', 'after-sidecar-flush', 'after-sidecar-acl', 'after-sidecar-publish', 'after-backup-publish')
    foreach ($crashPoint in $backupCrashPoints) {
        $id = [Guid]::NewGuid().ToString('N')
        $source = Join-Path $durableTestDir ("crash-source-" + $id)
        $backup = Join-Path $durableTestDir ("crash-backup-" + $id)
        [IO.File]::WriteAllText($source, "crash-safe original:$id")
        $expected = Get-TestHash $source
        $marker = Join-Path $durableTestDir ("crash-marker-" + $id)
        $functionText = ($durableFunctions | Where-Object { $_.Name -in @('Copy-WeDecentFileDurably', 'Flush-WeDecentFileToDisk', 'Write-WeDecentTextDurably', 'Publish-WeDecentBinaryBackup') } | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
        $sourceQ = $source.Replace("'", "''"); $backupQ = $backup.Replace("'", "''")
        $markerQ = $marker.Replace("'", "''")
        $childCommand = @'
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
__FUNCTION_TEXT__
Publish-WeDecentBinaryBackup -Source '__SOURCE__' -BackupPath '__BACKUP__' -ExpectedSHA256 '__EXPECTED__' -CrashHook {
    param($point)
    if ($point -eq '__CRASH_POINT__') { [IO.File]::WriteAllText('__MARKER__', 'crash'); [Environment]::Exit(77) }
}
'@
        $childCommand = $childCommand.Replace('__FUNCTION_TEXT__', $functionText).Replace('__SOURCE__', $sourceQ).Replace('__BACKUP__', $backupQ).Replace('__EXPECTED__', $expected).Replace('__CRASH_POINT__', $crashPoint).Replace('__MARKER__', $markerQ)
        $childScriptPath = Join-Path $durableTestDir ("backup-child-" + $id + ".ps1")
        [IO.File]::WriteAllText($childScriptPath, $childCommand, [Text.Encoding]::Unicode)
        $child = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$childScriptPath`"" -PassThru -WindowStyle Hidden
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while (-not (Test-Path -LiteralPath $marker) -and -not $child.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100; $child.Refresh() }
        if (-not (Test-Path -LiteralPath $marker)) {
            if (-not $child.HasExited) { Stop-Process -Id $child.Id -Force }
            throw "Child process did not reach durable backup crash point: $crashPoint"
        }
        $child.WaitForExit()
        if ($child.ExitCode -ne 77) { throw "Child process did not terminate at the expected crash point $crashPoint (exit $($child.ExitCode))." }
        $retryCommand = @'
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
__FUNCTION_TEXT__
Publish-WeDecentBinaryBackup -Source '__SOURCE__' -BackupPath '__BACKUP__' -ExpectedSHA256 '__EXPECTED__'
'@
        $retryCommand = $retryCommand.Replace('__FUNCTION_TEXT__', $functionText).Replace('__SOURCE__', $sourceQ).Replace('__BACKUP__', $backupQ).Replace('__EXPECTED__', $expected)
        $retryScriptPath = Join-Path $durableTestDir ("backup-retry-" + $id + ".ps1")
        [IO.File]::WriteAllText($retryScriptPath, $retryCommand, [Text.Encoding]::Unicode)
        $retry = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$retryScriptPath`"" -PassThru -Wait -WindowStyle Hidden
        if ($retry.ExitCode -ne 0 -or (Get-TestHash $backup) -ne $expected -or (Get-Content -LiteralPath "$backup.sha256" -Raw).Trim() -cne $expected) {
            throw "Fresh-process recovery did not complete the durable backup after $crashPoint."
        }
    }

    # Recovery-script backup publication has the same process-death and fresh-process retry guarantees.
    $recoveryBackupFunctions = ($durableFunctions | Where-Object { $_.Name -in @('Copy-WeDecentFileDurably', 'Flush-WeDecentFileToDisk', 'Publish-TransactionRecoveryScriptBackup') } | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
    foreach ($crashPoint in @('after-backup-flush', 'after-backup-hash', 'after-backup-acl', 'after-backup-publish')) {
        $id = [Guid]::NewGuid().ToString('N')
        $target = Join-Path $durableTestDir ("recovery-target-" + $id)
        $backup = "$target.$id.previous"
        [IO.File]::WriteAllText($target, "prior recovery entrypoint:$id")
        $expected = Get-TestHash $target
        $marker = Join-Path $durableTestDir ("recovery-marker-" + $id)
        $targetQ = $target.Replace("'", "''"); $backupQ = $backup.Replace("'", "''")
        $markerQ = $marker.Replace("'", "''")
        $childCommand = @'
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
$RECOVERY_FUNCTIONS$
$script:InstallJournal = [ordered]@{
    recovery_script_had_original = $true
    recovery_script_path = '$TARGET$'
    recovery_script_backup_path = '$BACKUP$'
    recovery_script_original_sha256 = '$EXPECTED$'
}
Publish-TransactionRecoveryScriptBackup -CrashHook {
    param($point)
    if ($point -eq '$CRASH_POINT$') { [IO.File]::WriteAllText('$MARKER$', 'crash'); [Environment]::Exit(78) }
}
'@
        $childCommand = $childCommand.Replace('$RECOVERY_FUNCTIONS$', $recoveryBackupFunctions).Replace('$TARGET$', $targetQ).Replace('$BACKUP$', $backupQ).Replace('$EXPECTED$', $expected).Replace('$CRASH_POINT$', $crashPoint).Replace('$MARKER$', $markerQ)
        $childScriptPath = Join-Path $durableTestDir ("recovery-child-" + $id + ".ps1")
        [IO.File]::WriteAllText($childScriptPath, $childCommand, [Text.Encoding]::Unicode)
        $child = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$childScriptPath`"" -PassThru -WindowStyle Hidden
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while (-not (Test-Path -LiteralPath $marker) -and -not $child.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100; $child.Refresh() }
        if (-not (Test-Path -LiteralPath $marker)) {
            if (-not $child.HasExited) { Stop-Process -Id $child.Id -Force }
            throw "Recovery-script backup child did not reach crash point: $crashPoint"
        }
        $child.WaitForExit()
        if ($child.ExitCode -ne 78) { throw "Recovery-script backup child did not terminate at $crashPoint." }
        $retryCommand = @'
function Get-Sha256FileHash { param([string]$Path) $sha = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
function Protect-WeDecentMetadataAcl { param([string]$Path) }
function Test-WeDecentMetadataTrusted { param([string]$Path) return $true }
$RECOVERY_FUNCTIONS$
$script:InstallJournal = [ordered]@{
    recovery_script_had_original = $true
    recovery_script_path = '$TARGET$'
    recovery_script_backup_path = '$BACKUP$'
    recovery_script_original_sha256 = '$EXPECTED$'
}
Publish-TransactionRecoveryScriptBackup
'@
        $retryCommand = $retryCommand.Replace('$RECOVERY_FUNCTIONS$', $recoveryBackupFunctions).Replace('$TARGET$', $targetQ).Replace('$BACKUP$', $backupQ).Replace('$EXPECTED$', $expected)
        $retryScriptPath = Join-Path $durableTestDir ("recovery-retry-" + $id + ".ps1")
        [IO.File]::WriteAllText($retryScriptPath, $retryCommand, [Text.Encoding]::Unicode)
        $retry = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$retryScriptPath`"" -PassThru -Wait -WindowStyle Hidden
        if ($retry.ExitCode -ne 0 -or (Get-TestHash $backup) -ne $expected -or (Get-TestHash $target) -ne $expected) {
            throw "Fresh-process recovery did not complete recovery-script backup after $crashPoint."
        }
    }

    # The exclusive installer lock is held by a live process, then released automatically on process death.
    $lockRoot = Join-Path $env:ProgramData 'WeDecent\install-transactions'
    New-Item -ItemType Directory -Force -Path $lockRoot | Out-Null
    $lockPath = Join-Path $lockRoot 'installer.lock'
    if (Test-Path -LiteralPath $lockPath) { Remove-Item -LiteralPath $lockPath -Force }
    [void](Set-WeDecentMigrationAdminDirectory -Path $lockRoot -AgentPath $migrationAgentPath)
    New-Item -ItemType File -Path $lockPath -ErrorAction Stop | Out-Null
    Set-WeDecentMigrationAdminFileAcl -Path $lockPath
    $lockMarker = Join-Path $durableTestDir 'lock-owned'
    $lockMarkerQ = $lockMarker.Replace("'", "''")
    $lockErrorMarker = Join-Path $durableTestDir 'lock-error'
    $lockErrorMarkerQ = $lockErrorMarker.Replace("'", "''")
    $lockPathQ = $lockPath.Replace("'", "''")
$lockChildCommand = @'
try {
    $lockStream = [IO.File]::Open('__LOCK_PATH__', [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    [IO.File]::WriteAllText('__LOCK_MARKER__', 'owned')
    Start-Sleep -Seconds 60
} catch {
    [IO.File]::WriteAllText('__LOCK_ERROR_MARKER__', $_.Exception.ToString())
    exit 11
} finally {
    if ($null -ne $lockStream) { $lockStream.Dispose() }
}
'@
    $lockChildCommand = $lockChildCommand.Replace('__LOCK_PATH__', $lockPathQ).Replace('__LOCK_MARKER__', $lockMarkerQ).Replace('__LOCK_ERROR_MARKER__', $lockErrorMarkerQ)
    $lockChildScriptPath = Join-Path $durableTestDir 'installer-lock-child.ps1'
    [IO.File]::WriteAllText($lockChildScriptPath, $lockChildCommand, [Text.Encoding]::Unicode)
    $lockChild = Start-Process -FilePath $powerShellExe -ArgumentList "-NoProfile -NonInteractive -File `"$lockChildScriptPath`"" -PassThru -WindowStyle Hidden
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath $lockMarker) -and -not $lockChild.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100; $lockChild.Refresh() }
    if (-not (Test-Path -LiteralPath $lockMarker)) {
        if (-not $lockChild.HasExited) { Stop-Process -Id $lockChild.Id -Force }
        $childError = if (Test-Path -LiteralPath $lockErrorMarker) { Get-Content -LiteralPath $lockErrorMarker -Raw } else { "Child exit code: $($lockChild.ExitCode)" }
        throw "Installer lock child process did not acquire the lock: $childError"
    }
    $lockRejected = $false
    $lockActionRan = [ref]$false
    try { Invoke-WeDecentMigrationInstallerTransaction -Action { $lockActionRan.Value = $true } } catch { $lockRejected = $true }
    if (-not $lockRejected -or $lockActionRan.Value) { throw 'Concurrent installer transaction entered an already-owned machine-wide lock.' }
    Stop-Process -Id $lockChild.Id -Force
    $lockChild.WaitForExit()
    $lockResult = Invoke-WeDecentMigrationInstallerTransaction -Action { 'acquired' }
    if ($lockResult -ne 'acquired') { throw 'Installer transaction lock was not reacquired after owner process termination.' }
    $writerTransactionId = [Guid]::NewGuid().ToString('N')
    $writerJournal = [ordered]@{ transaction_id = $writerTransactionId; phase = 'prepared' }
    $writerJournalPath = Join-Path $journalRoot ($writerTransactionId + '.json')
    Write-InstallJournal -Journal $writerJournal -Path $writerJournalPath
    $writtenJournal = Get-Content -LiteralPath $writerJournalPath -Raw | ConvertFrom-Json
    if ($writtenJournal.transaction_id -ne $writerTransactionId -or $writtenJournal.phase -ne 'prepared') {
        throw 'Production installer journal writer did not persist the explicit transaction path.'
    }
    $defaultWriterId = [Guid]::NewGuid().ToString('N')
    $defaultWriterJournal = [ordered]@{ transaction_id = $defaultWriterId; phase = 'prepared' }
    Write-InstallJournal -Journal $defaultWriterJournal
    $defaultWriterPath = Join-Path $journalRoot ($defaultWriterId + '.json')
    if (-not (Test-Path -LiteralPath $defaultWriterPath -PathType Leaf)) {
        throw 'Production installer journal writer did not derive the canonical transaction path.'
    }
    $rejectedWriterPath = $false
    try { Write-InstallJournal -Journal $writerJournal -Path (Join-Path $root 'outside-transaction.json') } catch { $rejectedWriterPath = $true }
    if (-not $rejectedWriterPath) { throw 'Production installer journal writer accepted a path outside its transaction binding.' }
    $exclusiveWriterId = [Guid]::NewGuid().ToString('N')
    $exclusiveWriterJournal = [ordered]@{ transaction_id = $exclusiveWriterId; phase = 'prepared' }
    Write-InstallJournal -Journal $exclusiveWriterJournal -CreateNew
    $exclusiveReplayRejected = $false
    try { Write-InstallJournal -Journal $exclusiveWriterJournal -CreateNew } catch { $exclusiveReplayRejected = $true }
    if (-not $exclusiveReplayRejected) { throw 'Production journal writer replaced an existing transaction during exclusive creation.' }

    $currentIdentitySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ([string]::Equals($currentIdentitySid, $serviceSid, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Isolation test service account must be a different authenticated Windows user from the installer process.'
    }
    $powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Set-TestTrustedAcl -Path $root -ExtraSids @($serviceSid)
    $identityProbeExe = Join-Path $root 'wd-agent-identity-probe.exe'
    & go test -c -o $identityProbeExe ./cmd/wd-agent
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $identityProbeExe -PathType Leaf)) {
        throw 'Could not build the wd-agent process identity probe test binary.'
    }
    Set-TestTrustedAcl -Path $identityProbeExe -ExtraSids @($serviceSid)
    if (-not ('WeDecentIdentityProcess' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class WeDecentIdentityProcess
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessWithTokenW(IntPtr token, uint logonFlags, string applicationName,
        StringBuilder commandLine, uint creationFlags, IntPtr environment, string currentDirectory,
        ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInformation);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessAsUserW")]
    private static extern bool CreateProcessAsUserW(IntPtr token, string applicationName, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
        IntPtr environment, string currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInformation);

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID_AND_ATTRIBUTES Privileges; }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string systemName, string name, out LUID luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES newState,
        uint bufferLength, IntPtr previousState, IntPtr returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr buffer, int length, out int returned);

    private static readonly string[] ProbePrivileges = {
        "SeImpersonatePrivilege", "SeIncreaseQuotaPrivilege", "SeAssignPrimaryTokenPrivilege"
    };

    private static void ReportPrivilege(string name, string status, int error)
    {
        Console.WriteLine("Isolation probe privilege {0}: {1}; native error={2}", name, status, error);
    }

    public static string GetPrivilegeInventory()
    {
        IntPtr handle;
        if (!OpenProcessToken(GetCurrentProcess(), 0x8, out handle))
        {
            int error = Marshal.GetLastWin32Error();
            return "unavailable (OpenProcessToken error " + error + "); token-close=not-opened";
        }
        var values = new System.Collections.Generic.List<string>();
        Exception inventoryFailure = null;
        try
        {
            foreach (string name in ProbePrivileges)
            {
                LUID luid;
                bool found = LookupPrivilegeValue(null, name, out luid);
                int lookupError = Marshal.GetLastWin32Error();
                if (!found) { values.Add(name + "=lookup-error:" + lookupError); continue; }
                uint attributes;
                bool present = ReadPrivilege(handle, luid, out attributes);
                values.Add(name + "=" + ClassifyPrivilege(present, attributes));
            }
        }
        catch (Exception ex) { inventoryFailure = ex; }
        bool closed = CloseHandle(handle);
        int closeError = Marshal.GetLastWin32Error();
        values.Add(closed ? "token-close=confirmed" : "token-close=FAILED:" + closeError);
        if (inventoryFailure != null)
            throw new AggregateException("Privilege inventory failed; token close result: " + values[values.Count - 1], inventoryFailure);
        if (!closed)
            throw new Win32Exception(closeError, "Privilege inventory token close failed; handle disposition is uncertain.");
        return string.Join(", ", values.ToArray());
    }

    private const int CreateProcessWithTokenCommandLimit = 1024;
    private sealed class ProcessArguments { public STARTUPINFO Startup; public StringBuilder CommandLine; }
    private delegate bool ProcessAttempt(ProcessArguments arguments);

    public static string QuoteWindowsArgument(string value)
    {
        if (value == null) throw new ArgumentNullException("value");
        var output = new StringBuilder("\"");
        int slashes = 0;
        foreach (char ch in value)
        {
            if (ch == '\\') { slashes++; continue; }
            if (ch == '"') { output.Append('\\', slashes * 2 + 1); output.Append('"'); slashes = 0; continue; }
            output.Append('\\', slashes); slashes = 0; output.Append(ch);
        }
        output.Append('\\', slashes * 2); output.Append('"');
        return output.ToString();
    }

    private static void ValidateIsolationCommandLine(string value)
    {
        if (string.IsNullOrEmpty(value) || value.IndexOf('\0') >= 0)
            throw new ArgumentException("Native command line is empty or malformed.");
        if (value.Length + 1 > CreateProcessWithTokenCommandLimit)
            throw new ArgumentOutOfRangeException("commandLine", "CreateProcessWithTokenW command line exceeds 1024 UTF-16 characters including termination.");
    }

    private static ProcessArguments NewIsolationArguments(string executable, string arguments)
    {
        if (string.IsNullOrWhiteSpace(executable) || executable.IndexOf('\0') >= 0 ||
            string.IsNullOrWhiteSpace(arguments) || arguments.IndexOf('\0') >= 0)
            throw new ArgumentException("Executable or native process arguments are empty or malformed.");
        var result = new ProcessArguments();
        result.Startup = new STARTUPINFO();
        result.Startup.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        result.CommandLine = new StringBuilder(QuoteWindowsArgument(executable) + " " + arguments);
        ValidateIsolationCommandLine(result.CommandLine.ToString());
        return result;
    }

    private static bool InvokeWithFallback(string executable, string arguments, ProcessAttempt first,
        ProcessAttempt fallback, Func<int> getLastError, out int firstError, out int fallbackError)
    {
        ProcessArguments initial = NewIsolationArguments(executable, arguments);
        if (first(initial)) { firstError = 0; fallbackError = 0; return true; }
        firstError = getLastError();
        ProcessArguments retry = NewIsolationArguments(executable, arguments);
        if (fallback(retry)) { fallbackError = 0; return true; }
        fallbackError = getLastError();
        return false;
    }

    public static bool IsHostedRunnerPrivilegeLimitation(int firstError, int fallbackError)
    {
        return firstError == 1314 && fallbackError == 1314;
    }

    public static void TestIsolationArguments()
    {
        int index = 0, fallbackCalls = 0, firstError, fallbackError;
        int[] errors = { 87, 1314 };
        bool created = InvokeWithFallback("fixture.exe", "--fixture",
            args =>
            {
                if (args.CommandLine.ToString() != "\"fixture.exe\" --fixture" ||
                    args.Startup.cb != Marshal.SizeOf(typeof(STARTUPINFO)) || args.Startup.dwFlags != 0)
                    throw new InvalidOperationException("First native arguments were not initialized.");
                args.CommandLine.Clear(); args.Startup.dwFlags = 1; return false;
            },
            args =>
            {
                fallbackCalls++;
                if (args.CommandLine.ToString() != "\"fixture.exe\" --fixture" ||
                    args.Startup.cb != Marshal.SizeOf(typeof(STARTUPINFO)) || args.Startup.dwFlags != 0 ||
                    args.Startup.lpReserved != null || args.Startup.lpReserved2 != IntPtr.Zero)
                    throw new InvalidOperationException("Fallback inherited mutated first-call arguments.");
                return false;
            }, () => errors[index++], out firstError, out fallbackError);
        if (created || fallbackCalls != 1 || firstError != 87 || fallbackError != 1314 ||
            IsHostedRunnerPrivilegeLimitation(firstError, fallbackError))
            throw new InvalidOperationException("Fallback invocation or strict mixed-error classification regression.");

        int unnecessary = 0;
        created = InvokeWithFallback("fixture.exe", "--fixture", args => true,
            args => { unnecessary++; return false; }, () => 5, out firstError, out fallbackError);
        if (!created || unnecessary != 0 || firstError != 0 || fallbackError != 0)
            throw new InvalidOperationException("Successful first invocation called fallback.");
        if (!IsHostedRunnerPrivilegeLimitation(1314, 1314) ||
            IsHostedRunnerPrivilegeLimitation(87, 1314) || IsHostedRunnerPrivilegeLimitation(1314, 87))
            throw new InvalidOperationException("Mixed native errors passed privilege-skip classification.");

        bool rejected = false;
        try { NewIsolationArguments("fixture.exe", new string('x', 1024)); }
        catch (ArgumentOutOfRangeException) { rejected = true; }
        if (!rejected) throw new InvalidOperationException("Oversized command line accepted.");
        rejected = false;
        try { NewIsolationArguments("fixture.exe", ""); } catch (ArgumentException) { rejected = true; }
        if (!rejected) throw new InvalidOperationException("Empty arguments accepted.");
        rejected = false;
        try { NewIsolationArguments("fixture.exe", "bad\0argument"); } catch (ArgumentException) { rejected = true; }
        if (!rejected) throw new InvalidOperationException("Malformed arguments accepted.");
        ProcessArguments spaced = NewIsolationArguments("C:\\Program Files\\Fixture\\probe.exe", "--fixture");
        if (!spaced.CommandLine.ToString().StartsWith("\"C:\\Program Files\\Fixture\\probe.exe\" ", StringComparison.Ordinal))
            throw new InvalidOperationException("Executable path with spaces was not quoted.");
        string quotedExecutable = QuoteWindowsArgument("fixture.exe");
        int maximumArgumentLength = CreateProcessWithTokenCommandLimit - 1 - quotedExecutable.Length - 1;
        ProcessArguments boundary = NewIsolationArguments("fixture.exe", new string('a', maximumArgumentLength));
        if (boundary.CommandLine.Length + 1 != CreateProcessWithTokenCommandLimit)
            throw new InvalidOperationException("Assembled command line did not accept the exact terminating-null boundary.");
        rejected = false;
        try { NewIsolationArguments("fixture.exe", new string('a', maximumArgumentLength + 1)); }
        catch (ArgumentOutOfRangeException) { rejected = true; }
        if (!rejected) throw new InvalidOperationException("Assembled command line exceeded the terminating-null boundary.");
        if (QuoteWindowsArgument("value\\") != "\"value\\\\\"" ||
            QuoteWindowsArgument("a\"b") != "\"a\\\"b\"")
            throw new InvalidOperationException("Windows argument quote/backslash escaping regression.");
        int nativeAttempts = 0;
        bool acquisitionRejected = false;
        try
        {
            ExecuteWithTemporaryPrivileges(
                () => { throw new Win32Exception(5, "synthetic OpenProcessToken failure"); },
                () => InvokeWithFallback("fixture.exe", "--fixture",
                    args => { nativeAttempts++; return false; },
                    args => { nativeAttempts++; return false; },
                    () => 5, out firstError, out fallbackError),
                () => { });
        }
        catch (Win32Exception ex) { acquisitionRejected = ex.NativeErrorCode == 5; }
        if (!acquisitionRejected || nativeAttempts != 0)
            throw new InvalidOperationException("Failed privilege-scope acquisition invoked a process-creation delegate.");
        int oversizedNativeCalls = 0;
        rejected = false;
        try
        {
            InvokeWithFallback("fixture.exe", new string('x', CreateProcessWithTokenCommandLimit),
                args => { oversizedNativeCalls++; return false; },
                args => { oversizedNativeCalls++; return false; },
                () => 87, out firstError, out fallbackError);
        }
        catch (ArgumentOutOfRangeException) { rejected = true; }
        if (!rejected || oversizedNativeCalls != 0)
            throw new InvalidOperationException("Oversized assembled command line reached a native process delegate.");
        Console.WriteLine("TestIsolationArguments fallback, acquisition gate and bounded-command regressions PASS (synthetic)");
    }

    private sealed class IsolationProcessCreationException : Win32Exception
    {
        public readonly string ApiPhase;
        public readonly int WithTokenError;
        public readonly int AsUserError;
        public IsolationProcessCreationException(string phase, int withTokenError, int asUserError)
            : base(asUserError, phase + " process creation failed: CreateProcessWithTokenW=" +
                withTokenError + " (0x" + unchecked((uint)withTokenError).ToString("X8") +
                "); CreateProcessAsUserW=" + asUserError + " (0x" + unchecked((uint)asUserError).ToString("X8") + ")")
        {
            ApiPhase = phase;
            WithTokenError = withTokenError;
            AsUserError = asUserError;
            Data["ApiPhase"] = phase;
            Data["WithTokenError"] = withTokenError;
            Data["AsUserError"] = asUserError;
        }
    }

    private static string ClassifyPrivilege(bool present, uint attributes)
    {
        if (!present) return "absent";
        return (attributes & 2) != 0 ? "enabled" : "disabled";
    }

    public static void TestPrivilegeClassifications()
    {
        if (ClassifyPrivilege(false, 0) != "absent" ||
            ClassifyPrivilege(true, 0) != "disabled" ||
            ClassifyPrivilege(true, 1) != "disabled" ||
            ClassifyPrivilege(true, 2) != "enabled" ||
            ClassifyPrivilege(true, 3) != "enabled")
            throw new InvalidOperationException("Privilege classification regression.");
        Console.WriteLine("Isolation probe privilege classification regression passed.");
    }

    private static bool ReadPrivilege(IntPtr token, LUID luid, out uint attributes)
    {
        attributes = 0;
        int size;
        bool sized = GetTokenInformation(token, 3, IntPtr.Zero, 0, out size);
        int error = Marshal.GetLastWin32Error();
        if (sized || error != 122 || size < 4 || size > 1048576)
            throw new InvalidOperationException("Token privilege size query failed: " + error);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            int returned;
            bool ok = GetTokenInformation(token, 3, buffer, size, out returned);
            error = Marshal.GetLastWin32Error();
            if (!ok || returned < 4 || returned > size)
                throw new InvalidOperationException("Token privilege query failed: " + error);
            int count = Marshal.ReadInt32(buffer);
            if (count < 0 || count > (returned - 4) / 12)
                throw new InvalidOperationException("Invalid token privilege count.");
            bool found = false;
            for (int i = 0; i < count; i++)
            {
                int offset = 4 + 12 * i;
                if (unchecked((uint)Marshal.ReadInt32(buffer, offset)) != luid.LowPart ||
                    Marshal.ReadInt32(buffer, offset + 4) != luid.HighPart) continue;
                if (found) throw new InvalidOperationException("Duplicate token privilege.");
                found = true;
                attributes = unchecked((uint)Marshal.ReadInt32(buffer, offset + 8));
            }
            return found;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private sealed class ProbePrivilegeScope : IDisposable
    {
        private readonly LifetimeOwner owner;
        private readonly int creatingThreadId;
        private IntPtr token;
        private enum DisposalState { Active, Disposing, Disposed, Uncertain }
        private DisposalState disposalState = DisposalState.Active;
        private readonly System.Collections.Generic.List<TOKEN_PRIVILEGES> restore = new System.Collections.Generic.List<TOKEN_PRIVILEGES>();
        private readonly RestoreOne restoreOne;
        private readonly CloseOne closeOne;
        private delegate int RestoreOne(TOKEN_PRIVILEGES original);
        private delegate int CloseOne(IntPtr handle);

        private static IntPtr RequireAcquiredToken(LifetimeOwner lifetime, bool opened, IntPtr acquiredToken,
            int nativeError, Action releaseOwnership)
        {
            if (opened && acquiredToken != IntPtr.Zero) return acquiredToken;
            Exception acquisitionFailure = new Win32Exception(nativeError,
                "OpenProcessToken failed; privilege enablement and process creation are prohibited.");
            try { releaseOwnership(); }
            catch (Exception cleanupFailure)
            {
                lifetime.PoisonToken(acquiredToken);
                throw new AggregateException("Token acquisition and scope ownership cleanup both failed.",
                    acquisitionFailure, cleanupFailure);
            }
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(acquisitionFailure).Throw();
            throw acquisitionFailure;
        }

        public ProbePrivilegeScope(LifetimeOwner lifetime)
        {
            owner = lifetime;
            creatingThreadId = System.Threading.Thread.CurrentThread.ManagedThreadId;
            owner.EnterScope();
            bool opened = OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8, out token);
            int error = Marshal.GetLastWin32Error();
            token = RequireAcquiredToken(owner, opened, token, error, owner.ExitScope);
            restoreOne = RestoreNativePrivilege;
            closeOne = CloseNativeToken;
            try { foreach (string name in ProbePrivileges) Enable(name); }
            catch (Exception initializationFailure)
            {
                Exception preserved = PreserveInitializationFailure(initializationFailure, Dispose);
                if (preserved != initializationFailure) throw preserved;
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(initializationFailure).Throw();
                throw;
            }
        }

        private ProbePrivilegeScope(LifetimeOwner lifetime, IntPtr ownedToken, RestoreOne restoreOperation, CloseOne closeOperation)
            : this(lifetime, ownedToken, restoreOperation, closeOperation, () => { })
        {
        }

        private ProbePrivilegeScope(LifetimeOwner lifetime, IntPtr ownedToken, RestoreOne restoreOperation,
            CloseOne closeOperation, Action initialize)
        {
            owner = lifetime;
            creatingThreadId = System.Threading.Thread.CurrentThread.ManagedThreadId;
            owner.EnterScope();
            token = ownedToken;
            restoreOne = restoreOperation;
            closeOne = closeOperation;
            restore.Add(new TOKEN_PRIVILEGES());
            try { initialize(); }
            catch (Exception initializationFailure)
            {
                Exception preserved = PreserveInitializationFailure(initializationFailure, Dispose);
                if (preserved != initializationFailure) throw preserved;
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(initializationFailure).Throw();
                throw;
            }
        }

        private int RestoreNativePrivilege(TOKEN_PRIVILEGES original)
        {
            TOKEN_PRIVILEGES requested = original;
            requested.Privileges.Attributes &= 2;
            bool ok = AdjustTokenPrivileges(token, false, ref requested, 0, IntPtr.Zero, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!ok) return error == 0 ? -1 : error;
            if (error != 0) return error;
            uint actual;
            if (!ReadPrivilege(token, original.Privileges.Luid, out actual) ||
                (actual & 2) != (original.Privileges.Attributes & 2)) return -1;
            return 0;
        }

        private int CloseNativeToken(IntPtr handle)
        {
            return CaptureNativeFailure(() => CloseHandle(handle), () => Marshal.GetLastWin32Error());
        }

        private void Enable(string name)
        {
            LUID luid;
            bool lookedUp = LookupPrivilegeValue(null, name, out luid);
            int error = Marshal.GetLastWin32Error();
            if (!lookedUp) { ReportPrivilege(name, "lookup-failed", error); return; }
            uint attributes;
            bool present = ReadPrivilege(token, luid, out attributes);
            string status = ClassifyPrivilege(present, attributes);
            if (!present) { ReportPrivilege(name, status, 0); return; }
            if (status == "enabled") { ReportPrivilege(name, "already-enabled", 0); return; }
            ReportPrivilege(name, "present-disabled", 0);
            TOKEN_PRIVILEGES original = new TOKEN_PRIVILEGES();
            original.PrivilegeCount = 1;
            original.Privileges.Luid = luid;
            original.Privileges.Attributes = attributes;
            restore.Add(original);
            TOKEN_PRIVILEGES requested = original;
            requested.Privileges.Attributes = 2;
            bool adjusted = AdjustTokenPrivileges(token, false, ref requested, 0, IntPtr.Zero, IntPtr.Zero);
            error = Marshal.GetLastWin32Error();
            if (!adjusted) { ReportPrivilege(name, "adjustment-failed", error); return; }
            if (error == 1300) { ReportPrivilege(name, "not-all-assigned", error); return; }
            if (error != 0) { ReportPrivilege(name, "unexpected-adjustment-status", error); return; }
            uint actual;
            if (!ReadPrivilege(token, luid, out actual) || (actual & 2) == 0)
                throw new InvalidOperationException("Privilege adjustment could not be confirmed: " + name);
            ReportPrivilege(name, "enabled-confirmed", 0);
        }

        private static System.Collections.Generic.List<Exception> RestorePrivilegeState(
            LifetimeOwner lifetime, IntPtr handle, System.Collections.Generic.List<TOKEN_PRIVILEGES> entries,
            RestoreOne restoreOperation, CloseOne closeOperation, out bool closed)
        {
            var failures = new System.Collections.Generic.List<Exception>();
            closed = false;
            for (int i = entries.Count - 1; i >= 0; i--)
            {
                int error;
                try { error = restoreOperation(entries[i]); }
                catch (Exception ex) { failures.Add(ex); continue; }
                if (error != 0) failures.Add(new Win32Exception(error < 0 ? 0 : error, "Privilege restoration could not be confirmed."));
            }
            if (failures.Count != 0) { lifetime.PoisonToken(handle); return failures; }
            int closeError;
            try { closeError = closeOperation(handle); }
            catch (Exception ex) { closeError = -1; failures.Add(ex); }
            if (closeError != 0)
            {
                if (failures.Count == 0) failures.Add(new Win32Exception(closeError < 0 ? 0 : closeError, "Privilege token close failed; handle disposition is uncertain."));
                lifetime.PoisonToken(handle);
                return failures;
            }
            closed = true;
            lifetime.ConfirmTokenCleanup(handle);
            return failures;
        }

        public void Dispose()
        {
            if (disposalState != DisposalState.Active)
                throw new InvalidOperationException("Privilege scope disposal is irreversible; state=" + disposalState + ".");
            if (System.Threading.Thread.CurrentThread.ManagedThreadId != creatingThreadId)
            {
                disposalState = DisposalState.Uncertain;
                owner.PoisonToken(token);
                throw new InvalidOperationException("Privilege scope must be restored on its creating thread; owner lifetime poisoned.");
            }
            disposalState = DisposalState.Disposing;
            if (token == IntPtr.Zero)
            {
                owner.ExitScope();
                disposalState = DisposalState.Disposed;
                return;
            }
            bool closed;
            var failures = RestorePrivilegeState(owner, token, restore, restoreOne, closeOne, out closed);
            if (closed)
            {
                token = IntPtr.Zero;
                owner.ExitScope();
                disposalState = DisposalState.Disposed;
            }
            else
            {
                disposalState = DisposalState.Uncertain;
            }
            if (failures.Count != 0)
                throw new AggregateException("Isolation probe privilege restoration uncertain; owner lifetime poisoned.", failures);
            Console.WriteLine("Isolation probe privilege restoration confirmed.");
        }

        public static void TestFailureInjection()
        {
            var acquisitionOwner = new LifetimeOwner();
            acquisitionOwner.EnterScope();
            int releases = 0, processCreations = 0, postCreation = 0;
            Exception acquisitionFailure = null;
            try
            {
                ExecuteWithTemporaryPrivileges(() =>
                {
                    RequireAcquiredToken(acquisitionOwner, false, IntPtr.Zero, 5, () =>
                    {
                        releases++;
                        acquisitionOwner.ExitScope();
                    });
                    throw new InvalidOperationException("Unreachable after failed token acquisition.");
                }, () => processCreations++, () => postCreation++);
            }
            catch (Exception ex) { acquisitionFailure = ex; }
            var nativeAcquisition = acquisitionFailure as Win32Exception;
            if (nativeAcquisition == null || nativeAcquisition.NativeErrorCode != 5 ||
                releases != 1 || acquisitionOwner.ScopeActive || acquisitionOwner.Poisoned ||
                processCreations != 0 || postCreation != 0)
                throw new InvalidOperationException("Token acquisition failure did not preserve its native error, release scope exactly once, and block process creation.");
            acquisitionOwner.RequireAdmission();
            bool doubleReleaseRejected = false;
            try { acquisitionOwner.ExitScope(); } catch (InvalidOperationException) { doubleReleaseRejected = true; }
            if (!doubleReleaseRejected)
                throw new InvalidOperationException("Failed acquisition permitted a second scope release.");
            acquisitionOwner.EnterScope();
            acquisitionOwner.ExitScope();
            Console.WriteLine("TestPrivilegeScope token-acquisition-failure PASS (synthetic)");

            var cleanupFailureOwner = new LifetimeOwner();
            cleanupFailureOwner.EnterScope();
            int cleanupProcessCreations = 0, cleanupPostCreation = 0;
            var cleanupNativeError = new Win32Exception(5, "synthetic OpenProcessToken failure");
            var cleanupError = new InvalidOperationException("synthetic scope ownership release failure");
            Exception acquisitionCleanupFailure = null;
            try
            {
                ExecuteWithTemporaryPrivileges(() =>
                {
                    RequireAcquiredToken(cleanupFailureOwner, false, IntPtr.Zero, cleanupNativeError.NativeErrorCode,
                        () => { throw cleanupError; });
                    throw new InvalidOperationException("Unreachable after failed acquisition cleanup.");
                }, () => cleanupProcessCreations++, () => cleanupPostCreation++);
            }
            catch (Exception ex) { acquisitionCleanupFailure = ex; }
            var cleanupAggregate = acquisitionCleanupFailure as AggregateException;
            if (cleanupAggregate == null || cleanupAggregate.InnerExceptions.Count != 2 ||
                !(cleanupAggregate.InnerExceptions[0] is Win32Exception) ||
                ((Win32Exception)cleanupAggregate.InnerExceptions[0]).NativeErrorCode != 5 ||
                cleanupAggregate.InnerExceptions[1] != cleanupError || !cleanupFailureOwner.Poisoned ||
                !cleanupFailureOwner.ScopeActive || !cleanupFailureOwner.UncertainTokens.Contains(IntPtr.Zero) ||
                cleanupProcessCreations != 0 || cleanupPostCreation != 0)
                throw new InvalidOperationException("Acquisition cleanup failure lost either error, failed to poison ownership, or permitted process creation.");
            bool cleanupAdmissionRejected = false;
            try { cleanupFailureOwner.RequireAdmission(); }
            catch (InvalidOperationException) { cleanupAdmissionRejected = true; }
            if (!cleanupAdmissionRejected)
                throw new InvalidOperationException("Owner admitted new work after uncertain acquisition cleanup.");
            Console.WriteLine("TestPrivilegeScope token-acquisition-cleanup-failure PASS (synthetic)");

            var primary = new InvalidOperationException("synthetic process-creation failure");
            var restoration = new InvalidOperationException("synthetic privilege-restoration failure");
            Exception combined = null;
            try
            {
                ExecuteWithTemporaryPrivileges(
                    () => new TestDisposable(() => { throw restoration; }),
                    () => { throw primary; },
                    () => { throw new InvalidOperationException("Wait must not run after failed cleanup."); });
            }
            catch (Exception ex) { combined = ex; }
            var aggregate = combined as AggregateException;
            if (aggregate == null || aggregate.InnerExceptions.Count != 2 ||
                aggregate.InnerExceptions[0] != primary || aggregate.InnerExceptions[1] != restoration ||
                string.IsNullOrEmpty(primary.StackTrace))
                throw new InvalidOperationException("Creation and restoration failures or original stack were not preserved.");

            var initializationOwner = new LifetimeOwner();
            var initializationFailure = new InvalidOperationException("synthetic constructor initialization failure");
            Exception constructorFailure = null;
            try
            {
                new ProbePrivilegeScope(initializationOwner, new IntPtr(500),
                    entry => 5, handle => 0, () => { throw initializationFailure; });
            }
            catch (Exception ex) { constructorFailure = ex; }
            var constructorAggregate = constructorFailure as AggregateException;
            if (constructorAggregate == null || constructorAggregate.InnerExceptions.Count != 2 ||
                constructorAggregate.InnerExceptions[0] != initializationFailure ||
                initializationFailure.StackTrace == null || !initializationOwner.Poisoned ||
                !initializationOwner.ScopeActive || !initializationOwner.UncertainTokens.Contains(new IntPtr(500)))
                throw new InvalidOperationException("Constructor initialization and restoration failures or original stack were not preserved.");

            var failedOwner = new LifetimeOwner();
            var failedScope = new ProbePrivilegeScope(failedOwner, new IntPtr(501), entry => 5, handle => 0);
            bool failed = false;
            try { failedScope.Dispose(); } catch (AggregateException) { failed = true; }
            if (!failed || !failedOwner.Poisoned || !failedOwner.ScopeActive)
                throw new InvalidOperationException("Actual scope restoration failure did not poison and retain ownership.");
            bool retryRejected = false;
            try { failedScope.Dispose(); } catch (InvalidOperationException) { retryRejected = true; }
            if (!retryRejected || !failedOwner.UncertainTokens.Contains(new IntPtr(501)))
                throw new InvalidOperationException("Restoration failure permitted disposal retry or lost token ownership.");
            bool rejected = false;
            try { failedOwner.RequireAdmission(); } catch (InvalidOperationException) { rejected = true; }
            if (!rejected) throw new InvalidOperationException("Admission succeeded after actual scope restoration failure.");
            rejected = false;
            try { new ProbePrivilegeScope(failedOwner, new IntPtr(503), entry => 0, handle => 0); }
            catch (InvalidOperationException) { rejected = true; }
            if (!rejected) throw new InvalidOperationException("Poisoned scope owner admitted a subsequent scope.");

            var closeOwner = new LifetimeOwner();
            var closeScope = new ProbePrivilegeScope(closeOwner, new IntPtr(502), entry => 0, handle => 5);
            failed = false;
            try { closeScope.Dispose(); } catch (AggregateException) { failed = true; }
            if (!failed || !closeOwner.Poisoned || !closeOwner.ScopeActive)
                throw new InvalidOperationException("Actual token-close failure did not poison and retain ownership.");
            retryRejected = false;
            try { closeScope.Dispose(); } catch (InvalidOperationException) { retryRejected = true; }
            if (!retryRejected || !closeOwner.UncertainTokens.Contains(new IntPtr(502)))
                throw new InvalidOperationException("Token-close failure permitted retry or lost uncertain handle ownership.");

            var wrongThreadOwner = new LifetimeOwner();
            var wrongThreadScope = new ProbePrivilegeScope(wrongThreadOwner, new IntPtr(504), entry => 0, handle => 0);
            Exception wrongThreadFailure = null;
            var thread = new System.Threading.Thread(() =>
            {
                try { wrongThreadScope.Dispose(); }
                catch (Exception ex) { wrongThreadFailure = ex; }
            });
            thread.Start();
            thread.Join();
            if (wrongThreadFailure == null || !wrongThreadOwner.Poisoned || !wrongThreadOwner.ScopeActive)
                throw new InvalidOperationException("Wrong-thread disposal did not poison and retain the scope owner.");
            retryRejected = false;
            try { wrongThreadScope.Dispose(); } catch (InvalidOperationException) { retryRejected = true; }
            if (!retryRejected || !wrongThreadOwner.UncertainTokens.Contains(new IntPtr(504)))
                throw new InvalidOperationException("Wrong-thread disposal permitted retry or lost token ownership.");

            var overlapOwner = new LifetimeOwner();
            var outer = new ProbePrivilegeScope(overlapOwner, new IntPtr(505), entry => 0, handle => 0);
            rejected = false;
            try { new ProbePrivilegeScope(overlapOwner, new IntPtr(506), entry => 0, handle => 0); }
            catch (InvalidOperationException) { rejected = true; }
            if (!rejected) throw new InvalidOperationException("Overlapping or reentrant privilege scope was admitted.");
            outer.Dispose();
            overlapOwner.RequireAdmission();

            var recoveryOwner = new LifetimeOwner();
            var recoverableScope = new ProbePrivilegeScope(recoveryOwner, new IntPtr(507), entry => 0, handle => 0);
            recoverableScope.Dispose();
            retryRejected = false;
            try { recoverableScope.Dispose(); } catch (InvalidOperationException) { retryRejected = true; }
            if (!retryRejected) throw new InvalidOperationException("Successfully disposed scope accepted a second disposal attempt.");
            recoveryOwner.RequireAdmission();
            var reusedScope = new ProbePrivilegeScope(recoveryOwner, new IntPtr(508), entry => 0, handle => 0);
            reusedScope.Dispose();
            recoveryOwner.RequireAdmission();

            bool waited = false;
            ExecuteWithTemporaryPrivileges(
                () => new ProbePrivilegeScope(new LifetimeOwner(), new IntPtr(509), entry => 0, handle => 0),
                () => { },
                () => { waited = true; });
            if (!waited) throw new InvalidOperationException("Child wait was not gated on confirmed scope restoration.");
            waited = false;
            try
            {
                ExecuteWithTemporaryPrivileges(
                    () => new ProbePrivilegeScope(new LifetimeOwner(), new IntPtr(510), entry => 5, handle => 0),
                    () => { },
                    () => { waited = true; });
            }
            catch (AggregateException) { }
            if (waited) throw new InvalidOperationException("Child wait ran after uncertain scope restoration.");

            // Emergency termination/wait of an already-owned child is permitted;
            // it never releases the poisoned privilege scope or token ownership.
            var unwindOwner = new LifetimeOwner();
            var unwindScope = new ProbePrivilegeScope(unwindOwner, new IntPtr(512), entry => 5, handle => 0);
            try { unwindScope.Dispose(); } catch (AggregateException) { }
            var ownedHandles = new PROCESS_INFORMATION { hProcess = new IntPtr(601), hThread = new IntPtr(602) };
            var ownedChild = new OwnedChild(ownedHandles);
            int unwindWaits = 0, unwindTerminations = 0, unwindCloses = 0;
            Exception unwindFailure = null;
            CleanupChild(unwindOwner, ownedChild, (handle, milliseconds) =>
            {
                unwindWaits++;
                return milliseconds == 0 ? 258u : 0u;
            }, handle => { unwindTerminations++; return 0; },
            handle => { unwindCloses++; }, ref unwindFailure);
            if (unwindFailure != null || unwindWaits != 2 || unwindTerminations != 1 || unwindCloses != 2 ||
                !ownedChild.TerminationConfirmed || ownedChild.Handles.hProcess != IntPtr.Zero ||
                ownedChild.Handles.hThread != IntPtr.Zero || !unwindOwner.Poisoned ||
                !unwindOwner.ScopeActive || !unwindOwner.UncertainTokens.Contains(new IntPtr(512)))
                throw new InvalidOperationException("Emergency owned-child cleanup released or obscured poisoned scope ownership.");
            rejected = false;
            try { unwindOwner.RequireAdmission(); } catch (InvalidOperationException) { rejected = true; }
            if (!rejected) throw new InvalidOperationException("Emergency child cleanup rehabilitated poisoned owner.");
            Console.WriteLine("TestPrivilegeRestoration deterministic-failure-injection PASS (synthetic)");
        }
    }

    private sealed class TestDisposable : IDisposable
    {
        private readonly Action onDispose;
        public TestDisposable(Action callback) { onDispose = callback; }
        public void Dispose() { onDispose(); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    // Serial test owner only. Quarantine is terminal for this test host.
    private sealed class LifetimeOwner
    {
        public bool Poisoned;
        public bool ScopeActive;
        public readonly System.Collections.Generic.List<OwnedChild> Quarantine =
            new System.Collections.Generic.List<OwnedChild>();
        public readonly System.Collections.Generic.List<IntPtr> UncertainTokens =
            new System.Collections.Generic.List<IntPtr>();

        public void PoisonToken(IntPtr token)
        {
            Poisoned = true;
            if (!UncertainTokens.Contains(token)) UncertainTokens.Add(token);
        }

        public void ConfirmTokenCleanup(IntPtr token)
        {
            UncertainTokens.Remove(token);
        }

        public void EnterScope()
        {
            RequireAdmission();
            if (ScopeActive) throw new InvalidOperationException("Overlapping or reentrant privilege scopes are prohibited.");
            ScopeActive = true;
        }

        public void ExitScope()
        {
            if (!ScopeActive) throw new InvalidOperationException("Privilege scope ownership was already released.");
            ScopeActive = false;
        }

        public void RequireAdmission()
        {
            if (Poisoned || Quarantine.Count != 0 || UncertainTokens.Count != 0)
                throw new InvalidOperationException("Test process cleanup uncertain; owner lifetime is permanently poisoned.");
        }
    }

    private sealed class OwnedChild
    {
        public PROCESS_INFORMATION Handles;
        public bool TerminationConfirmed;
        public bool ProcessCloseUncertain;
        public bool ThreadCloseUncertain;
        public bool Quarantined;

        public OwnedChild(PROCESS_INFORMATION handles) { Handles = handles; }
    }

    private static readonly LifetimeOwner lifetimeOwner = new LifetimeOwner();

    private static uint WaitOwned(IntPtr process, uint milliseconds)
    {
        uint result = WaitForSingleObject(process, milliseconds);
        int error = Marshal.GetLastWin32Error();
        if (result == 0xffffffff) throw new Win32Exception(error, "Test child wait failed.");
        return result;
    }

    private static int TerminateOwned(IntPtr process)
    {
        bool ok = TerminateProcess(process, 124);
        int error = Marshal.GetLastWin32Error();
        return ok ? 0 : (error == 0 ? -1 : error);
    }

    private static void CloseOwned(IntPtr handle)
    {
        bool ok = CloseHandle(handle);
        int error = Marshal.GetLastWin32Error();
        if (!ok) throw new Win32Exception(error, "Test-owned handle close failed.");
    }

    private static Exception CombineFailure(Exception primary, Exception cleanup)
    {
        return primary == null ? cleanup : new AggregateException("Test operation and cleanup failed.", primary, cleanup);
    }

    private static Exception PreserveInitializationFailure(Exception initializationFailure, Action cleanup)
    {
        try { cleanup(); }
        catch (Exception cleanupFailure)
        {
            return new AggregateException("Privilege initialization and restoration both failed.",
                initializationFailure, cleanupFailure);
        }
        return initializationFailure;
    }

    private static int CaptureNativeFailure(Func<bool> nativeCall, Func<int> getLastError)
    {
        bool succeeded = nativeCall();
        int error = getLastError();
        return succeeded ? 0 : (error == 0 ? -1 : error);
    }

    private static void ExecuteWithTemporaryPrivileges(Func<IDisposable> scopeFactory, Action create, Action afterCreate)
    {
        IDisposable scope = scopeFactory();
        Exception primary = null;
        Exception cleanup = null;
        try { create(); }
        catch (Exception ex) { primary = ex; }
        try { scope.Dispose(); }
        catch (Exception ex) { cleanup = ex; }

        if (primary != null && cleanup != null)
            throw new AggregateException("Process creation and privilege restoration both failed.", primary, cleanup);
        if (primary != null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(primary).Throw();
            throw primary;
        }
        if (cleanup != null) throw cleanup;
        afterCreate();
    }

    private static void CreateWithTemporaryPrivileges(LifetimeOwner owner, Action create)
    {
        ExecuteWithTemporaryPrivileges(() => new ProbePrivilegeScope(owner), create, () => { });
    }

    private static void ConfirmTermination(OwnedChild child, Func<IntPtr, uint, uint> wait, Func<IntPtr, int> terminate)
    {
        if (child.Handles.hProcess == IntPtr.Zero)
            throw new InvalidOperationException("Missing owned process reference.");
        uint initial = wait(child.Handles.hProcess, 0);
        if (initial == 0) { child.TerminationConfirmed = true; return; }
        if (initial != 258) throw new InvalidOperationException("Initial process wait failed: " + initial);
        int requestError = terminate(child.Handles.hProcess);
        if (requestError != 0)
            Console.WriteLine("Test child termination request failed; native error=" + requestError);
        uint final;
        try { final = wait(child.Handles.hProcess, 10000); }
        catch (Exception ex)
        {
            if (requestError != 0) throw CombineFailure(new Win32Exception(requestError, "Test child termination request failed."), ex);
            throw;
        }
        if (final != 0)
            throw new InvalidOperationException("Test child termination unconfirmed; request error=" + requestError + "; wait=" + final);
        child.TerminationConfirmed = true;
        if (requestError != 0) Console.WriteLine("Test child exit independently confirmed despite termination request failure.");
    }

    private static void CleanupChild(LifetimeOwner owner, OwnedChild child, Func<IntPtr, uint, uint> wait,
        Func<IntPtr, int> terminate, Action<IntPtr> close, ref Exception failure)
    {
        if (child.Quarantined)
        {
            failure = CombineFailure(failure, new InvalidOperationException("Quarantined child cannot be retried."));
            return;
        }
        try
        {
            if (!child.TerminationConfirmed) ConfirmTermination(child, wait, terminate);
            if (child.Handles.hThread != IntPtr.Zero)
            {
                child.ThreadCloseUncertain = true;
                close(child.Handles.hThread);
                child.Handles.hThread = IntPtr.Zero;
                child.ThreadCloseUncertain = false;
            }
            if (child.Handles.hProcess != IntPtr.Zero)
            {
                child.ProcessCloseUncertain = true;
                close(child.Handles.hProcess);
                child.Handles.hProcess = IntPtr.Zero;
                child.ProcessCloseUncertain = false;
            }
        }
        catch (Exception ex)
        {
            // Never retry a close whose disposition is uncertain. Retain the
            // reference and state for diagnosis, not for arbitrary PID recovery.
            child.Quarantined = true;
            owner.Poisoned = true;
            owner.Quarantine.Add(child);
            failure = CombineFailure(failure, ex);
        }
    }

    private static void CleanupOwned(ref PROCESS_INFORMATION process, ref Exception failure)
    {
        if (process.hProcess == IntPtr.Zero && process.hThread == IntPtr.Zero) return;
        var child = new OwnedChild(process);
        CleanupChild(lifetimeOwner, child, WaitOwned, TerminateOwned, CloseOwned, ref failure);
        // Ownership has moved to the child record, retained by quarantine on failure.
        process = new PROCESS_INFORMATION();
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessW")]
    private static extern bool CreateInertProcess(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment, string directory,
        ref STARTUPINFO startup, out PROCESS_INFORMATION process);

    private static void TestInertChild(string arguments, int expected, bool timeout)
    {
        lifetimeOwner.RequireAdmission();
        string executable = System.IO.Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        STARTUPINFO startup = new STARTUPINFO();
        startup.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION process;
        bool created = CreateInertProcess(executable, new StringBuilder("\"" + executable + "\" -NoProfile -NonInteractive -Command " + arguments),
            IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, Environment.SystemDirectory, ref startup, out process);
        int error = Marshal.GetLastWin32Error();
        if (!created) throw new Win32Exception(error, "Inert child creation failed.");
        Exception failure = null;
        try
        {
            uint result = WaitOwned(process.hProcess, timeout ? 0u : 20000u);
            if (timeout && result != 258) throw new InvalidOperationException("Inert timeout control did not remain active.");
            if (!timeout)
            {
                uint code;
                if (result != 0) throw new InvalidOperationException("Inert child exit unconfirmed.");
                if (!GetExitCodeProcess(process.hProcess, out code))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Inert exit code query failed.");
                if (code != (uint)expected) throw new InvalidOperationException("Inert child exit mismatch.");
            }
        }
        catch (Exception ex) { failure = ex; throw; }
        finally
        {
            Exception cleanup = null;
            CleanupOwned(ref process, ref cleanup);
            if (cleanup != null) throw CombineFailure(failure, cleanup);
        }
    }

    private static void TestOwnershipCase(string name, uint initial, uint final, int requestError, int failedClose, bool expectFailure)
    {
        var owner = new LifetimeOwner();
        owner.RequireAdmission();
        var handles = new PROCESS_INFORMATION();
        handles.hProcess = new IntPtr(101);
        handles.hThread = new IntPtr(102);
        var child = new OwnedChild(handles);
        int waits = 0, requests = 0, closes = 0;
        Exception failure = null;
        var primary = new TimeoutException("Synthetic primary failure.");
        if (expectFailure) failure = primary;
        CleanupChild(owner, child, (handle, ms) => {
            if (handle != handles.hProcess) throw new Exception("Unexpected wait ownership.");
            uint value = waits++ == 0 ? initial : final;
            if (value == 0xffffffff) throw new Win32Exception(6, "Synthetic wait failure.");
            return value;
        }, handle => {
            if (handle != handles.hProcess) throw new Exception("Unexpected termination ownership.");
            requests++;
            return requestError;
        }, handle => {
            closes++;
            if (handle.ToInt64() == failedClose) throw new Win32Exception(6, "Synthetic close failure.");
            if (handle != handles.hProcess && handle != handles.hThread) throw new Exception("Unexpected close ownership.");
        }, ref failure);
        if (expectFailure)
        {
            var combined = failure as AggregateException;
            if (!owner.Poisoned || owner.Quarantine.Count != 1 || owner.Quarantine[0] != child ||
                !child.Quarantined || child.Handles.hProcess != handles.hProcess ||
                combined == null || combined.InnerExceptions[0] != primary)
                throw new Exception("Quarantine or dual failure not preserved.");
            if (!child.TerminationConfirmed && (closes != 0 || child.Handles.hThread != handles.hThread))
                throw new Exception("Unconfirmed process lost ownership.");
            if (failedClose == 102 && (!child.ThreadCloseUncertain || closes != 1))
                throw new Exception("Thread close uncertainty not retained.");
            if (failedClose == 101 && (!child.ProcessCloseUncertain || child.Handles.hThread != IntPtr.Zero || closes != 2))
                throw new Exception("Process close uncertainty not retained.");
            bool rejected = false;
            try { owner.RequireAdmission(); }
            catch (InvalidOperationException) { rejected = true; }
            if (!rejected) throw new Exception("Poisoned owner admitted.");
            int previousCloses = closes;
            CleanupChild(owner, child, (handle, ms) => { throw new Exception("Unexpected retry."); },
                handle => { throw new Exception("Unexpected retry."); }, handle => { closes++; }, ref failure);
            if (closes != previousCloses) throw new Exception("Quarantined handle retried.");
        }
        else
        {
            if (failure != null || owner.Poisoned || !child.TerminationConfirmed ||
                child.Handles.hProcess != IntPtr.Zero || child.Handles.hThread != IntPtr.Zero || closes != 2)
                throw new Exception("Confirmed cleanup failed.");
            owner.RequireAdmission();
        }
        if (requests != (initial == 258 ? 1 : 0)) throw new Exception("Termination request count mismatch.");
        Console.WriteLine("TestChildOwnership " + name + " PASS (synthetic)");
    }

    public static void TestFailureInjection()
    {
        ProbePrivilegeScope.TestFailureInjection();
    }

    public static void TestChildLifetime()
    {
        TestOwnershipCase("already-exited", 0, 0, 0, 0, false);
        TestOwnershipCase("natural-exit-race", 258, 0, 5, 0, false);
        TestOwnershipCase("termination-confirmed", 258, 0, 0, 0, false);
        TestOwnershipCase("termination-timeout", 258, 258, 0, 0, true);
        TestOwnershipCase("request-failed-timeout", 258, 258, 5, 0, true);
        TestOwnershipCase("initial-wait-failure", 0xffffffff, 0, 0, 0, true);
        TestOwnershipCase("final-wait-failure", 258, 0xffffffff, 5, 0, true);
        TestOwnershipCase("thread-close-failure", 0, 0, 0, 102, true);
        TestOwnershipCase("process-close-failure", 0, 0, 0, 101, true);
        TestInertChild("\"exit 0\"", 0, false);
        Console.WriteLine("TestChildLifetime ordinary-exit PASS");
        TestInertChild("\"Start-Sleep -Seconds 30\"", 0, true);
        Console.WriteLine("TestChildLifetime timeout-confirmed PASS");
        TestInertChild("\"exit 23\"", 23, false);
        Console.WriteLine("TestChildLifetime unexpected-exit PASS");
        TestInertChild("\"exit 0\"", 0, false);
        Console.WriteLine("TestChildLifetime subsequent-exit PASS");
    }

    public static int Run(string user, string domain, string password, string executable, string arguments, string workingDirectory)
    {
        lifetimeOwner.RequireAdmission();
        PROCESS_INFORMATION process = new PROCESS_INFORMATION();
        Exception failure = null;
        IntPtr token;
        if (!LogonUser(user, domain, password, 2, 0, out token))
        {
            int error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, "LogonUser failed for the isolated test identity.");
        }
        try
        {
            const uint CREATE_NO_WINDOW = 0x08000000;
            int exitCode = 0;
            ExecuteWithTemporaryPrivileges(() => new ProbePrivilegeScope(lifetimeOwner), () =>
            {
                int tokenError, userError;
                bool created = InvokeWithFallback(executable, arguments,
                    args => CreateProcessWithTokenW(token, 0, executable, args.CommandLine, CREATE_NO_WINDOW,
                        IntPtr.Zero, workingDirectory, ref args.Startup, out process),
                    args => CreateProcessAsUserW(token, executable, args.CommandLine, IntPtr.Zero, IntPtr.Zero, false,
                        CREATE_NO_WINDOW, IntPtr.Zero, workingDirectory, ref args.Startup, out process),
                    () => Marshal.GetLastWin32Error(), out tokenError, out userError);
                if (!created) throw new IsolationProcessCreationException("isolated-identity", tokenError, userError);
            }, () =>
            {
                uint wait = WaitOwned(process.hProcess, 120000);
                if (wait != 0) throw new TimeoutException("Isolated identity process did not exit within 120 seconds.");
                uint code;
                if (!GetExitCodeProcess(process.hProcess, out code))
                {
                    int error = Marshal.GetLastWin32Error();
                    throw new Win32Exception(error, "GetExitCodeProcess failed for the isolated test identity.");
                }
                exitCode = checked((int)code);
            });
            return exitCode;
        }
        catch (Exception ex) { failure = ex; throw; }
        finally
        {
            Exception cleanup = null;
            CleanupOwned(ref process, ref cleanup);
            if (token != IntPtr.Zero)
            {
                bool closed = CloseHandle(token);
                int error = Marshal.GetLastWin32Error();
                if (!closed)
                {
                    lifetimeOwner.PoisonToken(token);
                    cleanup = CombineFailure(cleanup, new Win32Exception(error, "Test token close failed."));
                }
            }
            if (cleanup != null) throw CombineFailure(failure, cleanup);
        }
    }

    public static int RunDifferentSession(string user, string domain, string password,
        string targetExecutable, string targetArguments, string probeExecutable, string probeArguments,
        string workingDirectory, string evidencePath)
    {
        lifetimeOwner.RequireAdmission();
        Exception failure = null;
        IntPtr firstToken = IntPtr.Zero, secondToken = IntPtr.Zero;
        PROCESS_INFORMATION target = new PROCESS_INFORMATION();
        PROCESS_INFORMATION probe = new PROCESS_INFORMATION();
        try
        {
            if (!LogonUser(user, domain, password, 2, 0, out firstToken))
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, "First service-account logon failed.");
            }
            if (!LogonUser(user, domain, password, 2, 0, out secondToken))
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, "Second service-account logon failed.");
            }
            CreateWithTemporaryPrivileges(lifetimeOwner, () =>
            {
                int tokenError, userError;
                bool created = InvokeWithFallback(targetExecutable, targetArguments,
                    args => CreateProcessWithTokenW(firstToken, 0, targetExecutable, args.CommandLine, 0x08000000,
                        IntPtr.Zero, workingDirectory, ref args.Startup, out target),
                    args => CreateProcessAsUserW(firstToken, targetExecutable, args.CommandLine, IntPtr.Zero, IntPtr.Zero, false,
                        0x08000000, IntPtr.Zero, workingDirectory, ref args.Startup, out target),
                    () => Marshal.GetLastWin32Error(), out tokenError, out userError);
                if (!created) throw new IsolationProcessCreationException("first-session", tokenError, userError);
            });

            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE", "1");
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_TARGET_PID", target.dwProcessId.ToString());
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_EXPECTED_IMAGE", targetExecutable);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_EVIDENCE", evidencePath);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_BOUNDARY", "session");
            CreateWithTemporaryPrivileges(lifetimeOwner, () =>
            {
                int tokenError, userError;
                bool created = InvokeWithFallback(probeExecutable, probeArguments,
                    args => CreateProcessWithTokenW(secondToken, 0, probeExecutable, args.CommandLine, 0x08000000,
                        IntPtr.Zero, workingDirectory, ref args.Startup, out probe),
                    args => CreateProcessAsUserW(secondToken, probeExecutable, args.CommandLine, IntPtr.Zero, IntPtr.Zero, false,
                        0x08000000, IntPtr.Zero, workingDirectory, ref args.Startup, out probe),
                    () => Marshal.GetLastWin32Error(), out tokenError, out userError);
                if (!created) throw new IsolationProcessCreationException("second-session-validator", tokenError, userError);
            });

            uint wait = WaitOwned(probe.hProcess, 120000);
            if (wait != 0) throw new TimeoutException("Second-session wd-agent validator timed out.");
            uint exitCode;
            if (!GetExitCodeProcess(probe.hProcess, out exitCode))
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, "Could not read second-session validator exit code.");
            }
            return checked((int)exitCode);
        }
        catch (Exception ex) { failure = ex; throw; }
        finally
        {
            Exception cleanup = null;
            CleanupOwned(ref probe, ref cleanup);
            CleanupOwned(ref target, ref cleanup);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE", null);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_TARGET_PID", null);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_EXPECTED_IMAGE", null);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_EVIDENCE", null);
            Environment.SetEnvironmentVariable("WEDECENT_IDENTITY_PROBE_BOUNDARY", null);
            foreach (IntPtr handle in new IntPtr[] { firstToken, secondToken })
            {
                if (handle != IntPtr.Zero)
                {
                    bool closed = CloseHandle(handle);
                    int error = Marshal.GetLastWin32Error();
                    if (!closed)
                    {
                        lifetimeOwner.PoisonToken(handle);
                        cleanup = CombineFailure(cleanup, new Win32Exception(error, "Test token close failed."));
                    }
                }
            }
            if (cleanup != null) throw CombineFailure(failure, cleanup);
        }
    }
}
'@
    }
    [WeDecentIdentityProcess]::TestPrivilegeClassifications()
    [WeDecentIdentityProcess]::TestIsolationArguments()
    [WeDecentIdentityProcess]::TestFailureInjection()
    [WeDecentIdentityProcess]::TestChildLifetime()
    function Invoke-ServiceIdentityIsolationProbe {
        param([string]$EvidencePath, [string]$JournalPath, [string]$ExpectedSid)
        [IO.File]::WriteAllText($EvidencePath, '')
        Set-TestTrustedAcl -Path $EvidencePath -ExtraSids @($ExpectedSid)
        $evidenceLiteral = $EvidencePath.Replace("'", "''")
        $journalLiteral = $JournalPath.Replace("'", "''")
        $sidLiteral = $ExpectedSid.Replace("'", "''")
        $probe = @(
            '$i=[Security.Principal.WindowsIdentity]::GetCurrent();$s=$i.User.Value'
            '$l=@($i.Groups|%{$_.Value}|?{$_ -like ''S-1-5-5-*''}|select -First 1)'
            "if (`$s -ne '$sidLiteral' -or `$l.Count -ne 1) { exit 20 }"
            "[IO.File]::WriteAllText('$evidenceLiteral', (`$s + '|' + `$l[0]))"
            "try { [IO.File]::AppendAllText('$journalLiteral', 'unauthorized mutation'); exit 0 }"
            'catch [UnauthorizedAccessException] { exit 42 } catch { exit 43 }'
        ) -join ';'
        $probeArguments = '-NoProfile -NonInteractive -Command ' +
            [WeDecentIdentityProcess]::QuoteWindowsArgument($probe)
        $processExitCode = [WeDecentIdentityProcess]::Run(
            $serviceAccountName,
            $env:COMPUTERNAME,
            $servicePasswordPlain,
            $powershellExe,
            $probeArguments,
            (Join-Path $env:SystemRoot 'System32')
        )
        if ($processExitCode -ne 42) {
            throw "Separate service-identity process did not receive the expected journal ACL denial (exit $processExitCode)."
        }
        $validatorEvidencePath = "$EvidencePath.wd-agent"
        [IO.File]::WriteAllText($validatorEvidencePath, '')
        Set-TestTrustedAcl -Path $validatorEvidencePath -ExtraSids @($serviceSid)
        $env:WEDECENT_IDENTITY_PROBE = '1'
        $env:WEDECENT_IDENTITY_PROBE_TARGET_PID = [string]$PID
        $env:WEDECENT_IDENTITY_PROBE_EXPECTED_IMAGE = (Get-Process -Id $PID).Path
        $env:WEDECENT_IDENTITY_PROBE_EVIDENCE = $validatorEvidencePath
        $env:WEDECENT_IDENTITY_PROBE_BOUNDARY = 'user'
        try {
            $validatorExit = [WeDecentIdentityProcess]::Run(
                $serviceAccountName, $env:COMPUTERNAME, $servicePasswordPlain,
                $identityProbeExe, '-test.run=^TestUpdateProcessIdentityRealProcessProbe$',
                (Join-Path $env:SystemRoot 'System32')
            )
        } finally {
            Remove-Item Env:WEDECENT_IDENTITY_PROBE -ErrorAction SilentlyContinue
            Remove-Item Env:WEDECENT_IDENTITY_PROBE_TARGET_PID -ErrorAction SilentlyContinue
            Remove-Item Env:WEDECENT_IDENTITY_PROBE_EXPECTED_IMAGE -ErrorAction SilentlyContinue
            Remove-Item Env:WEDECENT_IDENTITY_PROBE_EVIDENCE -ErrorAction SilentlyContinue
            Remove-Item Env:WEDECENT_IDENTITY_PROBE_BOUNDARY -ErrorAction SilentlyContinue
        }
        if ($validatorExit -ne 0) {
            throw "The real wd-agent process-identity validator failed (exit $validatorExit)."
        }
        $validatorEvidence = [IO.File]::ReadAllText($validatorEvidencePath)
        if ($validatorEvidence -notmatch '^user\|.*different Windows user or logon session') {
            throw 'The actual wd-agent process validator did not reject a different Windows user.'
        }
        $sessionEvidencePath = "$EvidencePath.session"
        [IO.File]::WriteAllText($sessionEvidencePath, '')
        Set-TestTrustedAcl -Path $sessionEvidencePath -ExtraSids @($serviceSid)
        $sessionExit = [WeDecentIdentityProcess]::RunDifferentSession(
            $serviceAccountName, $env:COMPUTERNAME, $servicePasswordPlain,
            $powershellExe, '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 90"',
            $identityProbeExe, '-test.run=^TestUpdateProcessIdentityRealProcessProbe$',
            (Join-Path $env:SystemRoot 'System32'), $sessionEvidencePath
        )
        if ($sessionExit -ne 0) {
            throw "The real wd-agent validator failed the same-user/different-logon-session probe (exit $sessionExit)."
        }
        $sessionEvidence = [IO.File]::ReadAllText($sessionEvidencePath)
        if ($sessionEvidence -notmatch '^session\|.*different Windows user or logon session') {
            throw 'The actual wd-agent process validator did not reject a distinct logon session for the same SID.'
        }
        $identityParts = [IO.File]::ReadAllText($EvidencePath) -split '\|'
        if ($identityParts.Count -ne 2 -or $identityParts[0] -ne $ExpectedSid -or $identityParts[1] -notmatch '^S-1-5-5-') {
            throw 'Separate process did not report its authenticated user SID and logon-session SID.'
        }
        return $identityParts[1]
    }
    $firstEvidencePath = Join-Path $root 'service-process-identity-1.txt'
    $secondEvidencePath = Join-Path $root 'service-process-identity-2.txt'
    $identityIsolationAvailable = $true
    try {
        $firstLogonSid = Invoke-ServiceIdentityIsolationProbe -EvidencePath $firstEvidencePath -JournalPath $writerJournalPath -ExpectedSid $serviceSid
        $secondLogonSid = Invoke-ServiceIdentityIsolationProbe -EvidencePath $secondEvidencePath -JournalPath $writerJournalPath -ExpectedSid $serviceSid
        if ([string]::Equals($firstLogonSid, $secondLogonSid, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Separate authenticated processes reused the same Windows logon session; cross-session isolation was not demonstrated.'
        }
    } catch [System.ComponentModel.Win32Exception] {
        $creationFailure = $_.Exception
        $hasApiErrors = $creationFailure.Data.Contains('WithTokenError') -and $creationFailure.Data.Contains('AsUserError')
        if (-not $hasApiErrors -or
            -not [WeDecentIdentityProcess]::IsHostedRunnerPrivilegeLimitation(
                [int]$creationFailure.Data['WithTokenError'], [int]$creationFailure.Data['AsUserError'])) { throw }
        $identityIsolationAvailable = $false
        if ($hasApiErrors) {
            Write-Warning ('Isolation process creation phase: ' + $creationFailure.Data['ApiPhase'])
            Write-Warning ('CreateProcessWithTokenW native error: ' + $creationFailure.Data['WithTokenError'])
            Write-Warning ('CreateProcessAsUserW native error: ' + $creationFailure.Data['AsUserError'])
        } else {
            Write-Warning ('Process creation native error: ' + $creationFailure.NativeErrorCode + '; API-specific error pair unavailable.')
        }
        Write-Warning ('Privilege inventory: ' + [WeDecentIdentityProcess]::GetPrivilegeInventory())
        Write-Warning 'Skip classification: HOSTED_RUNNER_MISSING_PROCESS_TOKEN_PRIVILEGES (1314).'
        Write-Warning 'Cross-user/session process isolation probe skipped: privileged Windows VM acceptance is required; no privilege expansion or runner elevation was attempted.'
    }
    $journalAfterIsolation = Get-Content -LiteralPath $writerJournalPath -Raw | ConvertFrom-Json
    if ($journalAfterIsolation.transaction_id -ne $writerTransactionId -or $journalAfterIsolation.phase -ne 'prepared') {
        throw 'Cross-session journal isolation probe changed the protected journal.'
    }
    if ($identityIsolationAvailable) {
        foreach ($evidencePath in @($firstEvidencePath, $secondEvidencePath)) {
            $identityParts = [IO.File]::ReadAllText($evidencePath) -split '\|'
            if ($identityParts.Count -ne 2 -or $identityParts[0] -ne $serviceSid -or
                $identityParts[1] -notmatch '^S-1-5-5-') {
                throw 'Separate process did not prove authenticated service identity and logon-session identity.'
            }
        }
    }
    $journalAfterIsolation = Get-Content -LiteralPath $writerJournalPath -Raw | ConvertFrom-Json
    if ($journalAfterIsolation.transaction_id -ne $writerTransactionId -or $journalAfterIsolation.phase -ne 'prepared') {
        throw 'Cross-session journal isolation probe changed the protected journal.'
    }

    $recoveryFixtureDir = Join-Path $root 'recovery-script-admission'
    New-Item -ItemType Directory -Force -Path $recoveryFixtureDir | Out-Null
    $savedInstallDir = $InstallDir
    $InstallDir = $recoveryFixtureDir
    $recoveryTarget = Join-Path $recoveryFixtureDir 'Recover-WeDecentInstall.ps1'
    $recoveryTransactionId = [Guid]::NewGuid().ToString('N')
    $recoveryBackup = "${recoveryTarget}.${recoveryTransactionId}.previous"
    $oldRecoveryContent = 'prior trusted recovery script'
    $newRecoveryContent = 'new trusted recovery script'
    [IO.File]::WriteAllText($recoveryTarget, $oldRecoveryContent)
    Copy-Item -LiteralPath $recoveryTarget -Destination $recoveryBackup
    $oldRecoveryHash = Get-TestHash $recoveryTarget
    $recoveryJournal = [ordered]@{
        transaction_id = $recoveryTransactionId
        phase = 'prepared'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = [IO.Path]::GetFullPath($recoveryBackup)
        recovery_script_had_original = $true
        recovery_script_original_sha256 = $oldRecoveryHash
        recovery_script_sha256 = $oldRecoveryHash
        recovery_script_state = 'original'
    }
    Assert-TransactionRecoveryScript -Journal $recoveryJournal
    $customJournal = [pscustomobject]$recoveryJournal
    Assert-TransactionRecoveryScript -Journal $customJournal
    $script:recoveryTestAclTrusted = $false
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $recoveryJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery-script admission accepted a recovery file with an untrusted ACL.' }
    $script:recoveryTestAclTrusted = $true
    [IO.File]::WriteAllText($recoveryTarget, $newRecoveryContent)
    $newRecoveryHash = Get-TestHash $recoveryTarget
    $recoveryJournal.recovery_script_sha256 = $newRecoveryHash
    $recoveryJournal.recovery_script_state = 'publishing'
    Assert-TransactionRecoveryScript -Journal $recoveryJournal
    $recoveryJournal.recovery_script_state = 'published'
    Assert-TransactionRecoveryScript -Journal $recoveryJournal

    $recoveryJournal.phase = 'committed'
    [IO.File]::WriteAllText($recoveryTarget, 'later installed recovery script')
    Assert-TransactionRecoveryScript -Journal $recoveryJournal -Committed $true -Historical $true
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $recoveryJournal -Committed $true } catch { $rejected = $true }
    if (-not $rejected) { throw 'Current committed recovery admission accepted a later installation script.' }

    $recoveryJournal.phase = 'rolled-back'
    $recoveryJournal.recovery_script_state = 'original'
    $recoveryJournal.recovery_script_sha256 = $oldRecoveryHash
    Assert-TransactionRecoveryScript -Journal $recoveryJournal -Historical $true
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $recoveryJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Rolled-back recovery admission accepted a later installation script as its original.' }
    $recoveryJournal.phase = 'prepared'
    $recoveryJournal.recovery_script_state = 'published'
    $recoveryJournal.recovery_script_sha256 = $newRecoveryHash
    [IO.File]::WriteAllText($recoveryTarget, $newRecoveryContent)
    Assert-TransactionRecoveryScript -Journal $recoveryJournal
    [IO.File]::WriteAllText($recoveryBackup, 'corrupted recovery backup')
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $recoveryJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery-script admission accepted a corrupted transaction backup.' }

    Remove-Item -LiteralPath $recoveryTarget -Force
    Remove-Item -LiteralPath $recoveryBackup -Force
    $freshRecoveryTransactionId = [Guid]::NewGuid().ToString('N')
    $freshRecoveryJournal = [ordered]@{
        transaction_id = $freshRecoveryTransactionId
        phase = 'prepared'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = "${recoveryTarget}.${freshRecoveryTransactionId}.previous"
        recovery_script_had_original = $false
        recovery_script_original_sha256 = ''
        recovery_script_sha256 = ''
        recovery_script_state = 'absent'
    }
    Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal
    $freshRecoveryJournal.recovery_script_sha256 = $newRecoveryHash
    $freshRecoveryJournal.recovery_script_state = 'publishing'
    Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal
    [IO.File]::WriteAllText($recoveryTarget, $newRecoveryContent)
    Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal
    $freshRecoveryJournal.recovery_script_state = 'published'
    Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal
    $freshRecoveryJournal.phase = 'rolled-back'
    $freshRecoveryJournal.recovery_script_state = 'absent'
    $freshRecoveryJournal.recovery_script_sha256 = ''
    [IO.File]::WriteAllText($recoveryTarget, 'recovery script from a later install')
    Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal -Historical $true
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Rolled-back fresh-install journal rejected neither a later recovery script nor historical admission.' }
    Remove-Item -LiteralPath $recoveryTarget -Force
    $freshRecoveryJournal.phase = 'prepared'
    $freshRecoveryJournal.recovery_script_state = 'published'
    $freshRecoveryJournal.recovery_script_sha256 = $newRecoveryHash
    [IO.File]::WriteAllText($recoveryTarget, $newRecoveryContent)
    [IO.File]::WriteAllText($freshRecoveryJournal.recovery_script_backup_path, 'unexpected backup')
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $freshRecoveryJournal -Committed $true } catch { $rejected = $true }
    if (-not $rejected) { throw 'Fresh-install recovery-script admission accepted an unexpected backup.' }
    Remove-Item -LiteralPath $freshRecoveryJournal.recovery_script_backup_path -Force

    $legacyJournal = [ordered]@{ phase = 'committed' }
    Assert-TransactionRecoveryScript -Journal $legacyJournal -Committed $true
    $legacyJournal.phase = 'rolled-back'
    Assert-TransactionRecoveryScript -Journal $legacyJournal -Historical $true
    $legacyJournal.phase = 'prepared'
    $rejected = $false
    try { Assert-TransactionRecoveryScript -Journal $legacyJournal } catch { $rejected = $true }
    if (-not $rejected) { throw 'Recovery-script admission accepted an uncommitted legacy journal without authentication fields.' }
    $restoreFunction = $installerAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Restore-TransactionRecoveryScript'
    }, $true)
    if ($restoreFunction.Count -ne 1) { throw 'Could not locate the installer recovery-script rollback helper.' }
    Invoke-Expression $restoreFunction[0].Extent.Text
    $restoreJournalDir = Join-Path $env:ProgramData 'WeDecent\install-transactions'
    New-Item -ItemType Directory -Force -Path $restoreJournalDir | Out-Null
    $restoreTransactionId = [Guid]::NewGuid().ToString('N')
    $restoreOriginalContent = 'original recovery script bytes'
    $restorePublishedContent = 'published recovery script bytes'
    $restoreBackup = "${recoveryTarget}.${restoreTransactionId}.previous"
    [IO.File]::WriteAllText($recoveryTarget, $restorePublishedContent)
    [IO.File]::WriteAllText($restoreBackup, $restoreOriginalContent)
    $restoreJournal = [ordered]@{
        transaction_id = $restoreTransactionId
        phase = 'prepared'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = $restoreBackup
        recovery_script_had_original = $true
        recovery_script_original_sha256 = Get-TestHash $restoreBackup
        recovery_script_sha256 = Get-TestHash $recoveryTarget
        recovery_script_state = 'published'
    }
    Set-TestTrustedAcl -Path $restoreBackup
    Restore-TransactionRecoveryScript -Journal $restoreJournal
    $persistedRestoreJournal = Get-Content -LiteralPath (Join-Path $restoreJournalDir ($restoreTransactionId + '.json')) -Raw | ConvertFrom-Json
    if ((Get-TestHash $recoveryTarget) -ne $restoreJournal.recovery_script_original_sha256 -or
        $restoreJournal.recovery_script_state -ne 'original' -or
        $persistedRestoreJournal.recovery_script_state -ne 'original' -or
        (Test-Path -LiteralPath $restoreBackup)) {
        throw 'Installer rollback did not restore, durably journal, and clean the prior recovery script backup.'
    }
    Restore-TransactionRecoveryScript -Journal $restoreJournal
    if ((Get-TestHash $recoveryTarget) -ne $restoreJournal.recovery_script_original_sha256 -or
        (Test-Path -LiteralPath $restoreBackup)) {
        throw 'Repeated installer recovery was not idempotent after recovery-script backup cleanup.'
    }

    # Reconstruct the durable crash state after intent persistence but before deletion.
    $pendingFreshId = [Guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($recoveryTarget, $restorePublishedContent)
    $pendingFreshJournal = [ordered]@{
        transaction_id = $pendingFreshId
        phase = 'replacing'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = ($recoveryTarget + '.' + $pendingFreshId + '.previous')
        recovery_script_had_original = $false
        recovery_script_original_sha256 = ''
        recovery_script_sha256 = Get-TestHash $recoveryTarget
        recovery_script_state = 'removal-pending'
    }
    $pendingFreshJournalPath = Join-Path $restoreJournalDir ($pendingFreshId + '.json')
    Write-InstallJournal -Journal $pendingFreshJournal -Path $pendingFreshJournalPath
    Assert-TransactionRecoveryScript -Journal $pendingFreshJournal
    Restore-TransactionRecoveryScript -Journal $pendingFreshJournal
    $pendingFreshPersisted = Get-Content -LiteralPath $pendingFreshJournalPath -Raw | ConvertFrom-Json
    if ((Test-Path -LiteralPath $recoveryTarget) -or $pendingFreshPersisted.recovery_script_state -ne 'absent') {
        throw 'Recovery did not finish removal after interruption between intent persistence and deletion.'
    }

    # Simulate interruption after the restored journal is durable but before its backup is deleted.
    $retryTransactionId = [Guid]::NewGuid().ToString('N')
    $retryBackup = "$recoveryTarget.$retryTransactionId.previous"
    [IO.File]::WriteAllText($recoveryTarget, $restoreOriginalContent)
    [IO.File]::WriteAllText($retryBackup, $restoreOriginalContent)
    Set-TestTrustedAcl -Path $retryBackup
    $retryJournal = [ordered]@{
        transaction_id = $retryTransactionId
        phase = 'replacing'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = $retryBackup
        recovery_script_had_original = $true
        recovery_script_original_sha256 = Get-TestHash $retryBackup
        recovery_script_sha256 = Get-TestHash $recoveryTarget
        recovery_script_state = 'original'
    }
    Write-InstallJournal -Journal $retryJournal -Path (Join-Path $restoreJournalDir ($retryTransactionId + '.json'))
    $retryCrashObserved = $false
    try {
        Restore-TransactionRecoveryScript -Journal $retryJournal -CrashHook {
            param($point)
            if ($point -eq 'after-terminal-journal') { throw 'injected crash after original-state journal publication' }
        }
    } catch { $retryCrashObserved = $true }
    if (-not $retryCrashObserved -or -not (Test-Path -LiteralPath $retryBackup) -or
        (Get-Content -LiteralPath (Join-Path $restoreJournalDir ($retryTransactionId + '.json')) -Raw | ConvertFrom-Json).recovery_script_state -ne 'original') {
        throw 'Crash injection did not preserve the original-state journal and verified backup before cleanup.'
    }
    Restore-TransactionRecoveryScript -Journal $retryJournal
    if ((Test-Path -LiteralPath $retryBackup) -or
        (Get-TestHash $recoveryTarget) -ne $retryJournal.recovery_script_original_sha256) {
        throw 'Interrupted recovery-script backup cleanup did not complete on retry.'
    }
    Restore-TransactionRecoveryScript -Journal $retryJournal
    if (Test-Path -LiteralPath $retryBackup) {
        throw 'Repeated recovery recreated or retained a cleaned transaction-specific backup.'
    }

    $freshRestoreTransactionId = [Guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($recoveryTarget, $restorePublishedContent)
    $freshRestoreJournal = [ordered]@{
        transaction_id = $freshRestoreTransactionId
        phase = 'prepared'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = "${recoveryTarget}.${freshRestoreTransactionId}.previous"
        recovery_script_had_original = $false
        recovery_script_original_sha256 = ''
        recovery_script_sha256 = Get-TestHash $recoveryTarget
        recovery_script_state = 'published'
    }

    # Crash after durable removal intent but before deleting the script.
    $freshIntentCrash = $false
    try {
        Restore-TransactionRecoveryScript -Journal $freshRestoreJournal -CrashHook {
            param($point)
            if ($point -eq 'after-removal-intent') { throw 'injected crash after removal intent' }
        }
    } catch { $freshIntentCrash = $true }
    $freshIntentPersisted = Get-Content -LiteralPath (Join-Path $restoreJournalDir ($freshRestoreTransactionId + '.json')) -Raw | ConvertFrom-Json
    if (-not $freshIntentCrash -or -not (Test-Path -LiteralPath $recoveryTarget) -or
        $freshIntentPersisted.recovery_script_state -ne 'removal-pending' -or
        [string]$freshIntentPersisted.recovery_script_sha256 -notmatch '^[a-f0-9]{64}$') {
        throw 'Removal-intent crash did not preserve a valid published identity before script deletion.'
    }

    # Crash after deleting the script but before committing the absent journal state.
    $freshDeleteCrash = $false
    try {
        Restore-TransactionRecoveryScript -Journal $freshRestoreJournal -CrashHook {
            param($point)
            if ($point -eq 'after-script-delete') { throw 'injected crash after recovery-script deletion' }
        }
    } catch { $freshDeleteCrash = $true }
    $freshDeletePersisted = Get-Content -LiteralPath (Join-Path $restoreJournalDir ($freshRestoreTransactionId + '.json')) -Raw | ConvertFrom-Json
    if (-not $freshDeleteCrash -or (Test-Path -LiteralPath $recoveryTarget) -or
        $freshDeletePersisted.recovery_script_state -ne 'removal-pending' -or
        [string]$freshDeletePersisted.recovery_script_sha256 -notmatch '^[a-f0-9]{64}$') {
        throw 'Script-deletion crash did not preserve a valid retryable removal-pending journal.'
    }

    # Restart recovery must commit absent and remain idempotent on subsequent retries.
    Restore-TransactionRecoveryScript -Journal $freshRestoreJournal
    $persistedFreshRestore = Get-Content -LiteralPath (Join-Path $restoreJournalDir ($freshRestoreTransactionId + '.json')) -Raw | ConvertFrom-Json
    if ((Test-Path -LiteralPath $recoveryTarget) -or
        $freshRestoreJournal.recovery_script_state -ne 'absent' -or
        -not [string]::IsNullOrEmpty([string]$freshRestoreJournal.recovery_script_sha256) -or
        $persistedFreshRestore.recovery_script_state -ne 'absent') {
        throw 'Fresh-install rollback did not remove its script and persist the absent journal state.'
    }
    Restore-TransactionRecoveryScript -Journal $freshRestoreJournal
    $repeatedFreshRestore = Get-Content -LiteralPath (Join-Path $restoreJournalDir ($freshRestoreTransactionId + '.json')) -Raw | ConvertFrom-Json
    if ((Test-Path -LiteralPath $recoveryTarget) -or
        $repeatedFreshRestore.recovery_script_state -ne 'absent' -or
        -not [string]::IsNullOrEmpty([string]$repeatedFreshRestore.recovery_script_sha256)) {
        throw 'Repeated fresh-install recovery changed an already-absent transaction or published an invalid removal intent.'
    }

    # An invalid published digest must fail before any removal intent is written.
    $invalidFreshId = [Guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($recoveryTarget, $restorePublishedContent)
    $invalidFreshJournal = [ordered]@{
        transaction_id = $invalidFreshId
        phase = 'replacing'
        recovery_script_path = [IO.Path]::GetFullPath($recoveryTarget)
        recovery_script_backup_path = ($recoveryTarget + '.' + $invalidFreshId + '.previous')
        recovery_script_had_original = $false
        recovery_script_original_sha256 = ''
        recovery_script_sha256 = 'invalid-digest'
        recovery_script_state = 'published'
    }
    $invalidFreshJournalPath = Join-Path $restoreJournalDir ($invalidFreshId + '.json')
    Write-InstallJournal -Journal $invalidFreshJournal -Path $invalidFreshJournalPath
    $invalidFreshRejected = $false
    try { Restore-TransactionRecoveryScript -Journal $invalidFreshJournal } catch { $invalidFreshRejected = $true }
    $invalidFreshPersisted = Get-Content -LiteralPath $invalidFreshJournalPath -Raw | ConvertFrom-Json
    if (-not $invalidFreshRejected -or -not (Test-Path -LiteralPath $recoveryTarget) -or
        $invalidFreshPersisted.recovery_script_state -ne 'published' -or
        $invalidFreshPersisted.recovery_script_sha256 -ne 'invalid-digest') {
        throw 'Invalid published digest was allowed to create a removal-pending journal or delete the recovery script.'
    }
    Remove-Item -LiteralPath $recoveryTarget -Force

    $InstallDir = $savedInstallDir

    Write-Host 'Windows transaction recovery and installer metadata helper adversarial tests passed.'
} finally {
    $env:ProgramData = $originalProgramData
    if ($serviceName) { & sc.exe delete $serviceName | Out-Null }
    $mainMismatchAccount = Get-Variable -Name mainMismatchName -ValueOnly -ErrorAction SilentlyContinue
    if ($mainMismatchAccount) { Remove-LocalUser -Name $mainMismatchAccount -ErrorAction SilentlyContinue }
    $mainRecoveryRoot = Get-Variable -Name mainProgramData -ValueOnly -ErrorAction SilentlyContinue
    if ($mainRecoveryRoot) { Remove-Item -LiteralPath $mainRecoveryRoot -Recurse -Force -ErrorAction SilentlyContinue }
    if ($serviceAccountName) { Remove-LocalUser -Name $serviceAccountName -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue
    $finalizePath = Get-Variable -Name finalizeInstallDir -ValueOnly -ErrorAction SilentlyContinue
    if ($finalizePath) {
        Remove-Item -LiteralPath $finalizePath -Recurse -Force -ErrorAction SilentlyContinue
    }
}
