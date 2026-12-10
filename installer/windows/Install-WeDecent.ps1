[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BundlePath,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'WeDecent'),
    [string]$StateDir = (Join-Path $env:ProgramData 'WeDecent\agent'),
    [ValidatePattern('^[A-Za-z0-9_.-]{1,128}$')]
    [string]$ServiceName = 'WeDecentAgent',
    [string]$DisplayName = 'WeDecent Agent',
    [ValidatePattern('^[A-Za-z0-9_.-]{1,64}$')]
    [string]$ServiceAccountName = 'WeDecentSvc',
    [string]$WebRelay = 'https://relay.wedecent.com',
    [ValidateRange(1, 32)]
    [int]$RelaySlots = 4,
    [string]$DeviceName = $env:COMPUTERNAME,
    [string]$Shell = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'),
    [bool]$AddToMachinePath = $true,
    [System.Management.Automation.PSCredential]$ServiceAccountCredential,
    [switch]$AdoptExistingServiceAccount
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:BinaryNames = @('wd.exe', 'wd-agent.exe', 'wd-routerctl.exe', 'wd-core.exe', 'wd-ui.exe')
$script:VerifiedBinaryHashes = @{}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Install-WeDecent.ps1 must be run from an elevated PowerShell session.'
    }
}

function Assert-SafeChildPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $full = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Path)).TrimEnd('\', '/')
    $rootFull = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Root)).TrimEnd('\', '/')
    if ($full -ieq $rootFull -or -not $full.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Label must be a child of $rootFull; got $full"
    }
    $cursor = $full
    while ($cursor.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "$Label crosses a reparse point at $cursor"
            }
        }
        if ($cursor -ieq $rootFull) { break }
        $cursor = Split-Path -Parent $cursor
    }
    return $full
}

function Get-WeDecentMetadataPath {
    $root = Join-Path $env:ProgramData 'WeDecent'
    return Join-Path $root 'installer.json'
}

function Protect-WeDecentMetadataAcl {
    param([Parameter(Mandatory = $true)][string]$Path)

    $identity = Get-WeDecentFileIdentity -Path $Path
    $sddl = 'O:BA G:BA D:P(A;;FA;;;SY)(A;;FA;;;BA)'
    Set-WeDecentAclByHandle -Path $Path -Sddl $sddl -Identity $identity -IsDirectory:$false
    Assert-WeDecentProtectedAcl -Path $Path -IsDirectory:$false -ExpectedIdentity $identity
}

function Get-WeDecentHardLinkCount {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not ('WeDecentInstallerNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class WeDecentInstallerNative {
    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION {
        public uint Attributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string path, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle handle, out BY_HANDLE_FILE_INFORMATION info);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLink(string newName, string existingName, IntPtr securityAttributes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string sddl, uint revision, out IntPtr descriptor, out uint size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(
        IntPtr descriptor, uint revision, uint information, out IntPtr sddl, out uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorOwner(
        IntPtr descriptor, out IntPtr owner, out bool defaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorGroup(
        IntPtr descriptor, out IntPtr group, out bool defaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorDacl(
        IntPtr descriptor, out bool present, out IntPtr dacl, out bool defaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorControl(
        IntPtr descriptor, out ushort control, out uint revision);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        SafeFileHandle handle, uint objectType, uint information,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        SafeFileHandle handle, uint objectType, uint information,
        out IntPtr owner, out IntPtr group, out IntPtr dacl,
        out IntPtr sacl, out IntPtr descriptor);

    public static void CreateHardLinkForTest(string newName, string existingName) {
        if (!CreateHardLink(newName, existingName, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public static uint GetHardLinkCount(string path) {
        const uint FILE_READ_ATTRIBUTES = 0x80;
        const uint SHARE_ALL = 0x1 | 0x2 | 0x4;
        const uint OPEN_EXISTING = 3;
        const uint OPEN_REPARSE_POINT = 0x00200000;
        const uint BACKUP_SEMANTICS = 0x02000000;
        using (SafeFileHandle handle = CreateFile(
            path, FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero,
            OPEN_EXISTING, OPEN_REPARSE_POINT | BACKUP_SEMANTICS, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.Attributes & 0x400) != 0)
                throw new InvalidOperationException("Refusing reparse-point state entry: " + path);
            return info.NumberOfLinks;
        }
    }

    public static string GetFileIdentity(string path) {
        const uint FILE_READ_ATTRIBUTES = 0x80;
        const uint SHARE_ALL = 0x1 | 0x2 | 0x4;
        const uint OPEN_EXISTING = 3;
        const uint OPEN_REPARSE_POINT = 0x00200000;
        const uint BACKUP_SEMANTICS = 0x02000000;
        using (SafeFileHandle handle = CreateFile(
            path, FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero,
            OPEN_EXISTING, OPEN_REPARSE_POINT | BACKUP_SEMANTICS, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.Attributes & 0x400) != 0)
                throw new InvalidOperationException("Refusing reparse-point state entry: " + path);
            return info.VolumeSerialNumber.ToString("X8") + ":" +
                info.FileIndexHigh.ToString("X8") + info.FileIndexLow.ToString("X8");
        }
    }

    private static string FileIdentity(BY_HANDLE_FILE_INFORMATION info) {
        return info.VolumeSerialNumber.ToString("X8") + ":" +
            info.FileIndexHigh.ToString("X8") + info.FileIndexLow.ToString("X8");
    }

    private static string ToSddl(IntPtr descriptor) {
        IntPtr text;
        uint length;
        if (!ConvertSecurityDescriptorToStringSecurityDescriptor(
            descriptor, 1, 0x7, out text, out length))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            return Marshal.PtrToStringUni(text);
        } finally {
            LocalFree(text);
        }
    }

    public static string GetSecurityDescriptorByIdentity(
        string path, string expectedIdentity, bool expectDirectory) {
        const uint FILE_READ_ATTRIBUTES = 0x80;
        const uint READ_CONTROL = 0x00020000;
        const uint SHARE_ALL = 0x1 | 0x2 | 0x4;
        const uint OPEN_EXISTING = 3;
        const uint OPEN_REPARSE_POINT = 0x00200000;
        const uint BACKUP_SEMANTICS = 0x02000000;
        const uint OWNER_SECURITY_INFORMATION = 0x1;
        const uint GROUP_SECURITY_INFORMATION = 0x2;
        const uint DACL_SECURITY_INFORMATION = 0x4;
        const uint SE_FILE_OBJECT = 1;

        using (SafeFileHandle handle = CreateFile(
            path, FILE_READ_ATTRIBUTES | READ_CONTROL,
            SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
            OPEN_REPARSE_POINT | BACKUP_SEMANTICS, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());

            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            bool isDirectory = (info.Attributes & 0x10) != 0;
            if ((info.Attributes & 0x400) != 0 || isDirectory != expectDirectory ||
                (!isDirectory && info.NumberOfLinks != 1))
                throw new InvalidOperationException("ACL read target type, reparse state, or hard-link count is invalid: " + path);
            if (!String.Equals(FileIdentity(info), expectedIdentity, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("ACL read target file identity changed: " + path);

            IntPtr owner, group, dacl, sacl, descriptor;
            uint result = GetSecurityInfo(
                handle, SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                out owner, out group, out dacl, out sacl, out descriptor);
            if (result != 0) throw new Win32Exception((int)result);
            try {
                if (owner == IntPtr.Zero || group == IntPtr.Zero || dacl == IntPtr.Zero)
                    throw new InvalidOperationException("ACL read target has a missing owner, group, or DACL: " + path);
                if (!GetFileInformationByHandle(handle, out info) ||
                    !String.Equals(FileIdentity(info), expectedIdentity, StringComparison.OrdinalIgnoreCase) ||
                    (info.Attributes & 0x400) != 0 ||
                    (((info.Attributes & 0x10) != 0) != expectDirectory) ||
                    (!expectDirectory && info.NumberOfLinks != 1))
                    throw new InvalidOperationException("ACL read target identity or link count changed: " + path);
                return ToSddl(descriptor);
            } finally {
                LocalFree(descriptor);
            }
        }
    }

    public static string SetSecurityDescriptorByIdentity(
        string path, string sddl, string expectedIdentity, bool expectDirectory) {
        const uint FILE_READ_ATTRIBUTES = 0x80;
        const uint READ_CONTROL = 0x00020000;
        const uint WRITE_DAC = 0x00040000;
        const uint WRITE_OWNER = 0x00080000;
        const uint SHARE_ALL = 0x1 | 0x2 | 0x4;
        const uint OPEN_EXISTING = 3;
        const uint OPEN_REPARSE_POINT = 0x00200000;
        const uint BACKUP_SEMANTICS = 0x02000000;
        const uint OWNER_SECURITY_INFORMATION = 0x1;
        const uint GROUP_SECURITY_INFORMATION = 0x2;
        const uint DACL_SECURITY_INFORMATION = 0x4;
        const uint UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;
        const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
        const ushort SE_DACL_PROTECTED = 0x1000;
        const uint SE_FILE_OBJECT = 1;

        using (SafeFileHandle handle = CreateFile(
            path, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
            OPEN_REPARSE_POINT | BACKUP_SEMANTICS, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());

            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            bool isDirectory = (info.Attributes & 0x10) != 0;
            if ((info.Attributes & 0x400) != 0 || isDirectory != expectDirectory ||
                (!isDirectory && info.NumberOfLinks != 1))
                throw new InvalidOperationException("ACL target type, reparse state, or hard-link count changed: " + path);
            if (!String.Equals(FileIdentity(info), expectedIdentity, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("ACL target file identity changed: " + path);

            IntPtr desiredDescriptor;
            uint descriptorSize;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                sddl, 1, out desiredDescriptor, out descriptorSize))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                IntPtr owner, group, dacl;
                bool ownerDefaulted, groupDefaulted, daclPresent, daclDefaulted;
                if (!GetSecurityDescriptorOwner(desiredDescriptor, out owner, out ownerDefaulted) || owner == IntPtr.Zero)
                    throw new InvalidOperationException("ACL descriptor has no owner.");
                if (!GetSecurityDescriptorGroup(desiredDescriptor, out group, out groupDefaulted) || group == IntPtr.Zero)
                    throw new InvalidOperationException("ACL descriptor has no group.");
                if (!GetSecurityDescriptorDacl(desiredDescriptor, out daclPresent, out dacl, out daclDefaulted) ||
                    !daclPresent || dacl == IntPtr.Zero)
                    throw new InvalidOperationException("ACL descriptor has a missing or null DACL.");
                ushort control;
                uint revision;
                if (!GetSecurityDescriptorControl(desiredDescriptor, out control, out revision))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                uint securityInformation = OWNER_SECURITY_INFORMATION |
                    GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
                securityInformation |= (control & SE_DACL_PROTECTED) != 0
                    ? PROTECTED_DACL_SECURITY_INFORMATION
                    : UNPROTECTED_DACL_SECURITY_INFORMATION;
                uint setResult = SetSecurityInfo(
                    handle, SE_FILE_OBJECT, securityInformation,
                    owner, group, dacl, IntPtr.Zero);
                if (setResult != 0) throw new Win32Exception((int)setResult);

                IntPtr actualOwner, actualGroup, actualDacl, actualSacl, actualDescriptor;
                uint getResult = GetSecurityInfo(
                    handle, SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    out actualOwner, out actualGroup, out actualDacl, out actualSacl, out actualDescriptor);
                if (getResult != 0) throw new Win32Exception((int)getResult);
                try {
                    string expected = ToSddl(desiredDescriptor);
                    string actual = ToSddl(actualDescriptor);
                    if (!String.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Applied ACL differs from the requested security descriptor: " + path);
                    if (!GetFileInformationByHandle(handle, out info) ||
                        !String.Equals(FileIdentity(info), expectedIdentity, StringComparison.OrdinalIgnoreCase) ||
                        (info.Attributes & 0x400) != 0 ||
                        (((info.Attributes & 0x10) != 0) != expectDirectory) ||
                        (!expectDirectory && info.NumberOfLinks != 1))
                        throw new InvalidOperationException("ACL target identity or link count changed during update: " + path);
                    return actual;
                } finally {
                    LocalFree(actualDescriptor);
                }
            } finally {
                LocalFree(desiredDescriptor);
            }
        }
    }
}
'@ -ErrorAction Stop
    }

    return [WeDecentInstallerNative]::GetHardLinkCount($Path)
}

function Get-WeDecentFileIdentity {
    param([Parameter(Mandatory = $true)][string]$Path)
    $null = Get-WeDecentHardLinkCount -Path $Path
    return [WeDecentInstallerNative]::GetFileIdentity($Path)
}

function Set-WeDecentAclByHandle {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Sddl,
        [Parameter(Mandatory = $true)][string]$Identity,
        [Parameter(Mandatory = $true)][bool]$IsDirectory
    )
    [void][WeDecentInstallerNative]::SetSecurityDescriptorByIdentity(
        $Path, $Sddl, $Identity, $IsDirectory
    )
}

function Assert-WeDecentProtectedAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][bool]$IsDirectory,
        [Parameter(Mandatory = $true)][string]$ExpectedIdentity,
        [string]$ServiceSid = ''
    )

    $sddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity(
        $Path, $ExpectedIdentity, $IsDirectory
    )
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    if ($null -eq $descriptor.Owner -or
        $null -eq $descriptor.Group -or
        $null -eq $descriptor.DiscretionaryAcl -or
        ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) {
        throw "Protected object has an invalid owner, group, DACL or protection flag: $Path"
    }
    if ($descriptor.Owner.Value -ne 'S-1-5-32-544' -or
        $descriptor.Group.Value -ne 'S-1-5-32-544') {
        throw "Protected object owner and group must be BUILTIN\Administrators: $Path"
    }

    $expectedRights = @{
        'S-1-5-18' = [uint32][Security.AccessControl.FileSystemRights]::FullControl
        'S-1-5-32-544' = [uint32][Security.AccessControl.FileSystemRights]::FullControl
    }
    if (-not [string]::IsNullOrWhiteSpace($ServiceSid)) {
        $service = [Security.Principal.SecurityIdentifier]::new($ServiceSid)
        if ($service.Value -ne $ServiceSid -or
            $ServiceSid -in @('S-1-5-18', 'S-1-5-32-544')) {
            throw 'Protected parent service SID is invalid or collides with a platform principal.'
        }
        $expectedRights[$ServiceSid] = [uint32](
            [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
            [Security.AccessControl.FileSystemRights]::ReadPermissions
        )
    }

    if ($descriptor.DiscretionaryAcl.Count -ne $expectedRights.Count) {
        throw "Protected object DACL has an unexpected ACE count: $Path"
    }
    $seen = @{}
    for ($index = 0; $index -lt $descriptor.DiscretionaryAcl.Count; $index++) {
        $ace = $descriptor.DiscretionaryAcl.GetAce($index)
        if ($ace -isnot [Security.AccessControl.CommonAce] -or
            $ace.IsCallback -or
            $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
            $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None) {
            throw "Protected object DACL contains a non-canonical ACE: $Path"
        }
        $sid = $ace.SecurityIdentifier.Value
        if (-not $expectedRights.ContainsKey($sid) -or
            $seen.ContainsKey($sid) -or
            [uint32]$ace.AccessMask -ne $expectedRights[$sid]) {
            throw "Protected object DACL contains an unauthorized or incorrectly scoped ACE: $Path"
        }
        $seen[$sid] = $true
    }
    if ($seen.Count -ne $expectedRights.Count) {
        throw "Protected object DACL is missing a required principal: $Path"
    }
}

function Protect-WeDecentMigrationParent {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ServiceSid
    )

    $service = [Security.Principal.SecurityIdentifier]::new($ServiceSid)
    if ($service.Value -ne $ServiceSid -or
        $ServiceSid -in @('S-1-5-18', 'S-1-5-32-544')) {
        throw 'Migration journal parent service SID is invalid or collides with a platform principal.'
    }
    $identity = Get-WeDecentFileIdentity -Path $Path
    $serviceRead = [uint32](
        [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
        [Security.AccessControl.FileSystemRights]::ReadPermissions
    )
    $sddl = 'O:BA G:BA D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x{0:X8};;;{1})' -f $serviceRead, $ServiceSid
    Set-WeDecentAclByHandle -Path $Path -Sddl $sddl -Identity $identity -IsDirectory:$true
    Assert-WeDecentProtectedAcl -Path $Path -IsDirectory:$true -ExpectedIdentity $identity -ServiceSid $ServiceSid
    return $identity
}

function Get-WeDecentServiceStatePath {
    param([Parameter(Mandatory = $true)][string]$ServiceCommandLine)

    if (-not ('WeDecentCommandLine' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class WeDecentCommandLine {
    [DllImport("shell32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgvW(string commandLine, out int argc);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static string[] Parse(string commandLine) {
        int count;
        IntPtr argv = CommandLineToArgvW(commandLine, out count);
        if (argv == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            string[] result = new string[count];
            for (int i = 0; i < count; i++) {
                IntPtr item = Marshal.ReadIntPtr(argv, i * IntPtr.Size);
                result[i] = Marshal.PtrToStringUni(item);
            }
            return result;
        } finally {
            LocalFree(argv);
        }
    }
}
'@ -ErrorAction Stop
    }

    $arguments = @([WeDecentCommandLine]::Parse($ServiceCommandLine))
    $stateArguments = @($arguments | Where-Object { $_.StartsWith('--state=', [StringComparison]::Ordinal) })
    if ($stateArguments.Count -ne 1) {
        throw 'Existing service command line must contain exactly one --state argument.'
    }
    $path = $stateArguments[0].Substring('--state='.Length)
    if ([string]::IsNullOrWhiteSpace($path)) {
        throw 'Existing service command line contains an empty --state argument.'
    }
    return [IO.Path]::GetFullPath($path)
}

function Assert-WeDecentMigrationTarget {
    param(
        [Parameter(Mandatory = $true)]$Entry,
        [Parameter(Mandatory = $true)][string]$StateRoot
    )

    $rootFull = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\', '/')
    $path = [string]$Entry.path
    if ([string]::IsNullOrWhiteSpace($path) -or -not [IO.Path]::IsPathRooted($path)) {
        throw 'Service-state recovery target path must be absolute.'
    }
    $canonical = [IO.Path]::GetFullPath($path)
    if (-not $canonical.Equals($path, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Service-state recovery target path is not canonical: $path"
    }
    if (-not $canonical.Equals($rootFull, [StringComparison]::OrdinalIgnoreCase) -and
        -not $canonical.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Service-state recovery target escapes the exact state root: $path"
    }

    $item = Get-Item -LiteralPath $canonical -Force -ErrorAction Stop
    $attributes = [IO.File]::GetAttributes($canonical)
    if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Service-state recovery target is a reparse point: $canonical"
    }
    $isDirectory = ($attributes -band [IO.FileAttributes]::Directory) -ne 0
    if ($Entry.isDirectory -isnot [bool] -or $isDirectory -ne [bool]$Entry.isDirectory) {
        throw "Service-state recovery target type changed: $canonical"
    }
    if (-not $isDirectory -and (Get-WeDecentHardLinkCount -Path $canonical) -ne 1) {
        throw "Service-state recovery target has a hard-link alias: $canonical"
    }
    $identity = Get-WeDecentFileIdentity -Path $canonical
    if (-not $identity.Equals([string]$Entry.identity, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Service-state recovery target identity changed: $canonical"
    }
    return [pscustomobject]@{
        Path = $canonical
        Identity = $identity
        IsDirectory = $isDirectory
    }
}

function Assert-WeDecentJournalFile {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Service-state recovery journal is missing or is not a regular file: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        ($item.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
        throw "Service-state recovery journal is not a plain file: $Path"
    }
    if ($item.Length -le 0 -or $item.Length -gt 64MB) {
        throw "Service-state recovery journal has an invalid size: $Path"
    }
    if ((Get-WeDecentHardLinkCount -Path $Path) -ne 1) {
        throw "Service-state recovery journal has a hard-link alias: $Path"
    }
    $identity = Get-WeDecentFileIdentity -Path $Path
    Assert-WeDecentProtectedAcl -Path $Path -IsDirectory:$false -ExpectedIdentity $identity
    return $identity
}

function Assert-WeDecentRollbackSddl {
    param(
        [Parameter(Mandatory = $true)][string]$Sddl,
        [Parameter(Mandatory = $true)][string]$ServiceSid,
        [Parameter(Mandatory = $true)][string]$Path
    )

    try {
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
        if ($null -eq $descriptor.Owner -or
            $null -eq $descriptor.Group -or
            $null -eq $descriptor.DiscretionaryAcl -or
            $null -ne $descriptor.SystemAcl) {
            throw 'SDDL must contain owner, group and a non-null DACL, and must not contain a SACL.'
        }
        $ownerSid = $descriptor.Owner.Value
        $groupSid = $descriptor.Group.Value
        $trustedOwners = @('S-1-5-18', 'S-1-5-32-544', $ServiceSid)
        $trustedGroups = @('S-1-5-18', 'S-1-5-32-544', $ServiceSid, 'S-1-5-11', 'S-1-5-32-545')
        if ($ownerSid -notin $trustedOwners -or $groupSid -notin $trustedGroups) {
            throw 'SDDL owner or group is outside the installer trust domain.'
        }

        $allowedPrincipals = @(
            'S-1-5-18',
            'S-1-5-32-544',
            $ServiceSid,
            'S-1-3-4',
            'S-1-3-0',
            'S-1-5-11',
            'S-1-5-32-545',
            'S-1-1-0'
        )
        $broadPrincipals = @('S-1-3-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-1-0')
        # Broad principals may retain read-only access, never data or ACL mutation.
        $forbiddenBroadMask = [uint32](0x00000002 -bor 0x00000004 -bor 0x00000010 -bor 0x00000040 -bor 0x00000100 -bor 0x00010000 -bor 0x00040000 -bor 0x00080000 -bor 0x10000000 -bor 0x40000000)
        for ($index = 0; $index -lt $descriptor.DiscretionaryAcl.Count; $index++) {
            $ace = $descriptor.DiscretionaryAcl.GetAce($index)
            if ($ace -isnot [Security.AccessControl.CommonAce] -or
                $ace.IsCallback -or
                $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed) {
                throw 'DACL contains a deny, object-specific, callback or unsupported ACE.'
            }
            $sid = $ace.SecurityIdentifier.Value
            if ($sid -notin $allowedPrincipals) {
                throw "DACL contains an untrusted principal: $sid"
            }
            if ($sid -in $broadPrincipals -and
                (([uint32]$ace.AccessMask -band $forbiddenBroadMask) -ne 0)) {
                throw "DACL grants broad write or ownership rights to $sid"
            }
        }
        $null = $descriptor.GetSddlForm(
            [Security.AccessControl.AccessControlSections]::Owner -bor
            [Security.AccessControl.AccessControlSections]::Group -bor
            [Security.AccessControl.AccessControlSections]::Access
        )
    } catch {
        throw "Recovery SDDL is not an approved rollback descriptor for $Path : $($_.Exception.Message)"
    }
}

function Assert-WeDecentJournalSchema {
    param(
        [Parameter(Mandatory = $true)]$Journal,
        [Parameter(Mandatory = $true)][string]$StateRoot,
        [Parameter(Mandatory = $true)][string]$ServiceSid
    )

    $topProperties = @($Journal.PSObject.Properties.Name | Sort-Object)
    if (($topProperties -join ',') -ne 'entries,version' -or
        ($Journal.version -isnot [int] -and $Journal.version -isnot [long]) -or
        [int]$Journal.version -ne 2 -or
        $Journal.entries -isnot [System.Array]) {
        throw 'Service-state ACL recovery journal schema is invalid.'
    }

    $entries = @($Journal.entries)
    if ($entries.Count -lt 1 -or $entries.Count -gt 100000) {
        throw 'Service-state ACL recovery journal entry count is invalid.'
    }
    $rootFull = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\', '/')
    $seenPaths = @{}
    $rootSeen = $false
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access

    foreach ($entry in $entries) {
        if ($null -eq $entry) { throw 'Service-state ACL recovery journal contains a null entry.' }
        $properties = @($entry.PSObject.Properties.Name | Sort-Object)
        if (($properties -join ',') -ne 'identity,isDirectory,path,sddl') {
            throw 'Service-state ACL recovery journal entry has unknown or missing fields.'
        }
        if ($entry.identity -isnot [string] -or
            [string]$entry.identity -notmatch '^[0-9A-Fa-f]{8}:[0-9A-Fa-f]{16}$') {
            throw 'Service-state ACL recovery journal contains an invalid object identity.'
        }
        if ($entry.path -isnot [string] -or [string]::IsNullOrWhiteSpace($entry.path)) {
            throw 'Service-state ACL recovery journal contains an invalid target path.'
        }
        $canonical = [IO.Path]::GetFullPath([string]$entry.path)
        if (-not $canonical.Equals([string]$entry.path, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Service-state ACL recovery journal path is not canonical: $($entry.path)"
        }
        if ($seenPaths.ContainsKey($canonical)) {
            throw "Service-state ACL recovery journal contains a duplicate target: $canonical"
        }
        $seenPaths[$canonical] = $true
        if ($canonical.Equals($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
            $rootSeen = $true
            if ($entry.isDirectory -ne $true) {
                throw 'Service-state ACL recovery journal root entry is not a directory.'
            }
        } elseif (-not $canonical.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw "Service-state ACL recovery journal target escapes the exact state root: $canonical"
        }

        if ($entry.isDirectory -isnot [bool]) {
            throw "Service-state ACL recovery journal has an invalid directory flag: $canonical"
        }
        if ($entry.sddl -isnot [string] -or
            [string]::IsNullOrWhiteSpace($entry.sddl) -or
            ([string]$entry.sddl).Length -gt 65535) {
            throw "Service-state ACL recovery journal has an invalid SDDL value: $canonical"
        }
        Assert-WeDecentRollbackSddl -Sddl ([string]$entry.sddl) -ServiceSid $ServiceSid -Path $canonical
    }
    if (-not $rootSeen) {
        throw 'Service-state ACL recovery journal does not contain the state-root entry.'
    }
    return $entries
}

function Assert-WeDecentJournalCoversTree {
    param(
        [Parameter(Mandatory = $true)][string]$StateRoot,
        [Parameter(Mandatory = $true)][object[]]$Entries
    )

    $rootFull = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\', '/')
    $currentItems = @((Get-Item -LiteralPath $rootFull -Force)) +
        @(Get-ChildItem -LiteralPath $rootFull -Force -Recurse -ErrorAction Stop)
    if ($currentItems.Count -ne $Entries.Count) {
        throw 'Service-state tree no longer matches the complete recovery journal.'
    }
    $entryByPath = @{}
    foreach ($entry in $Entries) {
        $entryByPath[[string]$entry.Path] = $entry
    }
    foreach ($item in $currentItems) {
        $path = [IO.Path]::GetFullPath($item.FullName)
        if (-not $entryByPath.ContainsKey($path)) {
            throw "Unjournaled service-state entry prevents safe recovery: $path"
        }
        $entry = $entryByPath[$path]
        $null = Assert-WeDecentMigrationTarget -Entry $entry -StateRoot $rootFull
    }
}

function Restore-WeDecentServiceStateAclJournal {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [Parameter(Mandatory = $true)][string]$StateRoot,
        [Parameter(Mandatory = $true)][string]$ParentIdentity,
        [Parameter(Mandatory = $true)][string]$ServiceSid
    )

    $rootFull = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\', '/')
    $parent = Split-Path -Parent $rootFull
    $expectedJournal = Join-Path $parent '.wedecent-state-acl-migration.json'
    if (-not ([IO.Path]::GetFullPath($JournalPath)).Equals(
        [IO.Path]::GetFullPath($expectedJournal), [StringComparison]::OrdinalIgnoreCase
    )) {
        throw 'Service-state recovery journal path is not the fixed journal under the state-root parent.'
    }
    Assert-WeDecentProtectedAcl -Path $parent -IsDirectory:$true -ExpectedIdentity $ParentIdentity -ServiceSid $ServiceSid
    if (-not (Test-Path -LiteralPath $JournalPath)) { return }

    $journalIdentity = Assert-WeDecentJournalFile -Path $JournalPath
    $journalText = Get-Content -LiteralPath $JournalPath -Raw -ErrorAction Stop
    Assert-WeDecentProtectedAcl -Path $parent -IsDirectory:$true -ExpectedIdentity $ParentIdentity -ServiceSid $ServiceSid
    if ((Assert-WeDecentJournalFile -Path $JournalPath) -ne $journalIdentity) {
        throw 'Service-state recovery journal identity changed while it was read.'
    }

    try {
        $journal = ConvertFrom-Json -InputObject $journalText -ErrorAction Stop
    } catch {
        throw "Service-state ACL recovery journal is malformed; refusing recovery: $($_.Exception.Message)"
    }
    $entries = Assert-WeDecentJournalSchema -Journal $journal -StateRoot $rootFull -ServiceSid $ServiceSid

    # Validate every target and descriptor before the first recovery write.
    $validated = New-Object System.Collections.Generic.List[object]
    foreach ($entry in $entries) {
        $target = Assert-WeDecentMigrationTarget -Entry $entry -StateRoot $rootFull
        $validated.Add([pscustomobject]@{
            Path = $target.Path
            Identity = $target.Identity
            IsDirectory = $target.IsDirectory
            Sddl = [string]$entry.sddl
        })
    }
    Assert-WeDecentJournalCoversTree -StateRoot $rootFull -Entries @($validated)

    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    foreach ($entry in @($validated | Sort-Object { $_.Path.Length } -Descending)) {
        if ($entry.Path.Equals($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
            # The root DACL is restored last. Recheck coverage while the root
            # remains locked so no unjournaled entry becomes reachable.
            Assert-WeDecentJournalCoversTree -StateRoot $rootFull -Entries @($validated)
        }
        Assert-WeDecentProtectedAcl -Path $parent -IsDirectory:$true -ExpectedIdentity $ParentIdentity -ServiceSid $ServiceSid
        if ((Assert-WeDecentJournalFile -Path $JournalPath) -ne $journalIdentity) {
            throw 'Service-state recovery journal was replaced during recovery.'
        }
        $target = Assert-WeDecentMigrationTarget -Entry $entry -StateRoot $rootFull
        Set-WeDecentAclByHandle -Path $target.Path -Sddl $entry.Sddl -Identity $entry.Identity -IsDirectory:$entry.IsDirectory
        $actualSddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity(
            $target.Path, $entry.Identity, $entry.IsDirectory
        )
        $actualNormalized = ([Security.AccessControl.RawSecurityDescriptor]::new($actualSddl)).GetSddlForm($sections)
        $expectedSddl = ([Security.AccessControl.RawSecurityDescriptor]::new($entry.Sddl)).GetSddlForm($sections)
        if (-not $actualNormalized.Equals($expectedSddl, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Service-state recovery ACL verification failed: $($target.Path)"
        }
    }

    Assert-WeDecentProtectedAcl -Path $parent -IsDirectory:$true -ExpectedIdentity $ParentIdentity -ServiceSid $ServiceSid
    if ((Assert-WeDecentJournalFile -Path $JournalPath) -ne $journalIdentity) {
        throw 'Service-state recovery journal was replaced before cleanup.'
    }
    Remove-Item -LiteralPath $JournalPath -Force -ErrorAction Stop
}

function Initialize-WeDecentServiceState {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ServiceSid
    )

    $trustedRoot = Join-Path $env:ProgramData 'WeDecent'
    $trustedRoot = [IO.Path]::GetFullPath($trustedRoot).TrimEnd('\', '/')
    $rootFull = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    if (-not $rootFull.StartsWith($trustedRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Service state directory must be a descendant of ProgramData\WeDecent.'
    }
    $parentFull = [IO.Path]::GetFullPath((Split-Path -Parent $rootFull))
    if (-not $parentFull.Equals($trustedRoot, [StringComparison]::OrdinalIgnoreCase) -and
        -not $parentFull.StartsWith($trustedRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Service-state journal parent is outside ProgramData\WeDecent.'
    }

    $null = [IO.Directory]::CreateDirectory($trustedRoot)
    $trustedRootIdentity = Protect-WeDecentMigrationParent -Path $trustedRoot -ServiceSid $ServiceSid
    if (-not $parentFull.Equals($trustedRoot, [StringComparison]::OrdinalIgnoreCase)) {
        $relativeParent = $parentFull.Substring($trustedRoot.Length).TrimStart('\')
        $cursor = $trustedRoot
        foreach ($component in ($relativeParent -split '\\')) {
            if ([string]::IsNullOrWhiteSpace($component) -or $component -in @('.', '..')) {
                throw 'Service-state journal parent contains an invalid path component.'
            }
            $cursor = Join-Path $cursor $component
            $null = [IO.Directory]::CreateDirectory($cursor)
            $parentIdentity = Protect-WeDecentMigrationParent -Path $cursor -ServiceSid $ServiceSid
        }
    } else {
        $parentIdentity = $trustedRootIdentity
    }

    $rootExisted = Test-Path -LiteralPath $rootFull
    $root = [IO.Directory]::CreateDirectory($rootFull)
    $rootFull = [IO.Path]::GetFullPath($root.FullName).TrimEnd('\', '/')
    $rootItem = Get-Item -LiteralPath $rootFull -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Service state root must not be a reparse point.'
    }
    if (-not $rootExisted) {
        $newRootIdentity = Get-WeDecentFileIdentity -Path $rootFull
        $newRootSddl = 'O:BA G:BA D:P(A;OICI;RC;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;' + $ServiceSid + ')'
        Set-WeDecentAclByHandle -Path $rootFull -Sddl $newRootSddl -Identity $newRootIdentity -IsDirectory:$true
    }
    $journalPath = Join-Path $parentFull '.wedecent-state-acl-migration.json'
    $journalTemp = "$journalPath.$([Guid]::NewGuid().ToString('N')).tmp"

    # Recover an interrupted prior migration only from a protected, validated journal.
    Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $rootFull -ParentIdentity $parentIdentity -ServiceSid $ServiceSid
    Assert-WeDecentProtectedAcl -Path $parentFull -IsDirectory:$true -ExpectedIdentity $parentIdentity -ServiceSid $ServiceSid
    if (Test-Path -LiteralPath $journalPath) {
        throw 'A prior service-state recovery journal remains; refusing to start another migration.'
    }

    $items = @(Get-ChildItem -LiteralPath $rootFull -Force -Recurse -ErrorAction Stop)
    $targets = @((Get-Item -LiteralPath $rootFull -Force)) + @($items | Sort-Object { $_.FullName.Length })
    $plans = New-Object System.Collections.Generic.List[object]

    # Complete preflight and snapshot every target before the first ACL write.
    foreach ($target in $targets) {
        $attributes = [IO.File]::GetAttributes($target.FullName)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing service state ACL migration across reparse point: $($target.FullName)"
        }
        $isDirectory = ($attributes -band [IO.FileAttributes]::Directory) -ne 0
        if (-not $isDirectory) {
            $linkCount = Get-WeDecentHardLinkCount -Path $target.FullName
            if ($linkCount -ne 1) {
                throw "Refusing service state ACL migration for multiply-linked file: $($target.FullName) (links=$linkCount)"
            }
        }

        $identity = Get-WeDecentFileIdentity -Path $target.FullName
        $originalSddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity(
            $target.FullName, $identity, $isDirectory
        )
        Assert-WeDecentRollbackSddl -Sddl $originalSddl -ServiceSid $ServiceSid -Path $target.FullName
        if ($isDirectory) {
            $expectedSddl = 'O:BA G:BA D:P(A;OICI;RC;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;' + $ServiceSid + ')'
        } else {
            $expectedSddl = 'O:BA G:BA D:P(A;;RC;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;' + $ServiceSid + ')'
        }
        $plans.Add([pscustomobject]@{
            Path = $target.FullName
            OriginalSddl = $originalSddl
            ExpectedSddl = $expectedSddl
            Identity = $identity
            IsDirectory = $isDirectory
        })
    }

    $journal = [pscustomobject]@{
        version = 2
        entries = @($plans | ForEach-Object {
            [pscustomobject]@{ path = $_.Path; sddl = $_.OriginalSddl; identity = $_.Identity; isDirectory = $_.IsDirectory }
        })
    }
    $journal | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $journalTemp -Encoding UTF8
    Protect-WeDecentMetadataAcl -Path $journalTemp
    Assert-WeDecentProtectedAcl -Path $parentFull -IsDirectory:$true -ExpectedIdentity $parentIdentity -ServiceSid $ServiceSid
    Move-Item -LiteralPath $journalTemp -Destination $journalPath -ErrorAction Stop
    $journalIdentity = Assert-WeDecentJournalFile -Path $journalPath

    try {
        # Lock every directory before touching files so untrusted users cannot
        # create new entries during the remainder of the migration.
        foreach ($plan in @($plans | Where-Object { $_.IsDirectory } | Sort-Object { $_.Path.Length })) {
            Assert-WeDecentProtectedAcl -Path $parentFull -IsDirectory:$true -ExpectedIdentity $parentIdentity -ServiceSid $ServiceSid
            if ((Assert-WeDecentJournalFile -Path $journalPath) -ne $journalIdentity) {
                throw 'Service-state migration journal was replaced before directory ACL update.'
            }
            $target = Assert-WeDecentMigrationTarget -Entry ([pscustomobject]@{
                path = $plan.Path
                identity = $plan.Identity
                isDirectory = $true
            }) -StateRoot $rootFull
            Set-WeDecentAclByHandle -Path $target.Path -Sddl $plan.ExpectedSddl -Identity $plan.Identity -IsDirectory:$true
        }

        # Re-enumerate after all directory DACLs are closed. Any entry added,
        # removed, replaced or reparse-substituted since preflight aborts.
        $currentItems = @((Get-Item -LiteralPath $rootFull -Force)) +
            @(Get-ChildItem -LiteralPath $rootFull -Force -Recurse -ErrorAction Stop)
        if ($currentItems.Count -ne $plans.Count) {
            throw 'Service-state tree changed between preflight and directory lockdown.'
        }
        $planByPath = @{}
        foreach ($plan in $plans) { $planByPath[$plan.Path] = $plan }
        foreach ($current in $currentItems) {
            $currentPath = [IO.Path]::GetFullPath($current.FullName)
            if (-not $planByPath.ContainsKey($currentPath)) {
                throw "Unexpected service-state entry appeared during migration: $currentPath"
            }
            $plan = $planByPath[$currentPath]
            $null = Assert-WeDecentMigrationTarget -Entry ([pscustomobject]@{
                path = $plan.Path
                identity = $plan.Identity
                isDirectory = $plan.IsDirectory
            }) -StateRoot $rootFull
        }

        foreach ($plan in @($plans | Where-Object { -not $_.IsDirectory })) {
            Assert-WeDecentProtectedAcl -Path $parentFull -IsDirectory:$true -ExpectedIdentity $parentIdentity -ServiceSid $ServiceSid
            if ((Assert-WeDecentJournalFile -Path $journalPath) -ne $journalIdentity) {
                throw 'Service-state migration journal was replaced before file ACL update.'
            }
            $target = Assert-WeDecentMigrationTarget -Entry ([pscustomobject]@{
                path = $plan.Path
                identity = $plan.Identity
                isDirectory = $false
            }) -StateRoot $rootFull
            Set-WeDecentAclByHandle -Path $target.Path -Sddl $plan.ExpectedSddl -Identity $plan.Identity -IsDirectory:$false
        }

        foreach ($plan in $plans) {
            $target = Assert-WeDecentMigrationTarget -Entry ([pscustomobject]@{
                path = $plan.Path
                identity = $plan.Identity
                isDirectory = $plan.IsDirectory
            }) -StateRoot $rootFull
            $actualSddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity(
                $target.Path, $plan.Identity, $plan.IsDirectory
            )
            $actualNormalized = ([Security.AccessControl.RawSecurityDescriptor]::new($actualSddl)).GetSddlForm(
                [Security.AccessControl.AccessControlSections]::Owner -bor
                [Security.AccessControl.AccessControlSections]::Group -bor
                [Security.AccessControl.AccessControlSections]::Access
            )
            $expectedNormalized = ([Security.AccessControl.RawSecurityDescriptor]::new($plan.ExpectedSddl)).GetSddlForm(
                [Security.AccessControl.AccessControlSections]::Owner -bor
                [Security.AccessControl.AccessControlSections]::Group -bor
                [Security.AccessControl.AccessControlSections]::Access
            )
            if (-not $actualNormalized.Equals($expectedNormalized, [StringComparison]::OrdinalIgnoreCase)) {
                throw "State ACL verification mismatch after migration: $($target.Path)"
            }
        }
        Assert-WeDecentJournalCoversTree -StateRoot $rootFull -Entries @($plans)
        Assert-WeDecentProtectedAcl -Path $parentFull -IsDirectory:$true -ExpectedIdentity $parentIdentity -ServiceSid $ServiceSid
        if ((Assert-WeDecentJournalFile -Path $journalPath) -ne $journalIdentity) {
            throw 'Service-state migration journal was replaced before cleanup.'
        }
        Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop
    } catch {
        $migrationError = $_
        try {
            Restore-WeDecentServiceStateAclJournal -JournalPath $journalPath -StateRoot $rootFull -ParentIdentity $parentIdentity -ServiceSid $ServiceSid
        } catch {
            throw "Service-state ACL migration failed: $($migrationError.Exception.Message). Rollback remains journaled at $journalPath and must be recovered before service startup: $($_.Exception.Message)"
        }
        throw "Service-state ACL migration failed and the original ACLs were restored: $($migrationError.Exception.Message)"
    } finally {
        Remove-Item -LiteralPath $journalTemp -Force -ErrorAction SilentlyContinue
    }
}

function Test-WeDecentMetadataTrusted {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $identity = Get-WeDecentFileIdentity -Path $Path
        $sddl = [WeDecentInstallerNative]::GetSecurityDescriptorByIdentity($Path, $identity, $false)
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
        if ($null -eq $descriptor.Owner -or
            $null -eq $descriptor.Group -or
            $null -eq $descriptor.DiscretionaryAcl -or
            ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) {
            return $false
        }
        $trusted = @('S-1-5-18', 'S-1-5-32-544')
        if ($descriptor.Owner.Value -notin $trusted -or $descriptor.Group.Value -notin $trusted) {
            return $false
        }
        for ($index = 0; $index -lt $descriptor.DiscretionaryAcl.Count; $index++) {
            $ace = $descriptor.DiscretionaryAcl.GetAce($index)
            if ($ace -isnot [Security.AccessControl.CommonAce] -or
                $ace.IsCallback -or
                $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
                $ace.SecurityIdentifier.Value -notin $trusted) {
                return $false
            }
        }
        return $true
    } catch {
        return $false
    }
}

function Assert-WeDecentMetadataShape {
    param([Parameter(Mandatory = $true)]$Metadata)
    if ([int]$Metadata.schema -ne 1 -or [string]$Metadata.product -ne 'WeDecent') {
        throw 'Installer metadata has an unsupported schema or product.'
    }
    if ([string]$Metadata.service_name -notmatch '^[A-Za-z0-9_.-]{1,128}$') {
        throw 'Installer metadata contains an invalid service name.'
    }
    if ([string]$Metadata.service_account_name -notmatch '^[A-Za-z0-9_.-]{1,64}$') {
        throw 'Installer metadata contains an invalid service account name.'
    }
    try {
        $null = [Security.Principal.SecurityIdentifier]::new([string]$Metadata.service_account_sid)
    } catch {
        throw 'Installer metadata contains an invalid service account SID.'
    }
}

function Read-WeDecentMetadata {
    $path = Get-WeDecentMetadataPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    try {
        $metadata = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        Assert-WeDecentMetadataShape $metadata
        return $metadata
    } catch {
        throw "Cannot read existing installer metadata at $path : $($_.Exception.Message)"
    }
}

function Write-WeDecentMetadata {
    param(
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][bool]$ManagedAccount,
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][string]$Version
    )
    $path = Get-WeDecentMetadataPath
    $parent = Split-Path -Parent $path
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    $payload = [ordered]@{
        schema                  = 1
        product                 = 'WeDecent'
        version                 = $Version
        service_name            = $ServiceName
        service_account_name    = $AccountName
        service_account_sid     = $AccountSid
        managed_service_account = $ManagedAccount
        install_dir             = $InstallDir
        state_dir               = $StateDir
        updated_at              = [DateTime]::UtcNow.ToString('o')
    }
    $temp = Join-Path $parent ('.installer-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $backup = $null
    try {
        $payload | ConvertTo-Json | Set-Content -LiteralPath $temp -Encoding UTF8
        Protect-WeDecentMetadataAcl $temp
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $backup = Join-Path $parent ('.installer-' + [Guid]::NewGuid().ToString('N') + '.bak')
            [IO.File]::Replace($temp, $path, $backup, $true)
        } else {
            Move-Item -LiteralPath $temp -Destination $path
        }
        Protect-WeDecentMetadataAcl $path
    } finally {
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        if ($backup) { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }
    }
}

function Get-LocalAccountName {
    param([Parameter(Mandatory = $true)][string]$Account)
    $value = $Account.Trim()
    $localPrefix = "$env:COMPUTERNAME\"
    if ($value.StartsWith('.\', [StringComparison]::OrdinalIgnoreCase)) { return $value.Substring(2) }
    if ($value.StartsWith($localPrefix, [StringComparison]::OrdinalIgnoreCase)) { return $value.Substring($localPrefix.Length) }
    return $null
}

function Assert-StandardLocalAccount {
    param([Parameter(Mandatory = $true)]$LocalUser)
    if (-not $LocalUser.SID -or [string]::IsNullOrWhiteSpace($LocalUser.Name)) {
        throw 'Service account identity is incomplete.'
    }
    if ($LocalUser.SID.Value -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-544')) {
        throw "Refusing prohibited built-in service identity $($LocalUser.SID.Value)."
    }
    $installerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($installerSid -eq $LocalUser.SID.Value) {
        throw 'Service account must be distinct from the elevated installer identity.'
    }
    $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
    if ($adminMembers | Where-Object { $_.SID -and $_.SID.Value -eq $LocalUser.SID.Value }) {
        throw "Refusing to run the terminal service as local administrator $($LocalUser.Name)."
    }
    $validator = Join-Path $BundlePath 'wd-agent.exe'
    if (-not (Test-Path -LiteralPath $validator -PathType Leaf)) {
        throw "The verified bundle account validator is missing: $validator"
    }
    $validatedSid = & $validator service validate-account "--account=$env:COMPUTERNAME\$($LocalUser.Name)"
    if ($LASTEXITCODE -ne 0) {
        throw "Dedicated service-account validation failed with exit code $LASTEXITCODE."
    }
    if ([string]$validatedSid -ne $LocalUser.SID.Value) {
        throw 'The shared service-account validator returned an unexpected SID.'
    }
}

function Get-ManifestHashes {
    param([Parameter(Mandatory = $true)][string]$ManifestPath)
    $result = @{}
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -notmatch '^(?<hash>[0-9A-Fa-f]{64})\s+\*?(?<name>.+)$') {
            throw "Malformed checksum line in $ManifestPath : $line"
        }
        $name = [IO.Path]::GetFileName($Matches['name'].Trim())
        if ($result.ContainsKey($name)) {
            throw "Duplicate checksum entry for $name"
        }
        $result[$name] = $Matches['hash'].ToLowerInvariant()
    }
    return $result
}

function Get-Sha256FileHash {
    param([Parameter(Mandatory = $true)][string]$Path)
    $stream = [IO.File]::OpenRead($Path)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha256.ComputeHash($stream)
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha256.Dispose()
        $stream.Dispose()
    }
}

function Assert-ReleaseBundle {
    $required = @($script:BinaryNames + @('VERSION.txt', 'SHA256SUMS.txt'))
    foreach ($name in $required) {
        $path = Join-Path $BundlePath $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Release bundle is missing $name at $path"
        }
    }

    $hashes = Get-ManifestHashes (Join-Path $BundlePath 'SHA256SUMS.txt')
    $verifiedHashes = @{}
    foreach ($name in $script:BinaryNames) {
        if (-not $hashes.ContainsKey($name)) {
            throw "SHA256SUMS.txt has no entry for $name"
        }
        $actual = Get-Sha256FileHash (Join-Path $BundlePath $name)
        if ($actual -ne $hashes[$name]) {
            throw "Checksum mismatch for $name"
        }
        $verifiedHashes[$name] = $hashes[$name]
    }
    $script:VerifiedBinaryHashes = $verifiedHashes

    $versionLine = Get-Content -LiteralPath (Join-Path $BundlePath 'VERSION.txt') |
        Where-Object { $_ -like 'version=*' } |
        Select-Object -First 1
    if (-not $versionLine) {
        throw 'VERSION.txt is missing version= metadata'
    }
    return $versionLine.Substring('version='.Length).Trim()
}

function Get-CryptoInt {
    param([Parameter(Mandatory = $true)][int]$UpperExclusive)
    if ($UpperExclusive -lt 1) { throw 'UpperExclusive must be positive' }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 4
        $range = [uint64]4294967296
        $limit = $range - ($range % [uint64]$UpperExclusive)
        do {
            $rng.GetBytes($bytes)
            $value = [BitConverter]::ToUInt32($bytes, 0)
        } while ([uint64]$value -ge $limit)
        return [int]([uint64]$value % [uint64]$UpperExclusive)
    } finally {
        $rng.Dispose()
    }
}

function New-ServiceAccountPassword {
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower = 'abcdefghijkmnopqrstuvwxyz'
    $digit = '23456789'
    $symbol = '!@#$%_-+='
    $all = $upper + $lower + $digit + $symbol
    $chars = New-Object System.Collections.Generic.List[char]
    foreach ($set in @($upper, $lower, $digit, $symbol)) {
        $chars.Add($set[(Get-CryptoInt $set.Length)])
    }
    while ($chars.Count -lt 32) {
        $chars.Add($all[(Get-CryptoInt $all.Length)])
    }
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = Get-CryptoInt ($i + 1)
        $tmp = $chars[$i]
        $chars[$i] = $chars[$j]
        $chars[$j] = $tmp
    }
    return -join $chars
}

function ConvertFrom-SecureStringTransient {
    param([Parameter(Mandatory = $true)][Security.SecureString]$SecureString)
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
}

function Resolve-AccountSid {
    param([Parameter(Mandatory = $true)][string]$Account)
    $localName = Get-LocalAccountName $Account
    if (-not $localName) {
        throw "Installer-managed services must use a dedicated local account; got '$Account'."
    }
    Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
    $localUser = Get-LocalUser -Name $localName -ErrorAction Stop
    Assert-StandardLocalAccount $localUser
    return $localUser.SID.Value
}

function Test-ServiceLogonRight {
    param([Parameter(Mandatory = $true)][string]$Sid)
    $work = Join-Path $env:TEMP ("wedecent-secedit-check-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $export = Join-Path $work 'export.inf'
    try {
        & secedit.exe /export /cfg $export /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
        $line = Get-Content -LiteralPath $export |
            Where-Object { $_ -match '^SeServiceLogonRight\s*=' } |
            Select-Object -First 1
        if (-not $line) { return $false }
        $needle = "*$Sid"
        foreach ($entry in ((($line -split '=', 2)[1]) -split ',')) {
            $trimmed = $entry.Trim()
            if ($trimmed -eq $needle -or $trimmed -eq $Sid) { return $true }
        }
        return $false
    } finally {
        Remove-Item -LiteralPath $work -Force -Recurse -ErrorAction SilentlyContinue
    }
}

function Set-ServiceLogonRight {
    param(
        [Parameter(Mandatory = $true)][string]$Sid,
        [Parameter(Mandatory = $true)][bool]$Present
    )
    $work = Join-Path $env:TEMP ("wedecent-secedit-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $export = Join-Path $work 'export.inf'
    $apply = Join-Path $work 'apply.inf'
    $db = Join-Path $work 'rights.sdb'
    try {
        & secedit.exe /export /cfg $export /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }

        $entries = New-Object System.Collections.Generic.List[string]
        $line = Get-Content -LiteralPath $export |
            Where-Object { $_ -match '^SeServiceLogonRight\s*=' } |
            Select-Object -First 1
        if ($line) {
            $rhs = ($line -split '=', 2)[1]
            foreach ($entry in ($rhs -split ',')) {
                $trimmed = $entry.Trim()
                if ($trimmed) { $entries.Add($trimmed) }
            }
        }

        $needle = "*$Sid"
        for ($i = $entries.Count - 1; $i -ge 0; $i--) {
            if ($entries[$i] -eq $needle -or $entries[$i] -eq $Sid) {
                $entries.RemoveAt($i)
            }
        }
        if ($Present) { $entries.Add($needle) }
        $rights = ($entries | Sort-Object -Unique) -join ','

        $content = @'
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeServiceLogonRight = {0}
'@ -f $rights
        Set-Content -LiteralPath $apply -Value $content -Encoding Unicode
        & secedit.exe /configure /db $db /cfg $apply /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit configure failed with exit code $LASTEXITCODE" }
    } finally {
        Remove-Item -LiteralPath $work -Force -Recurse -ErrorAction SilentlyContinue
    }
}

function Quote-WindowsArgument {
    param([AllowEmptyString()][string]$Value)
    if ($Value -notmatch '[\s"]') { return $Value }
    $builder = New-Object Text.StringBuilder
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') {
            $slashes++
            continue
        }
        if ($ch -eq '"') {
            [void]$builder.Append(('\' * (($slashes * 2) + 1)))
            [void]$builder.Append('"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) {
            [void]$builder.Append(('\' * $slashes))
            $slashes = 0
        }
        [void]$builder.Append($ch)
    }
    if ($slashes -gt 0) { [void]$builder.Append(('\' * ($slashes * 2))) }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Invoke-AgentServiceInstall {
    param(
        [Parameter(Mandatory = $true)][string]$AgentPath,
        [Parameter(Mandatory = $true)][Security.SecureString]$Password
    )
    $arguments = @(
        'service', 'install',
        "--service-name=$ServiceName",
        "--display-name=$DisplayName",
        "--account=.\$ServiceAccountName",
        '--account-password-stdin',
        "--state=$StateDir",
        "--name=$DeviceName",
        '--listen=',
        "--web-relay=$WebRelay",
        "--relay-slots=$RelaySlots",
        "--shell=$Shell",
        '--automatic=true',
        '--start=true'
    )
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $AgentPath
    $psi.Arguments = (($arguments | ForEach-Object { Quote-WindowsArgument $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $psi
    if (-not $process.Start()) { throw 'Failed to start wd-agent.exe service installer' }
    $plain = $null
    try {
        $plain = ConvertFrom-SecureStringTransient $Password
        $process.StandardInput.WriteLine($plain)
        $process.StandardInput.Close()
        $process.WaitForExit()
        $exitCode = $process.ExitCode
    } finally {
        $plain = $null
        $process.Dispose()
    }
    if ($exitCode -ne 0) {
        throw "wd-agent.exe service install failed with exit code $exitCode"
    }
}

function Install-Binary {
    param([string]$Source, [string]$Destination)
    $newPath = "$Destination.new"
    $backupPath = "$Destination.bak"
    Remove-Item -LiteralPath $newPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $Source -Destination $newPath -Force
    if (Test-Path -LiteralPath $Destination) {
        Move-Item -LiteralPath $Destination -Destination $backupPath -Force
    }
    Move-Item -LiteralPath $newPath -Destination $Destination -Force
}

function Rollback-Binary {
    param(
        [string]$Destination,
        [bool]$HadOriginal
    )
    $backupPath = "$Destination.bak"
    if (Test-Path -LiteralPath $backupPath) {
        Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
        Move-Item -LiteralPath $backupPath -Destination $Destination -Force
    } elseif (-not $HadOriginal) {
        Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath "$Destination.new" -Force -ErrorAction SilentlyContinue
}

function Remove-BinaryBackup {
    param([string]$Destination)
    Remove-Item -LiteralPath "$Destination.bak" -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath "$Destination.new" -Force -ErrorAction SilentlyContinue
}

function Get-BinaryDestinations {
    param([Parameter(Mandatory = $true)][string]$Directory)
    $destinations = @{}
    foreach ($name in $script:BinaryNames) {
        $destinations[$name] = Join-Path $Directory $name
    }
    return $destinations
}

function Assert-InstalledUserBinariesStopped {
    param([Parameter(Mandatory = $true)][hashtable]$Destinations)

    $targetNames = @('wd-core.exe', 'wd-ui.exe')
    $targets = @{}
    foreach ($name in $targetNames) {
        $path = [IO.Path]::GetFullPath([string]$Destinations[$name])
        $targets[$name] = $path
    }

    $conflicts = New-Object System.Collections.Generic.List[string]
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='wd-core.exe' OR Name='wd-ui.exe'" -ErrorAction Stop)
    foreach ($process in $processes) {
        $name = [string]$process.Name
        if ($targetNames -notcontains $name) { continue }
        $pidText = [string]$process.ProcessId
        $image = [string]$process.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($image)) {
            $conflicts.Add("$name (PID $pidText; executable path unavailable)")
            continue
        }
        try {
            $fullImage = [IO.Path]::GetFullPath($image)
        } catch {
            $conflicts.Add("$name (PID $pidText; executable path invalid)")
            continue
        }
        if ($fullImage.Equals($targets[$name], [StringComparison]::OrdinalIgnoreCase)) {
            $conflicts.Add("$name (PID $pidText)")
        }
    }

    if ($conflicts.Count -ne 0) {
        $running = ($conflicts | Sort-Object -Unique) -join ', '
        throw "Close installed WeDecent user processes before install/upgrade and retry. The installer will not terminate interactive processes. Running: $running"
    }
}

function Install-Binaries {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDirectory,
        [Parameter(Mandatory = $true)][hashtable]$Destinations,
        [Parameter(Mandatory = $true)][System.Collections.Generic.List[string]]$AttemptedNames,
        [Parameter(Mandatory = $true)][hashtable]$OriginalState
    )
    foreach ($name in $script:BinaryNames) {
        if (-not $script:VerifiedBinaryHashes.ContainsKey($name)) {
            throw "No pinned verified hash for $name"
        }
        $source = Join-Path $SourceDirectory $name
        $sourceHash = Get-Sha256FileHash $source
        if ($sourceHash -ne $script:VerifiedBinaryHashes[$name]) {
            throw "Release bundle changed after verification: $name"
        }
        $destination = $Destinations[$name]
        $OriginalState[$name] = Test-Path -LiteralPath $destination -PathType Leaf
        $AttemptedNames.Add($name)
        Install-Binary $source $destination
    }
}

function Assert-InstalledBinaries {
    param([Parameter(Mandatory = $true)][hashtable]$Destinations)
    foreach ($name in $script:BinaryNames) {
        if (-not $script:VerifiedBinaryHashes.ContainsKey($name)) {
            throw "No pinned verified hash for $name"
        }
        $destination = $Destinations[$name]
        if (-not (Test-Path -LiteralPath $destination -PathType Leaf)) {
            throw "Installed binary is missing: $destination"
        }
        $actual = Get-Sha256FileHash $destination
        if ($actual -ne $script:VerifiedBinaryHashes[$name]) {
            throw "Installed checksum mismatch for $name"
        }
    }
}

function Rollback-Binaries {
    param(
        [Parameter(Mandatory = $true)][System.Collections.Generic.List[string]]$AttemptedNames,
        [Parameter(Mandatory = $true)][hashtable]$OriginalState,
        [Parameter(Mandatory = $true)][hashtable]$Destinations
    )
    for ($i = $AttemptedNames.Count - 1; $i -ge 0; $i--) {
        $name = $AttemptedNames[$i]
        Rollback-Binary -Destination $Destinations[$name] -HadOriginal ([bool]$OriginalState[$name])
    }
}

function Remove-BinaryBackups {
    param([Parameter(Mandatory = $true)][hashtable]$Destinations)
    foreach ($name in $script:BinaryNames) {
        Remove-BinaryBackup $Destinations[$name]
    }
}

function Add-MachinePathEntry {
    param([string]$PathEntry)
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $parts = @($machine -split ';' | Where-Object { $_ })
    if ($parts | Where-Object { $_.TrimEnd('\') -ieq $PathEntry.TrimEnd('\') }) { return }
    [Environment]::SetEnvironmentVariable('Path', (($parts + $PathEntry) -join ';'), 'Machine')
}

function Remove-EmptyDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)

    $directory = $null
    try {
        $directory = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
            return
        }
        throw
    }
    if (-not $directory.PSIsContainer -or
        ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to remove a non-directory or reparse-point path: $Path"
    }

    $identity = Get-WeDecentFileIdentity -Path $Path
    $child = Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop |
        Select-Object -First 1
    if (-not $child) {
        if ((Get-WeDecentFileIdentity -Path $Path) -ne $identity) {
            throw "Directory identity changed before empty-directory cleanup: $Path"
        }
        Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
    }
}

function Assert-WeDecentSafeRecursiveRemoval {
    param([Parameter(Mandatory = $true)][string]$Path)

    $rootFull = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $rootPrefix = $rootFull + '\'
    $parentPath = Split-Path -Parent $rootFull
    $rootItem = Get-Item -LiteralPath $rootFull -Force -ErrorAction Stop
    if (-not $rootItem.PSIsContainer -or
        ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing recursive cleanup of a non-directory or reparse-point state root: $rootFull"
    }

    $rootIdentity = Get-WeDecentFileIdentity -Path $rootFull
    $parentIdentity = Get-WeDecentFileIdentity -Path $parentPath
    $identities = @{}
    $identities[$rootFull] = $rootIdentity
    $items = @(Get-ChildItem -LiteralPath $rootFull -Force -Recurse -ErrorAction Stop)
    foreach ($item in $items) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing recursive state cleanup across a reparse point: $($item.FullName)"
        }
        $itemFull = [IO.Path]::GetFullPath($item.FullName)
        if (-not $itemFull.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Recursive state cleanup entry escaped its root: $itemFull"
        }
        if (-not $item.PSIsContainer -and (Get-WeDecentHardLinkCount -Path $itemFull) -ne 1) {
            throw "Refusing recursive state cleanup of a hard-linked file: $itemFull"
        }
        $identities[$itemFull] = Get-WeDecentFileIdentity -Path $itemFull
    }

    foreach ($itemPath in $identities.Keys) {
        if ((Get-WeDecentFileIdentity -Path $itemPath) -ne $identities[$itemPath]) {
            throw "Filesystem identity changed during recursive state cleanup preflight: $itemPath"
        }
    }
    if ((Get-WeDecentFileIdentity -Path $parentPath) -ne $parentIdentity) {
        throw "State-root parent identity changed during recursive cleanup preflight: $parentPath"
    }

    return [pscustomobject]@{
        Path = $rootFull
        Identity = $rootIdentity
        ParentPath = $parentPath
        ParentIdentity = $parentIdentity
    }
}

function Invoke-RollbackStep {
    param(
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    try {
        & $Action
    } catch {
        Write-Warning "Rollback step failed ($Description): $($_.Exception.Message)"
    }
}

function Get-WeDecentServiceStateRecoveryJournals {
    param([Parameter(Mandatory = $true)][string]$StateDir)

    $journalName = '.wedecent-state-acl-migration.json'
    $stateFull = [IO.Path]::GetFullPath($StateDir).TrimEnd('\', '/')
    $stateParent = Split-Path -Parent $stateFull
    $rootPrefix = $stateFull + '\'
    $journals = [Collections.Generic.List[string]]::new()
    $identities = @{}
    $parentItem = $null
    $stateItem = $null

    try {
        try {
            $parentItem = Get-Item -LiteralPath $stateParent -Force -ErrorAction Stop
        } catch {
            if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
                throw
            }
        }

        if ($parentItem) {
            if (-not $parentItem.PSIsContainer -or
                ($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Service-state parent is not a regular directory.'
            }
            $parentIdentity = Get-WeDecentFileIdentity -Path $stateParent
            $identities[$stateParent] = $parentIdentity
            $parentJournal = Join-Path $stateParent $journalName
            $parentJournalItem = $null
            try {
                $parentJournalItem = Get-Item -LiteralPath $parentJournal -Force -ErrorAction Stop
            } catch {
                if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
                    throw
                }
            }
            if ($parentJournalItem) {
                if ($parentJournalItem.PSIsContainer -or
                    ($parentJournalItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Migration recovery journal is not a regular file: $parentJournal"
                }
                if ((Get-WeDecentHardLinkCount -Path $parentJournal) -ne 1) {
                    throw "Migration recovery journal is multiply-linked: $parentJournal"
                }
                $journals.Add([IO.Path]::GetFullPath($parentJournal))
                $identities[$parentJournal] = Get-WeDecentFileIdentity -Path $parentJournal
            }
        }

        try {
            $stateItem = Get-Item -LiteralPath $stateFull -Force -ErrorAction Stop
        } catch {
            if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
                throw
            }
        }

        if ($stateItem) {
            if (-not $stateItem.PSIsContainer -or
                ($stateItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Service-state root is not a regular directory.'
            }
            $stateIdentity = Get-WeDecentFileIdentity -Path $stateFull
            $identities[$stateFull] = $stateIdentity
            $items = @(Get-ChildItem -LiteralPath $stateFull -Force -Recurse -ErrorAction Stop)
            foreach ($item in $items) {
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Reparse point prevents recovery-status inspection: $($item.FullName)"
                }
                $itemFull = [IO.Path]::GetFullPath($item.FullName)
                if (-not $itemFull.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    throw "Service-state entry escaped its root during recovery scan: $itemFull"
                }
                if ($item.Name -ieq $journalName) {
                    if ($item.PSIsContainer) {
                        throw "Nested migration journal path is a directory: $itemFull"
                    }
                    if ((Get-WeDecentHardLinkCount -Path $itemFull) -ne 1) {
                        throw "Nested migration journal is multiply-linked: $itemFull"
                    }
                    $journals.Add($itemFull)
                }
                if (-not $item.PSIsContainer) {
                    $linkCount = Get-WeDecentHardLinkCount -Path $itemFull
                    if ($linkCount -ne 1) {
                        throw "Multiply-linked file prevents recovery-status inspection: $itemFull"
                    }
                }
                $identities[$itemFull] = Get-WeDecentFileIdentity -Path $itemFull
            }

            if ((Get-WeDecentFileIdentity -Path $stateFull) -ne $stateIdentity) {
                throw 'Service-state root identity changed during recovery scan.'
            }
        }

        foreach ($itemPath in $identities.Keys) {
            if ((Get-WeDecentFileIdentity -Path $itemPath) -ne $identities[$itemPath]) {
                throw "Filesystem identity changed during service-state recovery scan: $itemPath"
            }
        }
        if ($parentItem -and
            (Get-WeDecentFileIdentity -Path $stateParent) -ne $parentIdentity) {
            throw 'Service-state parent identity changed during recovery scan.'
        }
        return $journals.ToArray()
    } catch {
        throw "Cannot establish service-state recovery-journal status for '$StateDir': $($_.Exception.Message)"
    }
}

function Test-WeDecentServiceStateRecoveryPending {
    param(
        [Parameter(Mandatory = $true)][string]$StateDir,
        [string]$FailureMessage = ''
    )
    if ($FailureMessage -match '(?i)(journal|rollback (?:failed|remains|did not complete))') { return $true }
    try {
        $journals = @(Get-WeDecentServiceStateRecoveryJournals -StateDir $StateDir)
        return ($journals.Count -gt 0)
    } catch {
        Write-Warning "Cannot establish service-state recovery status for '$StateDir'; preserving state and service identity: $($_.Exception.Message)"
        return $true
    }
}

function Invoke-WeDecentFreshInstallStateCleanup {
    param(
        [Parameter(Mandatory = $true)][string]$StateDir,
        [Parameter(Mandatory = $true)][bool]$StateExisted,
        [Parameter(Mandatory = $true)][bool]$StateParentExisted,
        [Parameter(Mandatory = $true)][bool]$StateInitializationComplete,
        [Parameter(Mandatory = $true)][bool]$CreatedAccount,
        [Parameter(Mandatory = $true)][string]$ServiceAccountName,
        [string]$ServiceAccountSid = '',
        [string]$FailureMessage = ''
    )

    $recoveryPending = Test-WeDecentServiceStateRecoveryPending -StateDir $StateDir -FailureMessage $FailureMessage
    $stateCleanupComplete = $true
    if ($recoveryPending) {
        Write-Warning "Preserving service-state directory '$StateDir' and its recovery material."
    } elseif (-not $StateExisted) {
        try {
            $stateItem = $null
            try {
                $stateItem = Get-Item -LiteralPath $StateDir -Force -ErrorAction Stop
            } catch {
                if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
                    throw
                }
            }
            if ($stateItem) {
                if (-not $stateItem.PSIsContainer -or
                    ($stateItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw 'Installer-created state path is not a regular directory.'
                }
                $removal = Assert-WeDecentSafeRecursiveRemoval -Path $StateDir
                $remainingJournals = @(Get-WeDecentServiceStateRecoveryJournals -StateDir $StateDir)
                if ($remainingJournals.Count -gt 0) {
                    throw "Recovery journals appeared before state cleanup: $($remainingJournals -join ', ')"
                }
                if ((Get-WeDecentFileIdentity -Path $removal.Path) -ne $removal.Identity -or
                    (Get-WeDecentFileIdentity -Path $removal.ParentPath) -ne $removal.ParentIdentity) {
                    throw 'State-root or parent identity changed immediately before recursive cleanup.'
                }
                $remainingJournals = @(Get-WeDecentServiceStateRecoveryJournals -StateDir $StateDir)
                if ($remainingJournals.Count -gt 0) {
                    throw "Recovery journals appeared immediately before state deletion: $($remainingJournals -join ', ')"
                }
                Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction Stop
                if (Test-Path -LiteralPath $StateDir -ErrorAction Stop) {
                    throw 'Installer-created state directory remains after cleanup.'
                }
            }
        } catch {
            $stateCleanupComplete = $false
            Write-Warning "Cannot safely remove installer-created state directory '$StateDir': $($_.Exception.Message)"
        }
        if (-not $StateParentExisted -and $stateCleanupComplete) {
            $stateParent = Split-Path -Parent ([IO.Path]::GetFullPath($StateDir))
            try {
                Remove-EmptyDirectory -Path $stateParent
                if (Test-Path -LiteralPath $stateParent -ErrorAction Stop) {
                    $remaining = Get-ChildItem -LiteralPath $stateParent -Force -ErrorAction Stop | Select-Object -First 1
                    if ($remaining) { throw 'Installer-created state parent contains unexpected recovery material.' }
                }
            } catch {
                $stateCleanupComplete = $false
                Write-Warning "Cannot establish cleanup of installer-created state parent '$stateParent': $($_.Exception.Message)"
            }
        }
    }

    $preserveServiceIdentity = $recoveryPending -or
        ($StateExisted -and $StateInitializationComplete) -or
        (-not $stateCleanupComplete)
    if ($CreatedAccount) {
        if ($preserveServiceIdentity) {
            Write-Warning "Preserving installer-created service identity '$ServiceAccountName' (SID '$ServiceAccountSid') because state may still depend on it."
            Write-Warning "Its generated password was not persisted. After recovery, reset the password and use -AdoptExistingServiceAccount with an explicit PSCredential for a later installer retry."
        } else {
            Invoke-RollbackStep 'remove installer-created service account' {
                Remove-LocalUser -Name $ServiceAccountName -ErrorAction Stop
            }
        }
    }
    return $preserveServiceIdentity
}

Assert-Administrator
if ([string]::IsNullOrWhiteSpace($BundlePath)) { $BundlePath = $PSScriptRoot }
if ([string]::IsNullOrWhiteSpace($BundlePath)) { throw 'Cannot determine installer bundle path.' }
$BundlePath = (Resolve-Path -LiteralPath $BundlePath).Path
$InstallDir = Assert-SafeChildPath -Path $InstallDir -Root $env:ProgramFiles -Label 'InstallDir'
$StateDir = Assert-SafeChildPath -Path $StateDir -Root (Join-Path $env:ProgramData 'WeDecent') -Label 'StateDir'
$version = Assert-ReleaseBundle
$metadataPath = Get-WeDecentMetadataPath
$metadata = Read-WeDecentMetadata
$metadataTrusted = $false
if ($metadata) {
    $metadataTrusted = Test-WeDecentMetadataTrusted $metadataPath
    if (-not $metadataTrusted) {
        Write-Warning 'Existing installer metadata is not ACL-trusted; installer ownership claims will not be preserved.'
    }
}
$service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
$binaryDestinations = Get-BinaryDestinations -Directory $InstallDir
Assert-InstalledUserBinariesStopped -Destinations $binaryDestinations
$wdDestination = $binaryDestinations['wd.exe']
$agentDestination = $binaryDestinations['wd-agent.exe']

if ($service) {
    if ($service.StartName -match '^(LocalSystem|LocalService|NetworkService|NT AUTHORITY\\(SYSTEM|LocalService|NetworkService))$') {
        throw "Refusing to upgrade service running as built-in identity $($service.StartName)"
    }
    $expectedAgent = '^(?:"' + [Regex]::Escape($agentDestination) + '"|' + [Regex]::Escape($agentDestination) + ')(?:\s|$)'
    if ($service.PathName -notmatch $expectedAgent) {
        throw "Existing service binary path is not $agentDestination; refusing to rewrite an unrelated service"
    }
    $localName = Get-LocalAccountName $service.StartName
    if (-not $localName) { throw "Installer-managed services must use a dedicated local account; got '$($service.StartName)'." }
    Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
    $localUser = Get-LocalUser -Name $localName -ErrorAction Stop
    Assert-StandardLocalAccount $localUser
    $accountSid = $localUser.SID.Value
    $managed = $false
    if ($metadataTrusted -and $metadata.service_account_sid -eq $accountSid) {
        $managed = [bool]$metadata.managed_service_account
    }

    # Upgrade only the state tree already configured on this service. An
    # explicit -StateDir must match it; never migrate a different directory.
    $serviceStateDir = Get-WeDecentServiceStatePath -ServiceCommandLine $service.PathName
    $serviceStateDir = Assert-SafeChildPath -Path $serviceStateDir -Root (Join-Path $env:ProgramData 'WeDecent') -Label 'Existing service StateDir'
    if ($PSBoundParameters.ContainsKey('StateDir')) {
        $requestedStateDir = [IO.Path]::GetFullPath($StateDir).TrimEnd('\\', '/')
        if (-not $requestedStateDir.Equals($serviceStateDir, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Explicit -StateDir does not match the existing service state path $serviceStateDir"
        }
    }
    $StateDir = $serviceStateDir

    if (-not $PSCmdlet.ShouldProcess("$InstallDir and service '$ServiceName'", "Upgrade WeDecent to $version")) { return }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Write-Host "Upgrading existing $ServiceName service; state and service account will be preserved."
    $serviceWasRunning = $service.State -eq 'Running'
    if ($service.State -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
        (Get-Service -Name $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    $attemptedBinaryNames = [System.Collections.Generic.List[string]]::new()
    $binaryOriginalState = @{}
    $stateMigrationAttempted = $false
    $stateMigrationComplete = $false
    try {
        # Existing-service upgrades must run the same preflight, migration and
        # post-migration ACL verification as fresh installs before SCM restart.
        $stateMigrationAttempted = $true
        Initialize-WeDecentServiceState -Path $StateDir -ServiceSid $accountSid
        $stateMigrationComplete = $true

        Install-Binaries -SourceDirectory $BundlePath -Destinations $binaryDestinations -AttemptedNames $attemptedBinaryNames -OriginalState $binaryOriginalState
        Assert-InstalledBinaries -Destinations $binaryDestinations
        Start-Service -Name $ServiceName
        (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Write-WeDecentMetadata -AccountSid $accountSid -ManagedAccount $managed -AccountName $localName -Version $version
    } catch {
        $failed = $_
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Invoke-RollbackStep 'restore installed binaries' {
            Rollback-Binaries -AttemptedNames $attemptedBinaryNames -OriginalState $binaryOriginalState -Destinations $binaryDestinations
        }
        if ($serviceWasRunning -and $stateMigrationComplete) {
            Invoke-RollbackStep 'restart previous agent service after verified state migration' {
                Start-Service -Name $ServiceName
                (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
            }
        } elseif ($stateMigrationAttempted) {
            Write-Warning 'Service remains stopped because state migration did not complete and verify. Preserve the recovery journal and resolve it before service startup.'
        }
        throw "Upgrade failed; rollback was attempted: $($failed.Exception.Message)"
    }
    Remove-BinaryBackups -Destinations $binaryDestinations
} else {
    Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
    $localUser = Get-LocalUser -Name $ServiceAccountName -ErrorAction SilentlyContinue
    if ($localUser) { Assert-StandardLocalAccount $localUser }

    if (-not $PSCmdlet.ShouldProcess("$InstallDir and service '$ServiceName'", "Install WeDecent $version")) { return }

    $installDirExisted = Test-Path -LiteralPath $InstallDir -PathType Container
    $stateParent = Split-Path -Parent $StateDir
    $stateParentExisted = Test-Path -LiteralPath $stateParent -PathType Container
    $stateExisted = Test-Path -LiteralPath $StateDir -PathType Container
    $createdAccount = $false
    $hadLogonRight = $false
    $stateInitializationComplete = $false
    $originalMachinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $managed = $false
    $password = $null
    $attemptedBinaryNames = [System.Collections.Generic.List[string]]::new()
    $binaryOriginalState = @{}

    try {
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        if ($localUser) {
            $metadataManaged = $metadataTrusted -and [bool]$metadata.managed_service_account -and $metadata.service_account_sid -eq $localUser.SID.Value
            if ($metadataManaged) {
                $plainGenerated = New-ServiceAccountPassword
                try {
                    $password = ConvertTo-SecureString $plainGenerated -AsPlainText -Force
                    Set-LocalUser -Name $ServiceAccountName -Password $password
                } finally {
                    $plainGenerated = $null
                }
                $managed = $true
            } elseif ($AdoptExistingServiceAccount) {
                if (-not $ServiceAccountCredential) {
                    throw '-AdoptExistingServiceAccount requires -ServiceAccountCredential for a pre-existing account.'
                }
                $password = $ServiceAccountCredential.Password
            } else {
                throw "Local account $ServiceAccountName already exists but is not recorded as trusted installer-managed. Use -AdoptExistingServiceAccount with an in-memory PSCredential, or choose another account name."
            }
        } else {
            if ($ServiceAccountCredential) {
                $password = $ServiceAccountCredential.Password
            } else {
                $plainGenerated = New-ServiceAccountPassword
                try {
                    $password = ConvertTo-SecureString $plainGenerated -AsPlainText -Force
                } finally {
                    $plainGenerated = $null
                }
            }
            $localUser = New-LocalUser -Name $ServiceAccountName -Password $password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'WeDecent dedicated terminal service account'
            $createdAccount = $true
            $managed = $true
        }

        Assert-StandardLocalAccount $localUser
        $hadLogonRight = Test-ServiceLogonRight -Sid $localUser.SID.Value
        if (-not $hadLogonRight) { Set-ServiceLogonRight -Sid $localUser.SID.Value -Present $true }

        # Provision or migrate state before the service starts, using a fixed
        # owner and an explicit DACL for the dedicated service identity.
        Initialize-WeDecentServiceState -Path $StateDir -ServiceSid $localUser.SID.Value
        $stateInitializationComplete = $true

        Install-Binaries -SourceDirectory $BundlePath -Destinations $binaryDestinations -AttemptedNames $attemptedBinaryNames -OriginalState $binaryOriginalState
        Assert-InstalledBinaries -Destinations $binaryDestinations
        Invoke-AgentServiceInstall -AgentPath $agentDestination -Password $password

        $finalService = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        if (-not $finalService -or $finalService.State -ne 'Running') {
            throw "$ServiceName is not running after installation"
        }
        $finalSid = Resolve-AccountSid $finalService.StartName
        if ($finalSid -ne $localUser.SID.Value) {
            throw 'Installed service account SID does not match the expected local account.'
        }

        if ($AddToMachinePath) { Add-MachinePathEntry $InstallDir }
        Write-WeDecentMetadata -AccountSid $localUser.SID.Value -ManagedAccount $managed -AccountName $ServiceAccountName -Version $version
        Remove-BinaryBackups -Destinations $binaryDestinations
    } catch {
        $failed = $_
        Invoke-RollbackStep 'remove partially created service' {
            $createdService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if ($createdService) {
                Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
                & sc.exe delete $ServiceName | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code $LASTEXITCODE" }
            }
        }
        Invoke-RollbackStep 'restore installed binaries' {
            Rollback-Binaries -AttemptedNames $attemptedBinaryNames -OriginalState $binaryOriginalState -Destinations $binaryDestinations
        }
        if ($AddToMachinePath) {
            Invoke-RollbackStep 'restore machine PATH' {
                [Environment]::SetEnvironmentVariable('Path', $originalMachinePath, 'Machine')
            }
        }
        if (-not $installDirExisted) {
            Invoke-RollbackStep 'remove empty installer-created install directory' {
                Remove-EmptyDirectory -Path $InstallDir
            }
        }
        if ($localUser -and -not $hadLogonRight) {
            Invoke-RollbackStep 'remove SeServiceLogonRight' {
                Set-ServiceLogonRight -Sid $localUser.SID.Value -Present $false
            }
        }
        $null = Invoke-WeDecentFreshInstallStateCleanup -StateDir $StateDir -StateExisted $stateExisted -StateParentExisted $stateParentExisted -StateInitializationComplete $stateInitializationComplete -CreatedAccount $createdAccount -ServiceAccountName $ServiceAccountName -ServiceAccountSid $(if ($localUser) { $localUser.SID.Value } else { '' }) -FailureMessage $failed.Exception.Message
        throw "Fresh installation failed; rollback was attempted: $($failed.Exception.Message)"
    }
}

if ($service -and $AddToMachinePath) { Add-MachinePathEntry $InstallDir }

$finalService = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
if (-not $finalService -or $finalService.State -ne 'Running') { throw "$ServiceName is not running after installation" }

Write-Host "WeDecent $version installed successfully."
Write-Host "Client:    $wdDestination"
Write-Host "Agent:     $agentDestination"
Write-Host "RouterCtl: $($binaryDestinations['wd-routerctl.exe'])"
Write-Host "Core:      $($binaryDestinations['wd-core.exe'])"
Write-Host "UI:        $($binaryDestinations['wd-ui.exe'])"
Write-Host "State:     $StateDir"
Write-Host "Service:   $ServiceName ($($finalService.StartName))"
Write-Host 'wd-core.exe and wd-ui.exe are installed for same-user launch; the installer does not register them as services or autostart entries.'
