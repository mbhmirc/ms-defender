# Known cloud sync folders of the current user. Reads HKCU, the Dropbox settings
# file and folder names only. A client with a custom location may be missed.
function Get-DefenderSyncRoots {
    $env:OneDrive;$env:OneDriveCommercial;$env:OneDriveConsumer
    if ($env:OS -ne 'Windows_NT') { return }
    # SharePoint and Teams libraries sync outside the OneDrive folder.
    $mounts=@(foreach ($entry in @(Get-ChildItem -LiteralPath 'HKCU:\Software\SyncEngines\Providers\OneDrive' -ErrorAction SilentlyContinue)) {
        [string]$entry.GetValue('MountPoint')
    })
    if ($env:LOCALAPPDATA) {
        try {
            $info=ConvertFrom-Json ([IO.File]::ReadAllText([IO.Path]::Combine($env:LOCALAPPDATA,'Dropbox\info.json')))
            $mounts+=@($info.PSObject.Properties | ForEach-Object { $_.Value.PSObject.Properties | Where-Object Name -eq 'path' | ForEach-Object { [string]$_.Value } })
        } catch { Write-Debug 'No readable Dropbox settings.' }
    }
    if ($env:USERPROFILE) {
        foreach ($name in 'Dropbox','Google Drive','My Drive','iCloudDrive','iCloud Drive','iCloudPhotos','Pictures\iCloud Photos') {
            $mounts+=[IO.Path]::Combine($env:USERPROFILE,$name)
        }
        # Work accounts use names such as Dropbox (Example).
        try { $mounts+=@([IO.Directory]::GetDirectories($env:USERPROFILE,'Dropbox (*')) } catch { Write-Debug 'Profile folder not listed.' }
    }
    # Google Drive for desktop normally mounts its own volume, shown as a fixed
    # drive. Skip network drives: asking a disconnected one can take a long time.
    foreach ($volume in [IO.DriveInfo]::GetDrives()) {
        try { if ($volume.DriveType -in 'Fixed','Removable' -and $volume.IsReady -and $volume.VolumeLabel -like 'Google Drive*') { $mounts+=$volume.Name } }
        catch { Write-Debug 'Volume label not readable.' }
    }
    # Ignore values that are not absolute local paths.
    $mounts | Where-Object { $_ -match '\A[a-z]:\\[^:*?"<>|]*\z' }
}

# Windows validation outputs may contain raw traces, identities and event data.
# Reject remote providers before looking up any files. Walk from the drive
# root so a redirected ancestor is never used to open the next component.
function Resolve-ValidationOutput {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$Repository,
        [string[]]$SyncRoots=@(Get-DefenderSyncRoots))
    Resolve-LocalEvidencePath -Path $Path -Blocked (@($Repository)+@($SyncRoots))
}

# Offline imports use the same path checks. Synthetic fixtures may live in
# the checkout, while live validation additionally blocks the repository.
function Resolve-LocalEvidencePath {
    param([Parameter(Mandatory)][string]$Path,[switch]$InputFile,[switch]$OutputFile,[switch]$InputEntry,
        [string[]]$Blocked=@(Get-DefenderSyncRoots))
    if ($Path -match '^[\\/]{2}|::|^(?![a-z]:[\\/])[^\\/]+:') {throw 'Use a private local filesystem path.'}
    $base=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($env:OS -ne 'Windows_NT') {
        if (-not $base.StartsWith('/') -or $base.StartsWith('//')) {throw 'Use a local filesystem path.'}
        return [IO.Path]::GetFullPath($base)
    }
    if ($base -notmatch '\A[a-z]:\\[^:]*\z') {throw 'Use a local filesystem path.'}
    $base=[IO.Path]::GetFullPath($base)
    $drive=[IO.Path]::GetPathRoot($base)
    if ([IO.DriveInfo]::new($drive).DriveType -notin 'Fixed','Removable','Ram') {throw 'Use a local drive.'}
    foreach ($skip in $Blocked) {
        if (-not $skip) {continue}
        $prefix=[IO.Path]::GetFullPath($skip).TrimEnd('\')+'\'
        if (($base.TrimEnd('\')+'\').StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Keep evidence outside the blocked directories and cloud sync folders.'
        }
    }
    $parent=$drive
    $existing=$true
    foreach ($part in $base.Substring($drive.Length).Split('\')) {
        if (-not $part) {continue}
        if ($part -match '^(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)|[. ]$|[?*]|~[0-9]+(?:\.[^.]*)?$') {throw 'Do not use ambiguous or short names for evidence.'}
        if (-not $existing) {continue}
        $parent=[IO.Path]::Combine($parent,$part)
        try { $attr=[IO.File]::GetAttributes($parent) }
        catch [IO.FileNotFoundException] { $existing=$false;continue }
        catch [IO.DirectoryNotFoundException] { $existing=$false;continue }
        $file=($InputFile -or $OutputFile) -and $parent -eq $base
        $entry=$InputEntry -and !$InputFile -and !$OutputFile -and $parent -eq $base
        if ($attr -band [IO.FileAttributes]::ReparsePoint -or (!$entry -and $file -eq [bool]($attr -band [IO.FileAttributes]::Directory))) {
            throw 'Expected a local path without links or redirected ancestors.'
        }
    }
    if ($OutputFile -and $drive -eq $base) {throw 'Expected a private local output file.'}
    if (($InputFile -or $InputEntry) -and (-not $existing -or $drive -eq $base)) {throw 'Missing local evidence file.'}
    $base
}

# Per-user default for audit and validation output, outside the checkout.
function Get-DefenderPrivateOutputRoot {
    param([string]$Child)
    $local=$env:LOCALAPPDATA
    if (-not $local) { $local=[Environment]::GetFolderPath('LocalApplicationData') }
    if (-not $local) { throw 'No local application data folder. Specify a private output folder.' }
    $root=Join-Path $local 'Defender2'
    if ($Child) { $root=Join-Path $root $Child }
    $root
}

# SYSTEM, Administrators and the current user, with inheritance turned off.
function New-PrivateDirectorySecurity {
    $security=New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none=[Security.AccessControl.PropagationFlags]::None
    $full=[Security.AccessControl.FileSystemRights]::FullControl
    $allow=[Security.AccessControl.AccessControlType]::Allow
    $sids=@((New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'),
        (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'),
        [Security.Principal.WindowsIdentity]::GetCurrent().User)
    $seen=@{}
    foreach ($sid in $sids) {
        if ($seen.ContainsKey($sid.Value)) { continue }
        $seen[$sid.Value]=$true
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,$full,$inherit,$none,$allow)))
    }
    $security
}

# Name the broad local groups that can read a folder or the files in it.
function Get-BroadOutputAccess {
    param([Parameter(Mandatory)][string]$Path)
    if ($env:OS -ne 'Windows_NT') { return }
    $broad=@{'S-1-1-0'='Everyone';'S-1-5-11'='Authenticated Users';'S-1-5-32-545'='Users';'S-1-5-4'='Interactive'}
    $found=@{}
    $acl=Get-Acl -LiteralPath $Path
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        $rights=[int]$rule.FileSystemRights
        $reads=($rights -band 1) -or ($rights -band [int]::MinValue)
        if ($rule.AccessControlType -eq 'Allow' -and $reads -and $broad.ContainsKey($rule.IdentityReference.Value)) {
            $found[$broad[$rule.IdentityReference.Value]]=$true
        }
    }
    @($found.Keys | Sort-Object)
}

# Check an output folder against the checkout and sync roots, then create each
# missing level with a private DACL. Existing folders keep their ACL; a folder
# readable by a broad local group produces a warning.
function New-PrivateOutputDirectory {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$Repository,
        [string[]]$SyncRoots=@(Get-DefenderSyncRoots))
    $target=Resolve-ValidationOutput -Path $Path -Repository $Repository -SyncRoots $SyncRoots
    if ($env:OS -ne 'Windows_NT') { return [IO.Directory]::CreateDirectory($target).FullName }
    $drive=[IO.Path]::GetPathRoot($target)
    $current=$drive
    $createdTarget=$false
    foreach ($part in $target.Substring($drive.Length).Split('\')) {
        if (-not $part) { continue }
        $current=[IO.Path]::Combine($current,$part)
        if ([IO.Directory]::Exists($current)) { continue }
        $security=New-PrivateDirectorySecurity
        if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($current),$security) }
        else { $null=[IO.Directory]::CreateDirectory($current,$security) }
        # Creation does nothing when another process made the folder first.
        if (-not (Get-Acl -LiteralPath $current).AreAccessRulesProtected) { throw 'The output folder changed during creation.' }
        if ($current -eq $target) { $createdTarget=$true }
    }
    $target=Resolve-ValidationOutput -Path $target -Repository $Repository -SyncRoots $SyncRoots
    if (-not $createdTarget) {
        $broad=@(Get-BroadOutputAccess $target)
        if ($broad.Count) {
            Write-Warning ("The output folder is readable by {0}. Use a private folder for Defender evidence." -f ($broad -join ', '))
        }
    }
    $target
}
