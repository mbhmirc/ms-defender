# Windows validation outputs may contain raw traces, identities and event data.
# Reject remote providers before looking up any files. Walk from the drive
# root so a redirected ancestor is never used to open the next component.
function Resolve-ValidationOutput {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$Repository,
        [string[]]$SyncRoots=@($env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer))
    if ($Path -match '^[\\/]{2}|::|^(?![a-z]:[\\/])[^\\/]+:') {throw 'Use a private local output directory.'}
    $base=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($base -notmatch '\A[a-z]:\\[^:]*\z') {throw 'Use a local filesystem path.'}
    $base=[IO.Path]::GetFullPath($base)
    $drive=[IO.Path]::GetPathRoot($base)
    if ([IO.DriveInfo]::new($drive).DriveType -notin 'Fixed','Removable','Ram') {throw 'Use a local drive.'}
    $blocked=@($Repository)+@($SyncRoots)
    foreach ($skip in $blocked) {
        if (-not $skip) {continue}
        $prefix=[IO.Path]::GetFullPath($skip).TrimEnd('\')+'\'
        if (($base.TrimEnd('\')+'\').StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Keep validation files outside the repository and OneDrive.'
        }
    }
    $parent=$drive
    $existing=$true
    foreach ($part in $base.Substring($drive.Length).Split('\')) {
        if (-not $part) {continue}
        if ($part -match '[. ]$|[?*]|~[0-9]+(?:\.[^.]*)?$') {throw 'Do not use ambiguous or short names for validation output.'}
        if (-not $existing) {continue}
        $parent=[IO.Path]::Combine($parent,$part)
        try { $attr=[IO.File]::GetAttributes($parent) }
        catch [IO.FileNotFoundException] { $existing=$false;continue }
        catch [IO.DirectoryNotFoundException] { $existing=$false;continue }
        if ($attr -band [IO.FileAttributes]::ReparsePoint -or -not ($attr -band [IO.FileAttributes]::Directory)) {
            throw 'Validation output requires a local directory without links or redirected ancestors.'
        }
    }
    $base
}

function Resolve-ValidationEventFile([string]$Path,[string]$Repository) {
    if ($Path -match '^[\\/]{2}|::|^(?![a-z]:[\\/])[^\\/]+:') {throw 'Use a new local EVTX file.'}
    $file=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $name=[IO.Path]::GetFileName($file)
    if ([IO.Path]::GetExtension($name) -ne '.evtx' -or $name -match '[:?*]') {throw 'Choose a new .evtx file.'}
    $parent=Resolve-ValidationOutput ([IO.Path]::GetDirectoryName($file)) $Repository
    $full=[IO.Path]::Combine($parent,$name)
    if (-not [IO.Directory]::Exists($parent) -or (Test-Path -LiteralPath $full)) {
        throw 'Choose a new .evtx file in an existing local directory.'
    }
    $full
}
