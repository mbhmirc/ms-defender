# Windows validation outputs may contain raw traces, identities and event data.
# Reject remote providers before looking up any files. Walk from the drive
# root so a redirected ancestor is never used to open the next component.
function Resolve-ValidationOutput {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$Repository,
        [string[]]$SyncRoots=@($env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer))
    Resolve-LocalEvidencePath -Path $Path -Blocked (@($Repository)+@($SyncRoots))
}

# Offline imports use the same path checks. Synthetic fixtures may live in
# the checkout, while live validation additionally blocks the repository.
function Resolve-LocalEvidencePath {
    param([Parameter(Mandatory)][string]$Path,[switch]$InputFile,[switch]$OutputFile,[switch]$InputEntry,
        [string[]]$Blocked=@($env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer))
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
            throw 'Keep evidence outside the blocked directories and OneDrive.'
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
