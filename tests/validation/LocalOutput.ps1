. (Join-Path $PSScriptRoot '../../analysis/LocalOutput.ps1')

function Resolve-ValidationEventInput([string]$Path) {
    $file=Resolve-LocalEvidencePath -Path $Path -InputFile
    $source=Get-Item -LiteralPath $file -Force -ErrorAction Stop
    if ($source -isnot [IO.FileInfo] -or $source.Extension -ne '.evtx' -or
        $source.Length -le 0 -or $source.Length -gt 64MB -or $source.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Use an existing, nonempty local EVTX with the two EICAR records.'
    }
    $source.FullName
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
