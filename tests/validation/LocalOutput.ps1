. (Join-Path $PSScriptRoot '../../analysis/LocalOutput.ps1')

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
