# Add-Type cannot replace a loaded type. Every compiled reader set carries the
# hash of its source, so an import after an update stops with a clear message
# instead of running new scripts against old types.
function Get-DefenderReaderHash([string[]]$Path) {
    $text=@(foreach ($file in $Path) { [IO.File]::ReadAllText($file) }) -join [string][char]10
    $text=$text.Replace(([string][char]13+[char]10),[string][char]10)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','') }
    finally { $sha.Dispose() }
}

function Get-DefenderReaderStamp([string]$Set,[string[]]$Path) {
    [environment]::NewLine+'namespace DefenderReaderSource { public static class '+$Set+
        ' { public const string Sha256="'+(Get-DefenderReaderHash $Path)+'"; } }'
}

# The platform replay and gzip readers compile on their own.
function Get-DefenderReaderFile([ValidateSet('PlatformReader','ReplayProjection','SingleGzip')][string]$Set) {
    $parts=if ($Set -eq 'ReplayProjection') { 'ReferenceFeed.cs','ReplayFields.cs','ReplaySummary.cs' } else { "$Set.cs" }
    foreach ($part in $parts) { Join-Path $PSScriptRoot $part }
}

# True for a current type, false if it still has to be compiled.
function Test-DefenderReaderLoaded([string]$Type,[string]$Set,[string[]]$Path) {
    if (-not ($Type -as [type])) { return $false }
    # Check once per import. A new import starts with an empty script scope.
    $checked=Get-Variable -Name DefenderCheckedReaders -Scope Script -ValueOnly -ErrorAction Ignore
    if ($null -eq $checked) { $checked=@{}; $script:DefenderCheckedReaders=$checked }
    if ($checked.ContainsKey($Set)) { return $true }
    $stamp="DefenderReaderSource.$Set" -as [type]
    if (-not $stamp -or $stamp::Sha256 -cne (Get-DefenderReaderHash $Path)) {
        throw 'This session has already loaded an older version of the Defender readers. Restart PowerShell to load the updated readers.'
    }
    $checked[$Set]=$true
    return $true
}
