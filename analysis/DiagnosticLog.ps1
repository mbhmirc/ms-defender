# Parse saved text only. Compile lazily for standalone scripts and module users.
function Initialize-DefenderDiagnosticLog {
    if ('DefenderEvidence.SignatureHistory' -as [type]) {return}
    $code=@(foreach ($part in 'DiagnosticLog.cs','LogValidation.cs','SignatureHistory.cs','SignatureValidation.cs','CommandHistory.cs','CommandValidation.cs') {
        [IO.File]::ReadAllText((Join-Path $PSScriptRoot $part))
    }) -join [environment]::NewLine
    Add-Type -TypeDefinition $code -ErrorAction Stop
}

function Read-DefenderDiagnosticLog($Reader,$Entry) {
    $before=$Reader.Sources.Count
    $stream=$null
    try {
        $stream=[IO.File]::Open($Entry.Location,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $encoding=Get-DefenderTextEncoding $stream -Strict
        $Reader.Read($stream,$encoding,$Entry.File,$Entry.Sha256)
    } catch {
        if ($Reader.Sources.Count -eq $before) { $Reader.Unavailable($Entry.File,$Entry.Sha256) }
        throw
    } finally { if ($stream) { $stream.Dispose() } }
}

function Set-SignatureSummary($Intel,$History) {
    # Preserve a single attempt in the legacy summary. Never combine fields
    # from different updates, or copy raw command arguments by default.
    $Intel['SignatureHistory']=$History
    $current=@($History.Sources|Where-Object Copy -eq 'Current'|ForEach-Object {
        if ($_.DuplicateOf) { $_.DuplicateOf } else { $_.Id }
    }|Sort-Object -Unique)
    if ($current.Count -ne 1) {return}
    $first=$History.Attempts|Where-Object {$_.SourceId -eq $current[0] -and $_.StartUtc -and -not $_.Partial -and -not $_.Conflict}|Select-Object -First 1
    if ($first) {
        $Intel['SignatureUpdateStub']=[pscustomobject]@{
            StartTime=$first.StartUtc;Administrator=$first.Administrator;StubVersion=$first.StubVersion
            ProductStatus=$first.ProductStatus;ProductEngineVersion=$first.EngineVersion
        }
    }
}
