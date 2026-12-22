# Parse saved text only. Compile lazily for standalone scripts and module users.
. (Join-Path $PSScriptRoot 'ReaderSource.ps1')
function Initialize-DefenderDiagnosticLog {
    $files=@(foreach ($part in 'DiagnosticLog.cs','LogValidation.cs','AnalyzerInventory.cs','AnalyzerOptions.cs','OptionValidation.cs','AnalyzerComponents.cs','SensorIdentity.cs','SensorValidation.cs','SettingOrigins.cs','OriginValidation.cs','ExclusionTrail.cs','SignatureHistory.cs','SignatureValidation.cs','CommandHistory.cs','CommandValidation.cs','ServiceHistory.cs','ServiceValidation.cs','RegistryHistory.cs','RegistryValidation.cs',
        'OperationalLog.cs','OperationalFields.cs','OperationalChanges.cs','OperationalValidation.cs','ChangeSources.cs','ChangeValidation.cs',
        'ArchiveJournal.cs','JournalValidation.cs','FirewallLog.cs','FirewallValidation.cs','FirewallPreview.cs','FirewallRules.cs',
        'PreferenceField.cs','Preferences.cs','PreferenceEvent.cs','PreferenceWindows.cs') {
        Join-Path $PSScriptRoot $part
    })
    if (Test-DefenderReaderLoaded 'DefenderEvidence.SignatureHistory' DiagnosticLog $files) { return }
    $code=(@(foreach ($file in $files) { [IO.File]::ReadAllText($file) }) -join [environment]::NewLine)+(Get-DefenderReaderStamp DiagnosticLog $files)
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        Add-Type -TypeDefinition $code -CompilerOptions '/optimize+' -ErrorAction Stop
    } else {
        $parameters=[System.CodeDom.Compiler.CompilerParameters]::new()
        $parameters.GenerateInMemory=$true
        $parameters.CompilerOptions='/optimize+'
        $parameters.ReferencedAssemblies.AddRange([string[]]@('System.dll','System.Core.dll','System.Xml.dll',[Management.Automation.PSObject].Assembly.Location))
        Add-Type -TypeDefinition $code -CompilerParameters $parameters -ErrorAction Stop
    }
}

function New-DefenderAnalyzerOptions {
    Initialize-DefenderDiagnosticLog
    $rules=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AnalyzerOptions.json')))
    [DefenderEvidence.AnalyzerOptions]::new($rules)
}

function New-DefenderSensorIdentity {
    Initialize-DefenderDiagnosticLog
    $rules=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'SensorFields.json')))
    [DefenderEvidence.SensorIdentity]::new($rules)
}

function Open-DefenderAnalyzerMember([string]$Path,[string]$Hash) {
    $stream=[IO.File]::OpenRead($Path)
    try {
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
        finally { $sha.Dispose() }
        if ($actual -cne $Hash) { throw 'Saved member no longer matches the inventory.' }
        $stream.Position=0
        return $stream
    } catch { $stream.Dispose();throw }
}

function Read-DefenderSensorDocument([string]$Path,[string]$Hash,[switch]$Mapping) {
    . (Join-Path $PSScriptRoot 'JsonReader.ps1')
    Initialize-DefenderJsonReader
    $stream=Open-DefenderAnalyzerMember $Path $Hash
    try {
        return [DefenderEvidence.SensorDocument]::Read((Read-DefenderBoundedText $stream 4MB),$Mapping.IsPresent)
    } finally { $stream.Dispose() }
}

function New-DefenderAnalyzerComponents {
    Initialize-DefenderDiagnosticLog
    $rules=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AnalyzerFields.json')))
    [DefenderEvidence.AnalyzerComponents]::new($rules)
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

function Get-DefenderStateReader($Inventory,$Pattern,$ReaderType) {
    $reader=$null
    foreach ($entry in $Inventory) {
        if ($entry.Nested -or -not $entry.Location -or $entry.Parser -ne 'Defender state' -or
            $entry.File -notmatch $Pattern) {continue}
        if ($null -eq $reader) {
            Initialize-DefenderDiagnosticLog
            $reader=([type]$ReaderType)::new()
        }
        try { $null=Read-DefenderDiagnosticLog $reader $entry }
        catch {
            if ($reader.Sources.Count -eq 0 -or $reader.Sources[-1].File -cne $entry.File -or $reader.Sources[-1].Status -ne 'Failed') {throw}
        }
    }
    $reader
}

function Get-DefenderOperationalIndex($Inventory) {
    $reader=Get-DefenderStateReader $Inventory '(?:^|/)MPOperationalEvents\.txt(?:\.bak)?$' 'DefenderEvidence.OperationalLog'
    if ($reader) {
        [pscustomobject]@{
            Format='OperationalIndex/1'
            Sources=$reader.Sources.ToArray()
            Events=$reader.Events.ToArray()
            Changes=$reader.Changes.ToArray()
        }
    }
}

function Get-DefenderRegistryIndex($Inventory,$Cab,$Bundle) {
    $reader=Get-DefenderStateReader $Inventory '(?:^|/)MPRegistry\.txt(?:\.bak)?$' 'DefenderEvidence.RegistryHistory'
    if ($reader) {
        $reader.Link($Cab,$Bundle)
        [pscustomobject]@{
            Format='RegistryIndex/1'
            Sources=$reader.Sources.ToArray()
            Values=$reader.Values.ToArray()
        }
    }
}

function Get-DefenderServiceIndex($Inventory) {
    $reader=$null
    foreach ($entry in $Inventory) {
        if ($entry.Nested -or -not $entry.Location -or $entry.Parser -ne 'Defender log' -or
            $entry.File -notmatch '(?:^|/)MP(?:Log|DeviceControl|ScanSkip|Detection)(?:-[^/]+)?\.log(?:\.bak)?$') {continue}
        if ($null -eq $reader) {
            Initialize-DefenderDiagnosticLog
            $reader=[DefenderEvidence.ServiceHistory]::new()
        }
        try { $null=Read-DefenderDiagnosticLog $reader $entry }
        catch {
            if ($reader.Sources.Count -eq 0 -or $reader.Sources[-1].File -cne $entry.File -or $reader.Sources[-1].Status -ne 'Failed') {throw}
        }
    }
    if ($reader) {
        [pscustomobject]@{
            Format='ServiceIndex/1'
            Sources=$reader.Sources.ToArray()
            Groups=$reader.Groups.ToArray()
            Entries=$reader.Entries.ToArray()
        }
    }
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
