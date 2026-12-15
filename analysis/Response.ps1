# Local evidence only. Keep the provider's raw log and CIM objects out of
# saved reports, including when a source is missing or access is denied.
function Read-DefenderResponseSource([string]$Kind,[int]$Limit) {
    switch ($Kind) {
        'Detections' { Get-MpThreatDetection -ErrorAction Stop | Select-Object -First ($Limit+1) }
        'Threats' { Get-MpThreat -ErrorAction Stop | Select-Object -First ($Limit+1) }
        'Events' { Read-DefenderDetections -Limit ($Limit+1) -ResponseReview }
    }
}
function Get-ResponseField($Row,[string]$Name,[string]$Kind) {
    $p=$Row.PSObject.Properties[$Name]
    $value=$null
    if ($p -and $p.Value -isnot [array]) { $value=$p.Value }
    if ($Kind -eq 'Label') {
        if ($value -isnot [string] -or -not $value.Trim()) { return 'Missing' }
        if ($value -match '(?i)\bEICAR(?:\b|_)') { return 'EICAR label' }
        return 'Other label'
    }
    if ($null -eq $value) { return }
    $inv=[Globalization.CultureInfo]::InvariantCulture
    if ($Kind -eq 'Flag') {
        if ($value -is [bool]) {return $value}
        return
    }
    if ($Kind -eq 'Time') {
        if ($value -is [datetime] -and $value.Kind -ne 'Unspecified' -and $value.Year -gt 1601) {
            return $value.ToUniversalTime().ToString('o',$inv)
        }
        return
    }
    if ($Kind -eq 'Guid') {
        $id=[guid]::Empty
        if (($value -is [string] -or $value -is [guid]) -and
            ([guid]::TryParseExact([string]$value,'D',[ref]$id) -or [guid]::TryParseExact([string]$value,'B',[ref]$id)) -and
            $id -ne [guid]::Empty) {return $id.ToString('D')}
        return
    }
    if ($value -isnot [string] -and $value -isnot [byte] -and $value -isnot [int] -and $value -isnot [uint32] -and
        $value -isnot [long] -and $value -isnot [uint64] -and $value -isnot [uint16] -and $value -isnot [int16]) {return}
    $v=[string]$value
    if ($Kind -eq 'Code') {
        if ($v -match '\A0x([0-9a-f]{1,8})\z') { return '0x'+$Matches[1].PadLeft(8,'0').ToUpperInvariant() }
        if ($v -match '\A-?[0-9]{1,10}\z' -and [long]$v -ge [int]::MinValue -and [long]$v -le [uint32]::MaxValue) {
            return '0x'+([long]$v -band 4294967295L).ToString('X8',$inv)
        }
        return
    }
    $n=[uint64]0
    if (-not [uint64]::TryParse($v,[Globalization.NumberStyles]::None,$inv,[ref]$n)) {return}
    if ($Kind -eq 'Byte' -and $n -le 255) { return [int]$n }
    if ($Kind -eq 'Number' -and $n -gt 0) { return $n.ToString($inv) }
}
# PowerShell otherwise coerces null into an empty CLR string on assignment.
function Get-ResponseText($Row,[string]$Name,[string]$Kind) {
    $text=Get-ResponseField $Row $Name $Kind
    if ($null -eq $text) { return [System.Management.Automation.Language.NullString]::Value }
    $text
}
function ConvertTo-ResponseEvidence([string]$Kind,$Row) {
    switch ($Kind) {
        'Detections' {
            [DefenderEvidence.ResponseDetection]@{
                DetectionId=Get-ResponseText $Row DetectionID Guid
                ThreatId=Get-ResponseText $Row ThreatID Number
                DetectedUtc=Get-ResponseText $Row InitialDetectionTime Time
                ChangedUtc=Get-ResponseText $Row LastThreatStatusChangeTime Time
                RemediationUtc=Get-ResponseText $Row RemediationTime Time
                StatusId=Get-ResponseField $Row ThreatStatusID Byte
                ExecutionId=Get-ResponseField $Row CurrentThreatExecutionStatusID Byte
                ActionId=Get-ResponseField $Row CleaningActionID Byte
                SourceId=Get-ResponseField $Row DetectionSourceTypeID Byte
                Success=Get-ResponseField $Row ActionSuccess Flag
                ErrorCode=Get-ResponseText $Row ThreatStatusErrorCode Code
                Additional=Get-ResponseText $Row AdditionalActionsBitMask Code
            }
        }
        'Threats' {
            [DefenderEvidence.ResponseThreat]@{
                ThreatId=Get-ResponseText $Row ThreatID Number
                Active=Get-ResponseField $Row IsActive Flag
                ExecutionReported=Get-ResponseField $Row DidThreatExecute Flag
                SeverityId=Get-ResponseField $Row SeverityID Byte
                Label=Get-ResponseField $Row ThreatName Label
            }
        }
        'Events' {
            [DefenderEvidence.ResponseEvent]@{
                DetectionId=Get-ResponseText $Row DetectionID Guid
                ThreatId=Get-ResponseText $Row ThreatID Number
                Record=Get-ResponseText $Row Record Number
                Id=$Row.Id
                Timestamp=Get-ResponseText $Row TimeCreated Time
                ErrorCode=Get-ResponseText $Row ErrorCode Code
                ActionId=Get-ResponseField $Row ActionID Byte
                Label=Get-ResponseField $Row ThreatName Label
            }
        }
    }
}
function Get-MsDefenderResponseReview {
    <#
    .SYNOPSIS
        Cross-check local Defender response records and Operational events.
    .DESCRIPTION
        Reads threat summaries, individual detection records and event IDs
        1116 through 1119 in separate queries. Saves a private JSON report
        and offline dashboard. Makes no changes to protection or quarantine.
        Limit applies separately to each source. Events are newest first.
        Service records use provider order. No paths or account names are saved.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutputPath,[ValidateRange(1,10000)][int]$Limit=1000)
    $ErrorActionPreference='Stop'
    $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderJsonReader
    $coverage=[DefenderEvidence.ResponseCoverage]::new()
    $coverage.StartedUtc=[datetime]::UtcNow.ToString('o')
    $coverage.Limit=$Limit
    $sources=@{}
    foreach ($kind in 'Detections','Threats','Events') {
        $items=[Collections.Generic.List[object]]::new()
        $interrupted=$false
        try {
            Read-DefenderResponseSource -Kind $kind -Limit $Limit | ForEach-Object {
                if ($items.Count -le $Limit) { $items.Add($_) }
            }
        } catch { $interrupted=$true }
        $limited=($items.Count -gt $Limit)
        if ($limited) { $items.RemoveAt($Limit) }
        $accepted=[Collections.Generic.List[object]]::new()
        $previous=$null
        foreach ($item in $items) {
            try {
                if ($null -eq $item -or $item.PSObject.Properties['UnreadableEvent']) { continue }
                $row=ConvertTo-ResponseEvidence $kind $item
                if ($kind -eq 'Events') {
                    if (-not $row.Timestamp -or -not $row.Record -or $row.Id -notin 1116,1117,1118,1119 -or
                        [uint64]$row.Record -gt [long]::MaxValue -or
                        ($null -ne $previous -and [long]$row.Record -ge $previous)) { continue }
                    $previous=[long]$row.Record
                }
                $accepted.Add($row)
            } catch { continue }
        }
        $skipped=$items.Count-$accepted.Count
        $coverage.('Skipped'+$kind)=$skipped
        $coverage.$kind=if ($limited) { 'Limited' }
            elseif ($interrupted -and $items.Count) { 'Interrupted' }
            elseif ($interrupted) { 'Unavailable' }
            elseif ($skipped) { 'Partial' }
            else { 'Available' }
        $sources[$kind]=$accepted.ToArray()
    }
    $coverage.FinishedUtc=[datetime]::UtcNow.ToString('o')
    $review=[DefenderEvidence.ResponseReview]::Build($coverage,$sources.Detections,$sources.Threats,$sources.Events)
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='Response';ComputerName='Local response history';GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        ResponseHistory=$review
    }
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Response' -Compact -PrivateOutput
}
