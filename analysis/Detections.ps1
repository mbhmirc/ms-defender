# Windows renders event messages in the local language. Prefer named XML data.
# Retain a short event history without raw XML, paths, accounts or message text.
function Read-DefenderEventFields {
    param($Event,[string[]]$Names)
    $options=[Xml.XmlReaderSettings]::new()
    $options.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $options.XmlResolver=$null
    $options.MaxCharactersInDocument=1MB
    $source=[IO.StringReader]::new($Event.ToXml())
    try {
        $reader=[Xml.XmlReader]::Create($source,$options)
        try {
            $doc=[Xml.XmlDocument]::new()
            $doc.XmlResolver=$null
            $doc.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $source.Dispose() }
    $data=@{}
    foreach ($node in $doc.SelectNodes('/*[local-name()="Event"]/*[local-name()="EventData"]/*[local-name()="Data"]')) {
        $key=$node.GetAttribute('Name') -replace '\s',''
        if ($key -notin $Names) { continue }
        if ($data.ContainsKey($key)) { throw 'Duplicate detection field.' }
        $data[$key]=$node.InnerText.Trim()
    }
    return $data
}

function ConvertFrom-DefenderDetection {
    param($Event,[string]$ExpectedPath,[switch]$ResponseReview)
    if ($Event.ProviderName -ne 'Microsoft-Windows-Windows Defender' -or
        $Event.Id -notin 1116,1117,1118,1119) { return }
    if ($ResponseReview) {
        # The response view needs the same provider filter but never paths,
        # localized action names or arbitrary event text.
        $data=Read-DefenderEventFields $Event @('DetectionID','ThreatID','ThreatName','ActionID','ErrorCode')
        return [pscustomobject]@{
            Id=[int]$Event.Id;Record=$Event.RecordId;TimeCreated=$Event.TimeCreated
            DetectionId=$data['DetectionID'];ThreatId=$data['ThreatID'];ThreatName=$data['ThreatName']
            ActionId=$data['ActionID'];ErrorCode=$data['ErrorCode']
        }
    }
    $data=Read-DefenderEventFields $Event @('DetectionID','ThreatName','ActionName','ActionID','ErrorCode','Path')
    if ($ExpectedPath) {
        $fileMatch=$false
        foreach ($value in ([string]$data['Path'] -split ';')) {
            if (($value.Trim() -replace '^file:_?', '') -eq $ExpectedPath) { $fileMatch=$true }
        }
        if (-not $fileMatch) { return }
    }
    $detection=$null
    $guid=[guid]::Empty
    if ([guid]::TryParse([string]$data['DetectionID'],[ref]$guid) -and $guid -ne [guid]::Empty) {
        $detection=$guid.ToString('D')
    }
    $code=$null
    if ($data['ErrorCode'] -match '^(0x[a-f0-9]{1,8}|\d{1,10})$') { $code=$data['ErrorCode'] }
    $action=$data['ActionName']
    $id=$data['ActionID']
    $outcome=if ($Event.Id -eq 1116) { 'Detected' }
        elseif ($Event.Id -in 1118,1119 -or ($code -and $code -notmatch '^(0x)?0+$')) { 'Action error' }
        elseif ($id -in '6','9','11' -or $action -in 'Allow','Ignore','NoAction','No Action','None') { 'No remediation' }
        elseif ($code -and ($id -in '1','2','3','10' -or
                (-not $id -and $action -in 'Clean','Quarantine','Remove','Block'))) { 'Protective action recorded' }
        else { 'Action unconfirmed' }
    [pscustomobject]@{
        Id=[int]$Event.Id; Record=[long]$Event.RecordId
        Timestamp=$Event.TimeCreated.ToUniversalTime().ToString('o')
        DetectionId=$detection; Threat=$data['ThreatName']; Action=$action; ActionId=$id
        ErrorCode=$code; Outcome=$outcome
    }
}

# Query the newest threat events separately. A busy channel's general sample
# can otherwise miss every detection. Missing channels are reported by callers.
function Read-DefenderDetections {
    param([string]$FilePath,[ValidateRange(1,10001)][int]$Limit=100,[long]$AfterRecord=0,[string]$ExpectedPath,[switch]$ResponseReview)
    $name='Microsoft-Windows-Windows Defender/Operational'
    $kind=[Diagnostics.Eventing.Reader.PathType]::LogName
    if ($FilePath) {
        $name=$FilePath
        $kind=[Diagnostics.Eventing.Reader.PathType]::FilePath
    }
    $filter="*[System[Provider[@Name='Microsoft-Windows-Windows Defender'] and (EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) and EventRecordID > $AfterRecord]]"
    $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($name,$kind,$filter)
    $query.ReverseDirection=$true
    $log=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        for ($i=0;$i -lt $Limit;$i++) {
            $event=$log.ReadEvent()
            if (-not $event) { break }
            try { ConvertFrom-DefenderDetection -Event $event -ExpectedPath $ExpectedPath -ResponseReview:$ResponseReview }
            catch {
                if (-not $ResponseReview) { throw }
                [pscustomobject]@{UnreadableEvent=$true}
            }
            finally { $event.Dispose() }
        }
    } finally { $log.Dispose() }
}

# A new, exact-path event must be linked to a later action by detection GUID.
# Never infer detection from a failed download, a missing file or old history.
function Get-DefenderTestResult {
    param([object[]]$Events,[long]$AfterRecord,[datetimeoffset]$Since)
    $recent=@($Events | Where-Object {
        $_.Record -gt $AfterRecord -and $_.DetectionId -and
        [datetimeoffset]$_.Timestamp -ge $Since -and $_.Threat -match '(?i)\bEICAR'
    } | Sort-Object Record)
    $detection=$recent | Where-Object Id -eq 1116 | Select-Object -Last 1
    $action=$null
    if ($detection) {
        $action=$recent | Where-Object {
            $_.Record -gt $detection.Record -and $_.DetectionId -eq $detection.DetectionId -and
            $_.Id -in 1117,1118,1119 -and [datetimeoffset]$_.Timestamp -ge [datetimeoffset]$detection.Timestamp
        } | Select-Object -Last 1
    }
    $verdict=if (-not $detection) { 'No matching detection' }
        elseif (-not $action) { 'Detection only' }
        elseif ($action.Id -eq 1117 -and $action.Outcome -eq 'Protective action recorded') { 'Detection and response' }
        else { $action.Outcome }
    [pscustomobject]@{Verdict=$verdict;Detection=$detection;Action=$action}
}
