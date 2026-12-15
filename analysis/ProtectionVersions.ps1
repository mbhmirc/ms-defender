# Saved Windows reports call AMProductVersion "DefenderEngine". Keep that
# legacy key stable while labelling the platform and scan engine separately.
function Get-DefenderVersionString($Value) {
    if ($Value -is [string] -and $Value -cmatch '\A(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){3}\z') { return $Value }
    return $null
}

function New-DefenderStatusPoint($Status) {
    $time=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    $real=Get-ConfigurationSection $Status RealTimeProtectionEnabled
    [pscustomobject]@{
        AtMs=$time
        RealTimeProtection=if ($real -is [bool]) { $real } else { $null }
        DefenderEngine=Get-DefenderVersionString (Get-ConfigurationSection $Status AMProductVersion)
        DefenderCoreEngine=Get-DefenderVersionString (Get-ConfigurationSection $Status AMEngineVersion)
        SignatureVersion=Get-DefenderVersionString (Get-ConfigurationSection $Status AntivirusSignatureVersion)
    }
}

function Read-DefenderStatusPoint {
    $status=$null
    try { $status=Get-MpComputerStatus -ErrorAction Stop } catch { Write-Verbose 'No current Defender computer status.' }
    New-DefenderStatusPoint $status
}

function Add-DefenderVersionFields($Metadata,$Before,$After) {
    $fields=[ordered]@{
        VersionCheck=1
        VersionStartUnixMs=$Before.AtMs
        VersionEndUnixMs=$After.AtMs
        RealTimeProtection=$Before.RealTimeProtection
        RealTimeProtectionEnd=$After.RealTimeProtection
    }
    foreach ($key in 'DefenderEngine','DefenderCoreEngine','SignatureVersion') {
        $fields[$key]=$Before.$key
        $fields[$key+'End']=$After.$key
    }
    foreach ($key in $fields.Keys) {
        if ($Metadata -is [Collections.IDictionary]) { $Metadata[$key]=$fields[$key] }
        else { $Metadata|Add-Member -NotePropertyName $key -NotePropertyValue $fields[$key] -Force }
    }
}

function Test-VersionField($Record,[string]$Name) {
    if ($null -eq $Record) {return $false}
    if ($Record -is [Collections.IDictionary]) {return $Record.Contains($Name)}
    return $null -ne $Record.PSObject.Properties[$Name]
}

function Test-VersionAlias($Record,[string[]]$Names) {
    if ($null -eq $Record) {return $false}
    if ($Record -is [Collections.IDictionary]) {
        foreach ($k in $Record.get_Keys()) {
            if ($k -in $Names -and $k -cnotin $Names) {return $true}
        }
    } else {
        foreach ($key in $Names) {
            $p=$Record.PSObject.Properties[$key]
            if ($null -ne $p -and $p.Name -cne $key) {return $true}
        }
    }
    return $false
}

function Test-DefenderTimingWindow($Times,[double]$DurationMs) {
    if ($Times -isnot [array] -or $Times.Count -lt 3 -or $Times.Count -gt 100) {return $false}
    $sum=0.0
    foreach ($t in $Times) {
        if ((Get-ReportNumber $t) -le 0) {return $false}
        $sum+=[double]$t
    }
    # The outer clock includes untimed dispatch and book-keeping. Allow two
    # milliseconds for clock quantisation. Host assessment separately limits gaps.
    return $sum -le $DurationMs+2
}

function Get-DefenderVersionEvidence($Report) {
    $meta=Get-ConfigurationSection $Report ReportMetadata
    $info=[pscustomobject]@{State='Unrecorded';Paired=$false;Clock='Unrecorded';Protection='Unrecorded';StartMs=$null;EndMs=$null;Rows=@()}
    if (Get-ConfigurationSection $meta Redacted) { return $info }
    $status=Get-ConfigurationSection $Report 'Endpoint.Status'
    $paired=(Test-VersionField $meta VersionCheck) -or (Test-VersionField $meta VersionStartUnixMs) -or (Test-VersionField $meta VersionEndUnixMs)
    $keys='DefenderEngine','DefenderCoreEngine','SignatureVersion'
    $fields='AMProductVersion','AMEngineVersion','AntivirusSignatureVersion'
    $names='Platform','Engine','Intelligence'
    # Metadata aliases can hide conflicting values from a case-sensitive
    # consumer. Reject the set, even when the visible values happen to agree.
    $timing=Get-ConfigurationSection $Report WorkloadMeasurement
    if ((Test-VersionAlias $Report @('ReportMetadata','WorkloadMeasurement','Endpoint')) -or
        (Test-VersionAlias $meta @('VersionCheck','VersionStartUnixMs','VersionEndUnixMs','RecordingStartUnixMs','RecordDuration',
            'DefenderEngine','DefenderCoreEngine','SignatureVersion','DefenderEngineEnd','DefenderCoreEngineEnd','SignatureVersionEnd',
            'RealTimeProtection','RealTimeProtectionEnd')) -or
        (Test-VersionAlias (Get-ConfigurationSection $Report Endpoint) @('Status')) -or
        (Test-VersionAlias $status @('AMProductVersion','AMEngineVersion','AntivirusSignatureVersion','RealTimeProtectionEnabled')) -or
        (Test-VersionAlias $timing @('ElapsedMs'))) {
        $info.State='Incomplete'
        $info.Clock='Invalid fields'
        $info.Rows=@(foreach ($name in $names) {
            [pscustomobject]@{Component=$name;Start=$null;End=$null;State='Invalid';Source='Unverified'
                StatusValue=$null;Clock=$info.Clock;Protection=$info.Protection;StartMs=$null;EndMs=$null}
        })
        return $info
    }
    $supplied=$false
    for ($i=0;$i -lt 3;$i++) {
        if (Test-VersionField $meta ($keys[$i]+'End')) { $paired=$true }
        if ((Test-VersionField $meta $keys[$i]) -or (Test-VersionField $status $fields[$i])) { $supplied=$true }
    }
    if (-not $paired -and -not $supplied) { return $info }
    $info.Paired=$paired
    if ($paired) {
        $startRtp=Get-ConfigurationSection $meta RealTimeProtection
        $endRtp=Get-ConfigurationSection $meta RealTimeProtectionEnd
        $reported=Get-ConfigurationSection $status RealTimeProtectionEnabled
        $info.Protection=if ($startRtp -isnot [bool] -or $endRtp -isnot [bool]) { 'Missing' }
            elseif ((Test-VersionField $status RealTimeProtectionEnabled) -and ($reported -isnot [bool] -or $reported -ne $startRtp)) { 'Conflict' }
            elseif (-not $startRtp -or -not $endRtp) { 'Disabled' }
            else { 'Enabled' }
        $schema=Get-ConfigurationSection $meta VersionCheck
        $start=Get-ConfigurationSection $meta VersionStartUnixMs
        $end=Get-ConfigurationSection $meta VersionEndUnixMs
        if (Test-MeasurementInteger $start 1 253402300799999) { $info.StartMs=$start }
        if (Test-MeasurementInteger $end 1 253402300799999) { $info.EndMs=$end }
        $info.Clock='Incomplete'
        if ((Test-MeasurementInteger $schema 1 1) -and $info.StartMs -and $info.EndMs -and $end -gt $start) {
            $at=Get-ConfigurationSection $meta RecordingStartUnixMs
            $seconds=Get-ReportNumber (Get-ConfigurationSection $meta RecordDuration)
            if ((Test-MeasurementInteger $at 1 253402300799999) -and $seconds -gt 0 -and $seconds -le 253402300799 -and
                $start -le $at -and $end -ge $at+[math]::Floor(1000.0*$seconds)) {
                $info.Clock='Covered'
                if ($null -ne $timing -and -not (Test-DefenderTimingWindow (Get-ConfigurationSection $timing ElapsedMs) ([math]::Floor(1000.0*$seconds+0.5)))) {
                    $info.Clock='Timing mismatch'
                }
            }
        }
    }
    $info.Rows=@(for ($i=0;$i -lt 3;$i++) {
        $hasMeta=Test-VersionField $meta $keys[$i]
        $metadataValue=Get-DefenderVersionString (Get-ConfigurationSection $meta $keys[$i])
        $endpointValue=Get-DefenderVersionString (Get-ConfigurationSection $status $fields[$i])
        $endValue=Get-DefenderVersionString (Get-ConfigurationSection $meta ($keys[$i]+'End'))
        $fromStatus=-not $hasMeta -and -not $paired
        $value=if ($fromStatus) { $endpointValue } else { $metadataValue }
        $state=if ($value -and $endpointValue -and $value -cne $endpointValue) { 'Conflict' }
            elseif (-not $value -or ($paired -and -not $endValue)) { 'Missing' }
            elseif (-not $paired) { 'Snapshot' }
            elseif ($value -ceq $endValue) { 'Stable' }
            else { 'Changed' }
        [pscustomobject]@{
            Component=$names[$i];Start=$value;End=$endValue;State=$state
            Source=if ($fromStatus) {'Endpoint status'} else {'Report metadata'}
            StatusValue=$endpointValue;Clock=$info.Clock;Protection=$info.Protection;StartMs=$info.StartMs;EndMs=$info.EndMs
        }
    })
    $info.State=if (-not $paired) { 'Snapshot' }
        elseif ($info.Rows.State -contains 'Changed') { 'Changed' }
        elseif ($info.Clock -eq 'Covered' -and $info.Protection -eq 'Enabled' -and -not ($info.Rows.State -ne 'Stable')) { 'Stable' }
        else { 'Incomplete' }
    $info
}

function Compare-DefenderVersionEvidence($Left,$Right) {
    $rows=@(if ($Left.Rows.Count -or $Right.Rows.Count) {
        for ($i=0;$i -lt 3;$i++) {
            $a=if ($Left.Rows.Count) { $Left.Rows[$i] }
            $b=if ($Right.Rows.Count) { $Right.Rows[$i] }
            $before=Get-Prop $a Start
            $beforeEnd=Get-Prop $a End
            $now=Get-Prop $b Start
            $nowEnd=Get-Prop $b End
            [pscustomobject]@{
                Component=if ($a) {$a.Component} else {$b.Component}
                BaselineStart=$before;BaselineEnd=$beforeEnd;CurrentStart=$now;CurrentEnd=$nowEnd
                StartDifference=if ($before -and $now) { $before -cne $now } else { $null }
                WithinBaseline=if ($before -and $beforeEnd) { $before -cne $beforeEnd } else { $null }
                BetweenRuns=if ($beforeEnd -and $now) { $beforeEnd -cne $now } else { $null }
                WithinCurrent=if ($now -and $nowEnd) { $now -cne $nowEnd } else { $null }
            }
        }
    })
    $changed=$false
    foreach ($row in $rows) {
        if ($row.WithinBaseline -or $row.WithinCurrent -or $row.BetweenRuns -or $row.StartDifference) { $changed=$true;break }
    }
    $state=if (-not $rows.Count) { 'Unrecorded' }
        elseif ($changed) { 'Changed' }
        elseif ($Left.State -eq 'Stable' -and $Right.State -eq 'Stable') { 'Matched' }
        else { 'Incomplete' }
    [pscustomobject]@{
        State=$state;Baseline=$Left.State;Current=$Right.State;Rows=$rows
        Issue=if ($state -eq 'Changed') { 'Defender component versions changed within or between runs.' }
            elseif ($state -eq 'Incomplete') { 'Need complete Defender version observations around both runs.' }
            else { $null }
    }
}
