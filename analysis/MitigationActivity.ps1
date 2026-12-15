# See Microsoft Learn, "Review exploit protection events in Windows Event
# Viewer" (1-24). The remaining labels follow the Windows 11 provider manifest
# for Microsoft-Windows-Security-Mitigations, scoped to the versions below.
# Provider messages are localized and may include command lines.
function ConvertFrom-MitigationEvent($Event,[string]$Log) {
    $provider='Microsoft-Windows-Security-Mitigations'
    if ($Event.ProviderName -ne $provider -or $Event.LogName -notin "$provider/KernelMode","$provider/UserMode") {return}
    if ($null -eq $Event.TimeCreated -or $Event.RecordId -le 0) {throw 'Missing mitigation time or record ID.'}
    $channel=$Event.LogName.Split('/')[-1]
    $id=[int]$Event.Id
    $version=$Event.Version
    $expected=if ($id -ge 13 -and $id -le 24) {'UserMode'} else {'KernelMode'}
    $latest=if ($id -in 25,26) {2} elseif ($id -in 27,28) {1} else {0}
    $outcome='Unmapped'
    $label='Unknown'
    $image=$null
    if ($id -ge 1 -and $id -le 36 -and $channel -eq $expected -and
        $null -ne $version -and $version -ge 0 -and $version -le $latest) {
        $labels=@(
            'Arbitrary code guard','Child process creation','Low integrity images','Remote images',
            'Win32k system calls','Code integrity guard','Export address filtering','Export address filtering plus',
            'Import address filtering','Stack integrity','API invocation','Execution simulation',
            'Shadow stack return address','Instruction pointer validation','Shadow stack image compatibility',
            'Untrusted redirection','Kernel shadow stack return address','NtFsControlFile system call'
        )
        $label=$labels[($id-1) -shr 1]
        $outcome=if ($id -in 25,33) {'Continue'} elseif ($id -in 26,34) {'Termination'} elseif ($id%2) {'Audit'} else {'Block'}
        if ($id -notin 33,34) {
            $fields=Read-DefenderEventFields $Event @('ProcessPath')
            $leaf=([string]$fields['ProcessPath'] -split '[\\/]')[-1]
            if ($leaf -match '\A[\p{L}\d_][\p{L}\d ._()\-+]{0,123}\.(exe|com)\z') { $image=$leaf }
        }
    }
    [pscustomobject]@{
        Id=$id;Version=$version;Record=[long]$Event.RecordId;Log=$Log;Channel=$channel
        Timestamp=$Event.TimeCreated.ToUniversalTime().ToString('o')
        Image=$image;Mitigation=$label;Outcome=$outcome
    }
}

function Read-MitigationEventSlice($Reader,[string]$Log,[ValidateRange(0,1000)][int]$Limit) {
    $rows=[Collections.Generic.List[object]]::new()
    $selection=[pscustomobject]@{Log=$Log;Limit=$Limit;Returned=0;Rejected=0;Limited=$false;Unavailable=$false}
    try {
        for ($i=0;$i -le $Limit;$i++) {
            $event=$Reader.ReadEvent()
            if (-not $event) {break}
            try {
                if ($i -eq $Limit) {$selection.Limited=$true;break}
                $row=ConvertFrom-MitigationEvent $event $Log
                if (-not $row) {$selection.Rejected++;continue}
                $rows.Add($row)
                $selection.Returned++
            } catch { $selection.Rejected++ }
            finally { $event.Dispose() }
        }
    } catch { $selection.Unavailable=$true }
    [pscustomobject]@{Selection=$selection;Rows=$rows.ToArray()}
}

function Read-MitigationEvents {
    param([string]$Log,[int]$Limit,[string]$FilePath)
    if ($FilePath) {
        $name=$FilePath
        $kind=[Diagnostics.Eventing.Reader.PathType]::FilePath
    } else {
        $name=$Log
        $kind=[Diagnostics.Eventing.Reader.PathType]::LogName
    }
    $filter="*[System[Provider[@Name='Microsoft-Windows-Security-Mitigations']]]"
    try {
        $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($name,$kind,$filter)
        $query.ReverseDirection=$true
        $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        try {Read-MitigationEventSlice $reader $Log $Limit} finally {$reader.Dispose()}
    } catch {
        [pscustomobject]@{Rows=@();Selection=[pscustomobject]@{
            Log=$Log;Limit=$Limit;Returned=0;Rejected=0;Limited=$false;Unavailable=$true
        }}
    }
}

function Get-MitigationEventReview([object[]]$Slices) {
    $coverage=[Collections.Generic.List[object]]::new()
    $rows=[Collections.Generic.List[object]]::new()
    $counts=@{}
    $limited=$false
    $rejected=0
    foreach ($slice in $Slices) {
        $s=$slice.Selection
        $coverage.Add($s)
        $rejected+=$s.Rejected
        if ($s.Rejected -or $s.Limited -or $s.Unavailable) {$limited=$true}
        foreach ($row in $slice.Rows) {
            $rows.Add($row)
            $counts[$row.Outcome]+=1
        }
    }
    [pscustomobject]@{
        Records=$rows.Count;Blocked=[int]$counts['Block'];Audited=[int]$counts['Audit']
        Continued=[int]$counts['Continue'];Terminations=[int]$counts['Termination'];Unmapped=[int]$counts['Unmapped']
        Limited=$limited;Rejected=$rejected;Selections=$coverage.ToArray()
        Rows=@($rows | Sort-Object Timestamp,Record -Descending)
    }
}
