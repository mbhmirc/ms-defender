# Windows preference observations and saved comparisons. Live reads are
# explicit. Never expand, test or open a preference value.
. (Join-Path $PSScriptRoot 'PreferenceEvents.ps1')
function Get-DefenderHashSetting($Base,[string]$SubKey) {
    $key=$null
    try {
        $key=$Base.OpenSubKey($SubKey,$false)
        $name='EnableFileHashComputation'
        if ($null -eq $key -or $name -notin $key.GetValueNames()) { return 'Absent' }
        if ($key.GetValueKind($name) -ne [Microsoft.Win32.RegistryValueKind]::DWord) { return 'Unsupported' }
        $v=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($v -isnot [int]) { return 'Unavailable' }
        if ($v -eq 1) { return 'Enabled' }
        if ($v -eq 0) { return 'Disabled' }
        return 'Unsupported'
    } catch { return 'Unavailable' }
    finally { if ($null -ne $key) { $key.Dispose() } }
}

function Read-DefenderHashSettings($Base) {
    [pscustomobject]@{
        Policy=Get-DefenderHashSetting $Base 'SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine'
        Product=Get-DefenderHashSetting $Base 'SOFTWARE\Microsoft\Windows Defender\MpEngine'
    }
}

function Read-DefenderPreferenceSources {
    $status=Get-MpComputerStatus -ErrorAction Stop
    $pref=Get-MpPreference -ErrorAction Stop
    $base=$null
    try {
        $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
        $hashSettings=Read-DefenderHashSettings $base
    } catch { $hashSettings=[pscustomobject]@{Policy='Unavailable';Product='Unavailable'} }
    finally { if ($null -ne $base) { $base.Dispose() } }
    $record=$null
    $marker=$null
    $ticks=$null
    try {
        $record=Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction Stop
        if ($record.RecordId -gt 0 -and $record.TimeCreated) {
            $ticks=$record.TimeCreated.ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)
            $marker=$record.RecordId.ToString([Globalization.CultureInfo]::InvariantCulture)
        }
    } catch { $marker=$null;$ticks=$null }
    finally { if ($null -ne $record) { $record.Dispose() } }
    [pscustomobject]@{
        ComputerName=[Environment]::MachineName;Status=$status;Properties=@($pref.CimInstanceProperties);MarkerId=$marker;MarkerTicks=$ticks
        HashPolicy=$hashSettings.Policy;HashProduct=$hashSettings.Product
    }
}

function New-DefenderPreferenceSample {
    param([string]$ComputerName,[long]$StartedMs,[long]$FinishedMs,$Status,[object[]]$Fields,
        [AllowNull()]$MarkerId,[AllowNull()]$MarkerTicks,[string]$HashPolicy,[string]$HashProduct)
    $row=[ordered]@{
        ComputerName=$ComputerName;StartedMs=$StartedMs;FinishedMs=$FinishedMs
        MarkerId=$MarkerId;MarkerTicks=$MarkerTicks;HashPolicy=$HashPolicy;HashProduct=$HashProduct
        SourceSha256=$null;Fields=$Fields
    }
    $map=[ordered]@{
        Platform='AMProductVersion';Engine='AMEngineVersion';Signature='AntivirusSignatureVersion'
        Mode='AMRunningMode';Antivirus='AntivirusEnabled';Service='AMServiceEnabled'
        RealTime='RealTimeProtectionEnabled';OnAccess='OnAccessProtectionEnabled';Behavior='BehaviorMonitorEnabled'
        Ioav='IoavProtectionEnabled';Tamper='IsTamperProtected'
    }
    foreach ($key in $map.Keys) {
        $p=$Status.PSObject.Properties[$map[$key]]
        # A PowerShell output pipeline would unwrap [] or [false]. Require a
        # scalar on the original property and preserve false verbatim.
        $row[$key]=$null
        if ($p -and $null -ne $p.Value) {
            if ($key -in 'Mode','Platform','Engine','Signature') {
                if ($p.Value -isnot [string]) { throw 'Expected a scalar version or mode.' }
            } elseif ($p.Value -isnot [bool]) { throw 'Expected a boolean status.' }
            $row[$key]=$p.Value
        }
    }
    [pscustomobject]$row
}

function Save-DefenderPreferences([object[]]$Samples,[string]$Format,[string]$Destination,[switch]$IncludeLocalEvents) {
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='Preferences';ComputerName=$Samples[0].ComputerName
            GeneratedAt=[datetime]::UtcNow.ToString('u')
        }
        PerformanceImpactTable=@()
        PreferenceHistory=[pscustomobject]@{
            Version=1;Format=$Format;Identity=if ($Format -eq 'Snapshot') {'Recorded'} else {'Supplied'}
            Samples=$Samples
        }
    }
    # Reopen the exact serialized value through both readers. In particular,
    # check cross-edition boolean, array and timestamp shapes before saving.
    $text=ConvertTo-Json -InputObject $report -Depth 15 -Compress
    $model=ConvertFrom-DefenderReportJson $text 'preference snapshot'
    if ($IncludeLocalEvents) {
        if ($model.ReportMetadata.ComputerName -ine (Get-DefenderPreferenceMachine)) {
            throw 'Request local events only for observations from the local computer.'
        }
        $windows=@(Get-DefenderPreferenceWindows $model.PreferenceHistory.Samples)
        $model.PreferenceHistory | Add-Member NoteProperty LocalEvents $windows
        $model=ConvertFrom-DefenderReportJson (ConvertTo-Json -InputObject $model -Depth 15 -Compress) 'preference events'
    }
    $dest=Resolve-ValidationOutput $Destination $script:RepositoryRoot
    Save-DefenderReport $model $dest 'DefenderPerf_Preferences' -PrivateOutput -Compact
}

function Export-MsDefenderPreferenceSnapshot {
    <#
    .SYNOPSIS
        Record a private fingerprint of each local Defender preference and selected status flags.
    .DESCRIPTION
        Reads local Windows providers. Plain boolean values, counts, versions and
        digests are sensitive. Small value sets are guessable. Store locally.
    .EXAMPLE
        Export-MsDefenderPreferenceSnapshot -OutputPath (Join-Path $env:LOCALAPPDATA 'Defender2\observations')
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutputPath)
    $ErrorActionPreference='Stop'
    $dest=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderDiagnosticLog
    $start=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    $s=Read-DefenderPreferenceSources
    $end=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    if ($s.Properties.Count -lt 1 -or $s.Properties.Count -gt 512) {throw 'Expected 1 to 512 local preferences.'}
    $list=@(foreach ($p in $s.Properties) {
        [DefenderEvidence.PreferenceField]::Capture($p.Name,[string]$p.CimType,$p.Value)
    })
    $row=New-DefenderPreferenceSample $s.ComputerName $start $end $s.Status $list $s.MarkerId $s.MarkerTicks $s.HashPolicy $s.HashProduct
    Save-DefenderPreferences @($row) 'Snapshot' $dest
}

function Read-DefenderPreferenceFile([string]$Path,[string]$Format,[string]$SourceHost) {
    $local=Resolve-LocalEvidencePath -Path $Path -InputFile
    if ([IO.Path]::GetExtension($local) -ine '.json') {throw 'Expected a local .json preference snapshot.'}
    $stream=[IO.File]::OpenRead($local)
    try {
        if ($stream.Length -lt 2 -or $stream.Length -gt 524288) { throw 'Expected a preference snapshot up to 512 KiB.' }
        $bytes=[byte[]]::new($stream.Length)
        $offset=0
        while ($offset -lt $bytes.Length) {
            $n=$stream.Read($bytes,$offset,$bytes.Length-$offset)
            if (-not $n) {throw 'Incomplete preference snapshot.'}
            $offset+=$n
        }
    } finally { $stream.Dispose() }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $digest=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
    finally { $sha.Dispose() }
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
    if ($text[0] -eq [char]0xfeff) { $text=$text.Substring(1) }
    if ($Format -eq 'Snapshot') {
        $report=ConvertFrom-DefenderReportJson $text 'preference source'
        $history=Get-Prop $report PreferenceHistory
        if (-not $history -or $history.Format -cne 'Snapshot' -or $history.Samples.Count -ne 1) {
            throw 'Supply individual original preference snapshots.'
        }
        $sample=$history.Samples[0]
    } else {
        $when=[DefenderEvidence.PreferenceJson]::Verify($text,$true)
        if ($when -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}(?:Z|[+-]\d\d:\d\d)\z') {
            throw 'Expected a guard time including an offset.'
        }
        $at=[datetimeoffset]::Parse($when,[Globalization.CultureInfo]::InvariantCulture).ToUnixTimeMilliseconds()
        $raw=ConvertFrom-Json -InputObject $text -ErrorAction Stop
        foreach ($k in 'When','PreferenceHashes','Defender','LastRecord') {
            if ($raw.PSObject.Properties[$k].Name -cne $k) {throw 'Invalid guard field.'}
        }
        foreach ($k in 'AMRunningMode','AntivirusEnabled','AMServiceEnabled','RealTimeProtectionEnabled','OnAccessProtectionEnabled',
                'BehaviorMonitorEnabled','IoavProtectionEnabled','IsTamperProtected') {
            if ($raw.Defender.PSObject.Properties[$k].Name -cne $k) {throw 'Invalid guard status.'}
        }
        if ($raw.LastRecord -isnot [long] -and $raw.LastRecord -isnot [int]) {throw 'Invalid event bookmark.'}
        $list=@(foreach ($p in $raw.PreferenceHashes.PSObject.Properties) {
            if ($p.Value -isnot [string]) {throw 'Expected guard digests.'}
            [DefenderEvidence.PreferenceField]::Legacy($p.Name,$p.Value,$Format)
        })
        $sample=New-DefenderPreferenceSample $SourceHost $at $at $raw.Defender $list ([string]$raw.LastRecord) $null 'Not recorded' 'Not recorded'
    }
    $sample.SourceSha256=$digest
    $sample
}

function Compare-MsDefenderPreference {
    <#
    .SYNOPSIS
        Compare adjacent private observations from one computer in chronological order.
    .DESCRIPTION
        Use original JSON files. Select an explicit PowerShell family and supply
        a host name for older When/Defender/LastRecord/PreferenceHashes guards.
        Older guards contain no machine identifier or serializer version.
        IncludeLocalEvents reads local configuration, protection and update
        activity between observations. Timing alone cannot establish cause.
    .EXAMPLE
        Compare-MsDefenderPreference -Path $before.JsonReport,$after.JsonReport -OutputPath $private
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateCount(2,32)][string[]]$Path,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateSet('Snapshot','WindowsPowerShellGuard','PowerShell7Guard')][string]$Format='Snapshot',
        [ValidatePattern('\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z')][string]$SourceHost,
        [switch]$IncludeLocalEvents
    )
    $ErrorActionPreference='Stop'
    $dest=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $Format=switch ($Format) {
        Snapshot {'Snapshot'}
        WindowsPowerShellGuard {'WindowsPowerShellGuard'}
        PowerShell7Guard {'PowerShell7Guard'}
        default { throw 'Unknown preference format.' }
    }
    if (($Format -eq 'Snapshot') -eq [bool]$SourceHost) {throw 'Supply SourceHost only for legacy guard files.'}
    Initialize-DefenderDiagnosticLog
    Initialize-DefenderJsonReader
    $samples=@(foreach ($f in $Path) { Read-DefenderPreferenceFile $f $Format $SourceHost })
    Save-DefenderPreferences $samples $Format $dest -IncludeLocalEvents:$IncludeLocalEvents
}

function Get-MsDefenderPreferenceChange {
    <#
    .SYNOPSIS
        List preference differences and unobserved values from a saved comparison.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [ValidatePattern('\A[A-Za-z][A-Za-z0-9_]{0,127}\z')][string[]]$Name,
        [switch]$IncludeUnchanged
    )
    $file=Resolve-LocalEvidencePath -Path $ReportPath -InputFile
    $report=Read-DefenderReport $file
    if (-not (Get-Prop $report PreferenceHistory) -or $report.PreferenceHistory.Samples.Count -lt 2) {
        throw 'Use a saved preference comparison.'
    }
    $views=[DefenderEvidence.Preferences]::Read($report)
    foreach ($r in $views.Changes) {
        if ($Name -and $r.Name -notin $Name) {continue}
        if (-not $IncludeUnchanged -and $r.Change -eq 'Unchanged') {continue}
        $row=[ordered]@{}
        foreach ($k in $r.Keys) { $row[$k]=$r[$k] }
        [pscustomobject]$row
    }
}
