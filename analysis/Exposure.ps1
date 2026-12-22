. (Join-Path $PSScriptRoot 'ExposureFiles.ps1')
. (Join-Path $PSScriptRoot 'Nvd.ps1')

# Repeated versions are inventory records. For trend analysis use a
# device/CVE/vendor/product group, retaining each version as evidence.
function Get-ExposureTextField($Row,[string]$Field) {
    $prop=$Row.PSObject.Properties[$Field]
    if ($null -eq $prop -or $null -eq $prop.Value) { return $null }
    $value=$prop.Value
    if ($value -is [array] -or $value -is [Collections.IDictionary] -or $value -is [Management.Automation.PSCustomObject] -or
        $value -is [bool]) { throw "Expected a scalar for $Field." }
    $text=if ($value -is [datetime]) { $value.ToString('o',[cultureinfo]::InvariantCulture) } else { ([string]$value).Trim() }
    if ($text.Length -gt 8192 -or $text -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') { throw "Invalid length or control character for $Field." }
    if ($text) { return $text }
    return $null
}

function ConvertTo-ExposureRecord($Row,[switch]$Baseline) {
    if ($null -eq $Row -or $Row -is [array]) { throw 'Expected a single device record.' }
    if ($Row.PSObject.Properties['EventTimestamp'] -or $Row.PSObject.Properties['EventType']) {
        throw 'A delta export cannot establish a full snapshot. Supply a full assessment export.'
    }
    $id=Get-ExposureTextField $Row DeviceId
    $cve=Get-ExposureTextField $Row CveId
    if (-not $cve) { $cve=Get-ExposureTextField $Row Cve }
    if ($Baseline) {
        $device=Get-ExposureTextField $Row Device
        $kind=Get-ExposureTextField $Row Identity
        if (-not $kind) { $kind=if ($id -ne $device) { 'DeviceId' } else { 'Legacy' } }
        if ($kind -notin 'DeviceId','DeviceName','Legacy') { throw 'Invalid baseline identity type.' }
        $vendor=Get-ExposureTextField $Row Vendor
        $name=Get-ExposureTextField $Row Software
        $version=Get-ExposureTextField $Row Version
    } else {
        $device=Get-ExposureTextField $Row DeviceName
        $kind=if ($id) { 'DeviceId' } else { 'DeviceName' }
        $vendor=Get-ExposureTextField $Row SoftwareVendor
        $name=Get-ExposureTextField $Row SoftwareName
        $version=Get-ExposureTextField $Row SoftwareVersion
    }
    if (-not $id) { $id=$device }
    if (-not $device) { $device=$id }
    if (-not $id -or -not $cve) { throw 'Expected DeviceName or DeviceId and CveId on every record.' }
    $props=[ordered]@{
        Device=$device;DeviceId=$id;Identity=$kind;CVE=$cve.ToUpperInvariant()
        Vendor=$vendor;Software=$name;Version=$version
    }
    if ($Baseline) { return [pscustomobject]$props }
    $severity=Get-ExposureTextField $Row VulnerabilitySeverityLevel
    if (-not $severity) { $severity=Get-ExposureTextField $Row Severity }
    $props.Severity=switch ($severity) {
        'Critical' {'Critical'} 'High' {'High'} 'Medium' {'Medium'} 'Low' {'Low'} default {'Unknown'}
    }
    $props.OS=Get-ExposureTextField $Row OSPlatform
    $score=Get-ExposureTextField $Row CvssScore
    $number=0.0
    $valid=[double]::TryParse([string]$score,[Globalization.NumberStyles]::Float,[cultureinfo]::InvariantCulture,[ref]$number)
    $props.Score=if ($valid -and $number -ge 0 -and $number -le 10) { $number } else { $null }
    $props.Update=Get-ExposureTextField $Row RecommendedSecurityUpdate
    $props.UpdateId=Get-ExposureTextField $Row RecommendedSecurityUpdateId
    $available=Get-Prop $Row SecurityUpdateAvailable
    $enabled=$false
    $props.Available=if ([bool]::TryParse([string]$available,[ref]$enabled)) { $enabled } else { $null }
    $props.FirstSeen=Get-ExposureTextField $Row FirstSeenTimestamp
    $props.LastSeen=Get-ExposureTextField $Row LastSeenTimestamp
    $props.Kev=$null
    $props.KevAdded=$null
    $props.Epss=$null
    $props.Percentile=$null
    $props.Group=$null
    [pscustomobject]$props
}

function Compare-ExposureRecords($Previous,$Records,$OldDate,$NewDate) {
    $products=[ordered]@{}
    $before=@{}
    $after=@{}
    $weak=0
    foreach ($phase in 'Before','After') {
        $collection=if ($phase -eq 'Before') { $Previous } else { $Records }
        foreach ($item in $collection) {
            $row=if ($phase -eq 'Before') { ConvertTo-ExposureRecord $item -Baseline } else { $item }
            if ($row.Identity -eq 'Legacy') { $weak++ }
            $asset=$row.Identity+$separator+$row.DeviceId
            if ($phase -eq 'Before') { $before[$asset]=$true } else { $after[$asset]=$true }
            $key=($asset,$row.CVE,$row.Vendor,$row.Software) -join $separator
            if (-not $products.Contains($key)) {
                $products[$key]=@{Asset=$asset;Before=@{};After=@{}}
            }
            $group=$products[$key]
            $group.Row=$row
            $group[$phase]["$($row.Version)"]=$true
        }
    }
    $counts=@{Persistent=0;Added=0;NoLongerListed=0;OnMissingDevices=0;OnNewDevices=0}
    $changes=@(foreach ($group in $products.Values) {
        $row=$group.Row
        $was=@($group.Before.Keys | Sort-Object)
        $now=@($group.After.Keys | Sort-Object)
        $state=if ($was.Count -and $now.Count) { $counts.Persistent++; 'Persistent' }
            elseif (-not $before.ContainsKey($group.Asset)) { $counts.OnNewDevices++; 'New device' }
            elseif (-not $after.ContainsKey($group.Asset)) { $counts.OnMissingDevices++; 'Device missing' }
            elseif (-not $was.Count) { $counts.Added++; 'Added' }
            else { $counts.NoLongerListed++; 'No longer listed' }
        [pscustomobject]@{
            State=$state;Device=$row.Device;DeviceId=$row.DeviceId;Identity=$row.Identity;CVE=$row.CVE
            Vendor=$row.Vendor;Software=$row.Software;BeforeVersions=($was -join ', ');AfterVersions=($now -join ', ')
            VersionChanged=if ($state -eq 'Persistent' -and '' -notin $was -and '' -notin $now) { ($was -join $separator) -ne ($now -join $separator) } else { $null }
        }
    })
    $shared=@($before.Keys | Where-Object { $after.ContainsKey($_) }).Count
    [pscustomobject]@{
        Before=$OldDate;After=$NewDate;SharedDevices=$shared;NewDevices=($after.Count-$shared);MissingDevices=($before.Count-$shared)
        LegacyRows=$weak;Persistent=$counts.Persistent;Added=$counts.Added;NoLongerListed=$counts.NoLongerListed
        OnNewDevices=$counts.OnNewDevices;OnMissingDevices=$counts.OnMissingDevices;Changes=$changes
    }
}

function Get-ExposureCoverage($Records,$Reference,$Cves) {
    $assets=@{}
    $names=@{}
    $critical=@{}
    $catalog=@{}
    $groups=[ordered]@{}
    $without=0
    foreach ($row in $Records) {
        $asset=$row.Identity+$separator+$row.DeviceId
        $assets[$asset]=$true
        if ($row.Identity -eq 'DeviceName') { $names[$asset]=$true }
        if ($Reference.Metadata.KevSupplied) {
            $row.Kev=$Reference.Kev.ContainsKey($row.CVE)
            $row.KevAdded=$Reference.Kev[$row.CVE]
        }
        if ($Reference.Scores.ContainsKey($row.CVE)) {
            $row.Epss=$Reference.Scores[$row.CVE][0]
            $row.Percentile=$Reference.Scores[$row.CVE][1]
        }
        # Prefer an explicit update ID within a vendor. Keep records with no
        # named recommendation separate by product.
        $key=if ($row.UpdateId) { ('Id',$row.Vendor,$row.UpdateId) -join $separator }
            elseif ($row.Update) { ('Title',$row.Vendor,$row.Update) -join $separator }
            else { $without++; ('No update',$row.Vendor,$row.Software) -join $separator }
        if (-not $groups.Contains($key)) {
            $groups[$key]=@{
                Group=($groups.Count+1);Update=$row.Update;UpdateId=$row.UpdateId;Vendor=$row.Vendor
                Assets=@{};Critical=@{};Kev=@{};Cves=@{};Records=0;Max=$null
            }
        }
        $entry=$groups[$key]
        $row.Group=$entry.Group
        $entry.Records++
        $entry.Assets[$asset]=$true
        $entry.Cves[$row.CVE]=$true
        if ($row.Severity -eq 'Critical') { $entry.Critical[$asset]=$true; $critical[$asset]=$true }
        if ($row.Kev) { $entry.Kev[$asset]=$true; $catalog[$asset]=$true }
        if ($null -ne $row.Epss -and ($null -eq $entry.Max -or $row.Epss -gt $entry.Max)) { $entry.Max=$row.Epss }
    }
    $updates=@(foreach ($entry in $groups.Values) {
        [pscustomobject]@{
            Group=$entry.Group;Update=$entry.Update;UpdateId=$entry.UpdateId;Vendor=$entry.Vendor;Records=$entry.Records
            Devices=$entry.Assets.Count;Cves=$entry.Cves.Count;CriticalDevices=$entry.Critical.Count
            KevDevices=if ($Reference.Metadata.KevSupplied) { $entry.Kev.Count } else { $null }
            MaxEpss=$entry.Max
        }
    })
    $summary=[pscustomobject]@{
        Devices=$assets.Count;NameOnlyDevices=$names.Count;Cves=$Cves.Count;CriticalDevices=$critical.Count
        WithoutUpdate=$without;Records=$Records.Count
        KevDevices=if ($Reference.Metadata.KevSupplied) { $catalog.Count } else { $null }
        KevCves=if ($Reference.Metadata.KevSupplied) { $Reference.Kev.Count } else { $null }
        ScoredCves=if ($Reference.Metadata.EpssSupplied) { $Reference.Scores.Count } else { $null }
    }
    [pscustomobject]@{Summary=$summary;Remediations=$updates}
}

function Import-MsDefenderExposure {
    <#
    .SYNOPSIS
        Review full exports, optional local CISA KEV, NVD and FIRST EPSS files and a previous snapshot.
        Supply the collection time with AsOf. Import time is separate. No network requests or asset discovery.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Path,[Parameter(Mandatory)][string]$OutputPath,
        [datetimeoffset]$AsOf,[string]$BaselineReport,[string]$KevPath,[string]$EpssPath,
        [string[]]$NvdPath,[switch]$IncludeAdvisoryText,[switch]$VerifyNvdMeta
    )
    $ErrorActionPreference='Stop'
    $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath
    if ($VerifyNvdMeta -and -not $NvdPath) { throw 'VerifyNvdMeta requires an NVD reference.' }
    if ($IncludeAdvisoryText -and -not $NvdPath) { throw 'IncludeAdvisoryText requires an NVD reference.' }
    $stamp=$null
    if ($PSBoundParameters.ContainsKey('AsOf')) { $stamp=$AsOf.UtcDateTime.ToString('o') }
    $jsonOptions=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $jsonOptions.DateKind='String' }
    # This delimiter cannot occur in any of the validated text fields.
    $separator=[string][char]31
    $inputs=[Collections.Generic.List[object]]::new()
    $seen=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $cves=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $list=[Collections.Generic.List[object]]::new()
    $duplicates=0
    $conflicts=0
    foreach ($file in $Path) {
        Read-DefenderExport -Path $file -Inputs $inputs | ForEach-Object {
            $row=ConvertTo-ExposureRecord $_
            $key=($row.Identity,$row.DeviceId,$row.CVE,$row.Vendor,$row.Software,$row.Version) -join $separator
            if ($seen.ContainsKey($key)) {
                $duplicates++
                $old=$seen[$key]
                foreach ($field in 'Severity','Score','UpdateId','Update','Available') {
                    if ($null -ne $old.$field -and $null -ne $row.$field -and
                        ($field -ne 'Severity' -or 'Unknown' -notin @($old.$field,$row.$field)) -and $old.$field -ne $row.$field) { $conflicts++;break }
                }
            } else {
                $seen.Add($key,$row)
                $list.Add($row)
                [void]$cves.Add($row.CVE)
            }
        }
    }
    if (-not $list.Count) { throw 'No exposure records found.' }
    $seen.Clear()
    $reference=Read-ExposureReference $cves $KevPath $EpssPath $inputs
    $coverage=Get-ExposureCoverage $list $reference $cves
    $comparison=$null
    if ($BaselineReport) {
        $prior=Read-ExposureSource $BaselineReport 'Baseline' $inputs {
            param($Reader)
            ConvertFrom-Json -InputObject (Read-ExposureText $Reader) @jsonOptions -ErrorAction Stop
        }
        $exposure=Get-Prop $prior Exposure
        if ((Get-Prop (Get-Prop $prior ReportMetadata) Kind) -ne 'Exposure' -or
            -not (Get-Prop $exposure Records) -or $exposure.Records -isnot [array]) { throw 'Expected an earlier exposure report.' }
        $previous=Get-Prop $exposure AsOf
        if ($null -ne $previous) {
            $previous=Get-ExposureTimestamp $previous
            if (-not $previous -or ($stamp -and [string]::CompareOrdinal($previous,$stamp) -ge 0)) {
                throw 'Baseline must have an earlier collection time. Supply a timestamp with an explicit UTC offset.'
            }
        }
        $comparison=Compare-ExposureRecords $exposure.Records $list $previous $stamp
    }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{SchemaVersion=3;Kind='Exposure';ComputerName='Exposure snapshot';GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)}
        PerformanceImpactTable=@()
        Exposure=[pscustomobject]@{
            Records=$list.ToArray();Duplicates=$duplicates;ConflictingDuplicates=$conflicts;Files=$Path.Count;AsOf=$stamp
            Reference=$reference.Metadata;Summary=$coverage.Summary;Remediations=$coverage.Remediations
            Inputs=$inputs.ToArray();Comparison=$comparison
        }
    }
    if ($NvdPath) {
        $nvd=Read-NvdReferences $NvdPath $inputs $cves $list $stamp ([bool]$IncludeAdvisoryText) ([bool]$VerifyNvdMeta)
        $report.Exposure|Add-Member NoteProperty Nvd $nvd
        $report.Exposure.Inputs=$inputs.ToArray()
    }
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Exposure'
}
