function Import-MsDefenderRemediation {
    <#
    .SYNOPSIS
        Compare two calendar days in complete saved assessment histories.
    .DESCRIPTION
        Reads local UTF-8 exports only. Dates have yyyy-MM-dd format.
        Observations are reconstructed from reported intervals. Later device
        activity is not proof of installation or successful remediation.
        DetailLimit applies separately to the ranked queue, device inventory,
        software inventory and update groups. Totals always use the full input.
    .PARAMETER HuntingPath
        Local saved results or current exports. Only assessed inventory keys
        can add support data. User and advisory rows contribute counts only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Path,[Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$Baseline,[Parameter(Mandatory)][string]$AsOf,
        [string[]]$MachinePath,[string[]]$SoftwarePath,[string]$KevPath,[string]$EpssPath,
        [ValidateRange(0,365)][int]$InactivityDays=30,
        [ValidateRange(0,50000)][int]$DetailLimit=10000,[ValidateRange(1,48)][int]$DetailMiB=24,
        [switch]$FullCsv,[string[]]$HuntingPath
    )
    $ErrorActionPreference='Stop'
    $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderJsonReader
    $store=[DefenderEvidence.RemediationReview]::new($Baseline,$AsOf,$InactivityDays)
    $inputs=[Collections.Generic.List[object]]::new()
    $sets=[ordered]@{Assessments=$Path; Machines=$MachinePath; Software=$SoftwarePath; Hunting=$HuntingPath}
    foreach ($kind in $sets.Keys) {
        foreach ($file in $sets[$kind]) {
            $ext=[IO.Path]::GetExtension(($file -replace '\.gz$','')).ToLowerInvariant()
            $count=Read-ExposureSource $file $kind $inputs -Bytes {
                param($SourceStream)
                $store.Ingest($SourceStream,$ext,$kind)
            }
            $inputs[$inputs.Count-1]|Add-Member NoteProperty Rows ([int]$count)
            if ($kind -eq 'Hunting') {
                $facts=$store.LastHunting
                foreach ($name in 'Layout','InventoryRows','SoftwareRows','UnmatchedInventory','AmbiguousInventory','EmptyInventory','LaterInventory','UndatedInventory','AdvisoryRows','MatchedAdvisories','LaterAdvisories','DeviceUserRows','MatchedDeviceRows','LaterDeviceRows') {
                    $inputs[$inputs.Count-1]|Add-Member NoteProperty $name $facts.$name
                }
            }
        }
    }
    $jsonOptions=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $jsonOptions.DateKind='String' }
    $reference=Read-ExposureReference ($store.CatalogKeys()) $KevPath $EpssPath $inputs
    $released=$reference.Metadata.KevReleased
    if ($KevPath -and [string]::CompareOrdinal($released.Substring(0,10),$AsOf) -lt 0) {
        Write-Warning "The KEV catalog was released before $AsOf. A CVE without a match may have been added later."
    }
    foreach ($id in $reference.Kev.Keys) { $store.AddKev($id,$reference.Kev[$id]) }
    $scores='Not supplied'
    if ($EpssPath) {
        $day=$reference.Metadata.EpssDate
        if (-not $day) { $scores='Undated scores withheld' }
        elseif ([string]::CompareOrdinal($day,$AsOf) -gt 0) { $scores='Later scores withheld' }
        else {
            $scores='Dated reference'
            foreach ($id in $reference.Scores.Keys) { $store.AddScore($id,$reference.Scores[$id][0]) }
        }
    }
    $result=$store.Complete($DetailLimit,[bool]$KevPath,$DetailMiB)
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='Remediation';ComputerName='Remediation review';GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        Remediation=[pscustomobject]@{
            Baseline=$Baseline;AsOf=$AsOf;InactivityDays=$InactivityDays;DetailLimit=$DetailLimit;DetailMiB=$DetailMiB
            Summary=$result.Summary;Days=$result.Days;Devices=$result.Devices;Inventory=$result.Inventory
            Findings=$result.Findings;Actions=$result.Actions;Inputs=$inputs.ToArray()
            Reference=$reference.Metadata;Scores=$scores
        }
    }
    $saved=Save-DefenderReport $report $OutputPath 'DefenderPerf_Remediation' -Compact -PrivateOutput
    if ($FullCsv) {
        $null=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
        $target=Resolve-PrivateEvidenceFile ([IO.Path]::ChangeExtension($saved.JsonReport,'findings.csv'))
        $temp=Resolve-PrivateEvidenceFile ($target+'.'+[guid]::NewGuid().ToString('N')+'.part')
        $stream=[IO.File]::Open($temp,'CreateNew','Write','None')
        try {
            try {
                $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true,$true),65536)
                $writer.NewLine=[string][char]13+[char]10
                try { $store.Export($writer) } finally { $writer.Dispose() }
            } finally { $stream.Dispose() }
            $digest=(Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash
            [IO.File]::Move($temp,$target)
        } catch {
            if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
            throw
        }
        $saved|Add-Member NoteProperty FindingsCsv $target
        $saved|Add-Member NoteProperty FindingsDigest $digest
    }
    $saved
}
