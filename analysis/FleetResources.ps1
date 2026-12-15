function Protect-DefenderFleetProfile($Profile,[object[]]$Views) {
    # Carry eligibility from the original observations. Recomputing after
    # editing clocks or dropping private fields could change the decision.
    $Profile.Metrics=@($Profile.Metrics|Where-Object {$_.Metric -cne 'CpuCores'})
    $Profile.DefenderFamilies=@()
    foreach ($worker in $Profile.Workers) {
        $summary=$worker.Summary
        $summary.Host=[string]$Views[$summary.Input-1].ReportMetadata.ComputerName
        if (-not $summary.Assigned) { $summary.Host='Unassigned '+$summary.Input }
        $summary.Leader=$null
        $summary.LeaderCpu=$null
        $summary.DefenderRank=$null
        $summary.ObservedDefenderRank=$null
        $summary.ObservedLeader=$null
        $summary.ObservedLeaderSeconds=$null
        $summary.Cores=$null
        $summary.CpuCores=$null
        $worker.Processes=@()
        foreach ($group in $worker.Groups) { $group.CpuCores=$null; $group.CpuSeconds=$null }
        if ($worker.Timeline.Length) {
            $origin=$worker.Timeline[0].AtMs
            foreach ($tick in $worker.Timeline) { $tick.AtMs-=$origin }
        }
    }
}

function Get-DefenderFleetStatistics([object[]]$Measured) {
    $fields=[ordered]@{
        CpuSharePct=@('Busy CPU share','%')
        HostCpu=@('Host CPU','%')
        DefenderCpu=@('Defender CPU','%')
        DefenderP95=@('Defender CPU P95','%')
        DefenderPeak=@('Defender CPU peak','%')
        CpuCores=@('Equivalent cores','cores')
        ObserverCpu=@('Sampler CPU','%')
        UnassignedCpu=@('Unassigned CPU','%')
        DefenderMiB=@('Defender working set','MiB')
        MemorySharePct=@('Working set share','%')
        DefenderPrivateMiB=@('Defender private working set','MiB')
        PrivateSharePct=@('Private working set share','%')
        DefenderIoMiBs=@('Defender I/O','MiB/s')
        IoSharePct=@('I/O share','%')
    }
    foreach ($key in $fields.Keys) {
        $values=[double[]]@(foreach ($worker in $Measured) {
            $value=$worker.Summary.$key
            if ($null -ne $value) { $value }
        })
        if (-not $values.Length) { continue }
        [array]::Sort($values)
        [pscustomobject]@{
            Metric=$key;Label=$fields[$key][0];Unit=$fields[$key][1];Hosts=$values.Length
            Mean=($values|Measure-Object -Average).Average;Median=Get-DefenderMedian $values
            P95=$values[[int][math]::Ceiling(0.95*$values.Length)-1];Minimum=$values[0];Maximum=$values[-1]
        }
    }
}

function Get-DefenderFleetFamilies([object[]]$Measured) {
    $labels=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($worker in $Measured) {
        foreach ($row in $worker.Processes) {
            if ($row.Group -cne 'Defender' -or $null -eq $row.ObservedSharePct) { continue }
            if (-not $labels.ContainsKey($row.Name)) {
                $labels[$row.Name]=@{Shares=[Collections.Generic.List[double]]::new();Coverage=[Collections.Generic.List[double]]::new();Leading=0}
            }
            $rec=$labels[$row.Name]
            $rec.Shares.Add($row.ObservedSharePct)
            $rec.Coverage.Add($row.ObservedCoveragePct)
            if ($row.ObservedRank -eq 1) { $rec.Leading++ }
        }
    }
    $names=[string[]]@($labels.get_Keys())
    [array]::Sort($names,[StringComparer]::Ordinal)
    foreach ($name in $names) {
        $rec=$labels[$name]
        $values=$rec.Shares.ToArray()
        [array]::Sort($values)
        [pscustomobject]@{
            Name=$name;Hosts=$values.Length;TopHosts=$rec.Leading
            MeanSharePct=($values|Measure-Object -Average).Average;MedianSharePct=Get-DefenderMedian $values
            P95SharePct=$values[[int][math]::Ceiling(0.95*$values.Length)-1];MaxSharePct=$values[-1]
            MedianCoveragePct=Get-DefenderMedian ($rec.Coverage.ToArray())
        }
    }
}

function Get-DefenderFleetProfile {
    param([object[]]$Reports,[ValidateRange(0.1,100)][double]$ShareWarningPct=15)
    Initialize-DefenderCounterReader FleetResources
    $last=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $unassigned=0
    $workers=@(for ($i=0;$i -lt $Reports.Count;$i++) {
        $report=$Reports[$i]
        $metadata=Get-MeasurementField $report ReportMetadata
        $samples=Get-MeasurementField $report ResourceSamples
        if ($samples -isnot [array]) { $samples=@() }
        $worker=[DefenderEvidence.FleetResources]::Measure($samples,$metadata,($i+1),$ShareWarningPct)
        $summary=$worker.Summary
        $summary.Latest=$true
        if ($summary.Assigned) {
            if ($last.ContainsKey($summary.Host)) { $last[$summary.Host].Summary.Latest=$false }
            $last[$summary.Host]=$worker
        } else { $unassigned++ }
        $worker
    })
    $measured=@($last.get_Values()|Where-Object {$_.Summary.State -ceq 'Measured'})
    $eligible=@($measured|Where-Object {$null -ne $_.Summary.CpuSharePct})
    $flagged=@($eligible|Where-Object {$_.Summary.Attention -ceq 'Review'})
    $groups=@{}
    foreach ($worker in $measured) {
        foreach ($group in $worker.Groups) {
            if ($null -eq $group.CpuSharePct) {continue}
            if (-not $groups.ContainsKey($group.Group)) { $groups[$group.Group]=[Collections.Generic.List[double]]::new() }
            $groups[$group.Group].Add($group.CpuSharePct)
        }
    }
    $byGroup=@(foreach ($key in ($groups.Keys|Sort-Object)) {
        $shares=$groups[$key].ToArray()
        [array]::Sort($shares)
        $stats=$shares | Measure-Object -Average -Maximum
        [pscustomobject]@{
            Group=$key;Hosts=$shares.Length;MeanCpuSharePct=$stats.Average;MedianCpuSharePct=Get-DefenderMedian $shares
            P95CpuSharePct=$shares[[int][math]::Ceiling(0.95*$shares.Length)-1];MaxCpuSharePct=$stats.Maximum
        }
    })
    [pscustomobject]@{
        Inputs=$Reports.Count;Hosts=$last.get_Count()+$unassigned;Unassigned=$unassigned;Measured=$measured.Count;Eligible=$eligible.Count
        Review=$flagged.Count;ShareWarningPct=$ShareWarningPct;GroupSummary=$byGroup;Workers=$workers
        Metrics=@(Get-DefenderFleetStatistics $measured)
        DefenderFamilies=@(Get-DefenderFleetFamilies $measured)
    }
}
