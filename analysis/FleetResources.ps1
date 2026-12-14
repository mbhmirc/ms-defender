function Initialize-FleetResources {
    if ('DefenderEvidence.FleetResources' -as [type]) { return }
    $code=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'FleetResources.cs'))
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        Add-Type -TypeDefinition $code -CompilerOptions '/optimize+' -ErrorAction Stop
    } else {
        $parameters=[System.CodeDom.Compiler.CompilerParameters]::new()
        $parameters.GenerateInMemory=$true
        $parameters.CompilerOptions='/optimize+'
        $parameters.ReferencedAssemblies.AddRange([string[]]@('System.dll','System.Core.dll',[Management.Automation.PSObject].Assembly.Location))
        Add-Type -TypeDefinition $code -CompilerParameters $parameters -ErrorAction Stop
    }
}

function Protect-DefenderFleetProfile($Profile,[object[]]$Views) {
    # Carry eligibility from the original observations. Recomputing after
    # editing clocks or dropping private fields could change the decision.
    foreach ($worker in $Profile.Workers) {
        $summary=$worker.Summary
        $summary.Host=[string]$Views[$summary.Input-1].ReportMetadata.ComputerName
        if (-not $summary.Assigned) { $summary.Host='Unassigned '+$summary.Input }
        $summary.Leader=$null
        $summary.LeaderCpu=$null
        $summary.DefenderRank=$null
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

function Get-DefenderFleetProfile {
    param([object[]]$Reports,[ValidateRange(0.1,100)][double]$ShareWarningPct=15)
    Initialize-FleetResources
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
    $measured=@($last.Values|Where-Object {$_.Summary.State -ceq 'Measured'})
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
        Inputs=$Reports.Count;Hosts=$last.Count+$unassigned;Unassigned=$unassigned;Measured=$measured.Count;Eligible=$eligible.Count
        Review=$flagged.Count;ShareWarningPct=$ShareWarningPct;GroupSummary=$byGroup;Workers=$workers
    }
}
