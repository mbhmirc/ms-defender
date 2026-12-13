. (Join-Path $PSScriptRoot 'WorkloadReplay.ps1')

# Join ranked scans to the actual files from one workload. Only digests of
# the inventory paths are retained for offline replay in the audit JSON.
function Get-LoadEvidence {
    param($Receipt,[object[]]$Scans,[long]$TraceStart,[int]$Seconds,$Inventory,[object[]]$Processes=@())
    if (-not $Receipt -or $Receipt.CleanupVerified -isnot [bool] -or -not $Receipt.CleanupVerified -or
        $Receipt.Leaf -notmatch '^DefenderWorkload_[0-9a-f]{32}$' -or
        $Receipt.Mode -notin 'PowerShell','Mixed','NativeExe' -or
        $Receipt.EndMs -le $Receipt.StartMs -or $TraceStart -le 0 -or $Seconds -lt 1) {
        throw 'Missing or invalid workload completion record.'
    }
    $start=[math]::Max($TraceStart,[long]$Receipt.StartMs)
    $stop=[math]::Min(($TraceStart+[long]$Seconds*1000),[long]$Receipt.EndMs)
    $files=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Receipt.Files) {
        $path=ConvertTo-WorkloadPath $path
        if (-not $path -or $path.IndexOf(('\'+$Receipt.Leaf+'\'),[StringComparison]::OrdinalIgnoreCase) -lt 0) {
            throw 'Workload inventory contained a different run.'
        }
        [void]$files.Add($path)
    }
    if (-not $files.Count) { throw 'Workload produced no data files.' }
    if (-not $Inventory) { $Inventory=New-DefenderWorkloadInventory $Receipt }
    $rank=0
    $rejected=[ordered]@{OtherTarget=0;MissingTime=0;OutsideWindow=0;Skipped=0;Unconfirmed=0}
    $matched=@(foreach ($scan in $Scans) {
        $rank++
        $time=Get-Prop $scan StartUnixMs
        $path=[string](Get-Prop $scan TargetPath)
        $target=$path.Replace('/','\')
        if ($target.StartsWith('\\?\')) { $target=$target.Substring(4) }
        if (-not $files.Contains($target)) { $rejected.OtherTarget++;continue }
        if ($time -isnot [long] -and $time -isnot [int]) { $rejected.MissingTime++;continue }
        if ($time -lt $start -or $time -ge $stop) { $rejected.OutsideWindow++;continue }
        $skip=[string](Get-Prop $scan SkipReason)
        $kind=[string](Get-Prop $scan ScanType)
        $state=Get-DefenderScanState $kind $skip
        if ($state -eq 'Skipped') { $rejected.Skipped++;continue }
        $ms=Get-Prop $scan DurationMs
        if ($state -ne 'Measured' -or ($ms -isnot [double] -and $ms -isnot [int] -and $ms -isnot [long] -and $ms -isnot [decimal]) -or
            [double]::IsInfinity($ms) -or [double]::IsNaN($ms) -or $ms -le 0) { $rejected.Unconfirmed++;continue }
        [pscustomobject]@{
            Rank=$rank; OffsetMs=([long]$time-$TraceStart)
            File=($target -split '\\')[-1]; Process=Get-Prop $scan ProcessImage
            DurationMs=$ms
        }
    })
    $proof=[pscustomobject]@{
        Mode=$Receipt.Mode; Folder=$Receipt.Leaf; StartMs=$Receipt.StartMs; EndMs=$Receipt.EndMs
        InventorySha256=$Inventory.Sha256
        OverlapMs=[math]::Max(0L,($stop-$start)); Files=$files.Count; Bytes=$Receipt.Bytes
        CustomScan=[bool](Get-Prop $Receipt CustomScan)
        Children=$Receipt.Children; NativeHelper=$Receipt.NativeHelper; CleanupVerified=$Receipt.CleanupVerified
        MatchedCount=$matched.Count; Matches=$matched; Examined=$rank; Rejected=[pscustomobject]$rejected
        Verdict=if ($matched.Count) { 'Generated files observed' } else { 'Inconclusive' }
    }
    $helper=Get-WorkloadHelperEvidence -Load $proof -Processes $Processes -Scans $Scans -Inventory $Inventory
    $proof | Add-Member NoteProperty Helper $helper
    $proof
}
