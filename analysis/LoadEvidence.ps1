# Join ranked scans to the actual files from one workload. The inventory is
# transferred locally by the job and discarded once the report has been built.
function Get-LoadEvidence {
    param($Receipt,[object[]]$Scans,[long]$TraceStart,[int]$Seconds)
    if (-not $Receipt -or $Receipt.CleanupVerified -ne $true -or
        $Receipt.Leaf -notmatch '^DefenderWorkload_[0-9a-f]{32}$' -or
        $Receipt.Mode -notin 'PowerShell','Mixed','NativeExe' -or
        $Receipt.EndMs -le $Receipt.StartMs -or $TraceStart -le 0 -or $Seconds -lt 1) {
        throw 'Missing or invalid workload completion record.'
    }
    $start=[math]::Max($TraceStart,[long]$Receipt.StartMs)
    $stop=[math]::Min(($TraceStart+[long]$Seconds*1000),[long]$Receipt.EndMs)
    $files=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Receipt.Files) {
        $path=$path.Replace('/','\')
        if ($path.IndexOf(('\'+$Receipt.Leaf+'\'),[StringComparison]::OrdinalIgnoreCase) -lt 0) {
            throw 'Workload inventory contained a different run.'
        }
        [void]$files.Add($path)
    }
    if (-not $files.Count) { throw 'Workload produced no data files.' }
    $rank=0
    $rejected=[ordered]@{OtherTarget=0;MissingTime=0;OutsideWindow=0;Skipped=0}
    $matched=@(foreach ($scan in $Scans) {
        $rank++
        $time=Get-Prop $scan StartUnixMs
        $path=[string](Get-Prop $scan TargetPath)
        $target=$path.Replace('/','\')
        if ($target.StartsWith('\\?\')) { $target=$target.Substring(4) }
        if (-not $files.Contains($target)) { $rejected.OtherTarget++;continue }
        if ($null -eq $time) { $rejected.MissingTime++;continue }
        if ($time -lt $start -or $time -ge $stop) { $rejected.OutsideWindow++;continue }
        $skip=[string](Get-Prop $scan SkipReason)
        $kind=[string](Get-Prop $scan ScanType)
        if (($skip -and $skip -notin 'None','0','NotSkipped','Not Skipped','N/A') -or $kind -match 'skip') { $rejected.Skipped++;continue }
        [pscustomobject]@{
            Rank=$rank; OffsetMs=([long]$time-$TraceStart)
            File=($target -split '\\')[-1]; Process=Get-Prop $scan ProcessImage
            DurationMs=Get-Prop $scan DurationMs
        }
    })
    [pscustomobject]@{
        Mode=$Receipt.Mode; Folder=$Receipt.Leaf; StartMs=$Receipt.StartMs; EndMs=$Receipt.EndMs
        OverlapMs=[math]::Max(0L,($stop-$start)); Files=$files.Count; Bytes=$Receipt.Bytes
        CustomScan=[bool](Get-Prop $Receipt CustomScan)
        Children=$Receipt.Children; NativeHelper=$Receipt.NativeHelper; CleanupVerified=$Receipt.CleanupVerified
        MatchedCount=$matched.Count; Matches=$matched; Examined=$rank; Rejected=[pscustomobject]$rejected
        Verdict=if ($matched.Count) { 'Generated files observed' } else { 'Inconclusive' }
    }
}
