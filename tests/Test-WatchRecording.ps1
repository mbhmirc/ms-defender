#Requires -Version 5.1
# Offline synthetic windows only. No Windows traces, CPU sampling or policy access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('recordings-'+[guid]::NewGuid().ToString('N')))).FullName
$module=Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force -PassThru
& $module {
    param($Folder,$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-Recorded([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Recording check failed for $Test"}
        $checks.Add($Test)
    }
    function Reject-Recorded([string]$Case,[scriptblock]$Operation,
        [string]$Expected='Invalid window history\.|well-formed JSON|native measurement') {
        $rejected=$false
        try { & $Operation | Out-Null }
        catch {
            $rejected=$_.Exception.Message -match $Expected
            if (!$rejected) {throw}
        }
        Check-Recorded $rejected "reject $Case"
    }
    function New-Cost([string]$Path,[long]$Count,[uint64]$Total,[uint64]$Max,$Folder) {
        [pscustomobject]@{Path=$Path;Count=$Count;TotalDuration=$Total;MaxDuration=$Max;Folder=$Folder}
    }
    $empty=[pscustomobject]@{TopPaths=@();TopFiles=@();TopProcesses=@();TopExtensions=@();DuplicateStartWarnings=0}
    $raw=[pscustomobject]@{
        TopPaths=@(
            (New-Cost 'd:\' 20 10000123 4000001 @(
                (New-Cost 'Source\Lib' 12 6000122 4000001)
                (New-Cost 'D:\Cache' 8 4000001 3000000)
            ))
            (New-Cost 'MemScanVfz-AMSI-1' 3 12 5)
            (New-Cost 'MemScanVfz-AMSI-2' 2 15 11)
            (New-Cost '' 1 4 4)
        )
        TopFiles=@((New-Cost 'D:\Source\Lib\Build.bin' 6 3000000 1200003))
        TopExtensions=@([pscustomobject]@{Extension='.BIN';Count=6;TotalDuration=3000000;MaxDuration=1200003})
        TopProcesses=@([pscustomobject]@{ProcessPath='C:\Tools\Builder.exe';Count=18;TotalDuration=9000000;MaxDuration=4000001})
        DuplicateStartWarnings=2
    }
    $start=[datetimeoffset]::Parse('2026-01-03T10:00:00.0012001Z').UtcDateTime
    $argsWindow=@{StartUtc=$start;EndUtc=$start.AddSeconds(35);RecordSeconds=30;TraceBytes=8891;TraceHash=('B'*64)}
    $window=New-RecordedWatchWindow -Native $raw @argsWindow
    Check-Recorded ($window.start -ceq $start.ToString('o') -and $window.end -ceq $start.AddSeconds(35).ToString('o')) 'precise UTC bounds'
    Check-Recorded ($window.recordSeconds -eq 30 -and $window.totalScanSeconds -eq 1.0000154d -and $window.paths.Count -eq 4) 'sum roots once and retain blank leaves'
    Check-Recorded ($window.paths[0].path -ceq 'D:\Source\Lib' -and $window.paths[0].depth -eq 3 -and $window.paths[0].maxSeconds -eq 0.4000001d) 'relative nested child'
    Check-Recorded ($window.paths[1].path -ceq 'D:\Cache' -and $window.paths[1].depth -eq 2) 'absolute child'
    $memory=@($window.paths|Where-Object path -eq 'AMSI memory scans')
    Check-Recorded ($memory.Count -eq 1 -and $memory[0].count -eq 5 -and $memory[0].seconds -eq 0.0000027d -and $memory[0].maxSeconds -eq 0.0000011d) 'AMSI sums and maximum'
    Check-Recorded ($window.processes.Count -eq 1 -and $window.processes[0].path -ceq 'C:\Tools\Builder.exe' -and $window.extensions[0].extension -ceq '.BIN') 'process and extension fields'
    Check-Recorded ($window.files.Count -eq 1 -and $window.files[0].path -ceq 'D:\Source\Lib\Build.bin' -and $window.files[0].maxSeconds -eq 0.1200003d) 'preserve singleton array'
    $options=@{StartUtc=$start.AddSeconds(90);EndUtc=$start.AddSeconds(122);RecordSeconds=30;TraceBytes=100;TraceHash=('A'*64)}
    $zero=New-RecordedWatchWindow -Native $empty @options
    Check-Recorded ($zero.paths.Count -eq 0 -and $zero.totalScanSeconds -eq 0 -and $zero.processes.Count -eq 0) 'empty interval remains an observation'
    Initialize-DefenderJsonReader
    $builder=[DefenderEvidence.WatchHistory+Builder]::new()
    $utf=[Text.UTF8Encoding]::new($false)
    $a=Join-Path $Folder 'one.json'
    $b=Join-Path $Folder 'two.json'
    $c=Join-Path $Folder 'cpu.jsonl'
    [IO.File]::WriteAllText($a,(ConvertTo-Json -InputObject $window -Compress -Depth 20),$utf)
    [IO.File]::WriteAllText($b,(ConvertTo-Json -InputObject $zero -Compress -Depth 20),$utf)
    Check-Recorded ((Get-RecordedTraceDigest $b) -ceq (Get-FileHash -LiteralPath $b -Algorithm SHA256).Hash) 'hash the opened bytes without a utility module dependency'
    $builder.Read($b,$false)
    $snapshot=$builder.Finish(5,5,5)
    $builder.Read($a,$false)
    $state=$builder.Finish(5,5,5)
    $builder.Read($a,$false)
    $next=$builder.Finish(5,5,5)
    Check-Recorded ($snapshot.Windows.Length -eq 1 -and $snapshot.Windows[0].Id -eq 1 -and $snapshot.Summary.ListedTicks -eq 0) 'previous snapshot remains stable when order changes'
    Check-Recorded ($next.Windows[0].ListedTicks -eq 10000154 -and $next.Summary.ScanTicks -eq 10000154 -and $next.Series[0].WindowIds[0] -eq 1) 'no double counting after multiple renders'
    Check-Recorded ($next.Summary.DuplicateSources -eq 1 -and $state.Sources[1].Copies -eq 1 -and $next.Sources[1].Copies -eq 2) 'immutable source counts across previews'
    $w=$next.Windows[0]
    Check-Recorded ($w.TraceHash -ceq ('B'*64) -and $w.TraceBytes -eq 8891 -and $w.DuplicateStartWarnings -eq 2) 'source digest, file size and warning count'
    $sample=[pscustomobject]@{Status='Measured';HostPercent=3.12345;SpanMs=1000}
    $line=ConvertTo-RecordedCpuLine $sample 1767434400000 1
    Check-Recorded ($line -ceq '{"t":"2026-01-03T10:00:00.0000000Z","pct":3.12}') 'invariant CPU serialization'
    $pending=[pscustomobject]@{Status='ProcessChanged';HostPercent=0;SpanMs=1000}
    Check-Recorded ($null -eq (ConvertTo-RecordedCpuLine $pending 1767434400000 1)) 'exclude restarted or missing process clocks'
    $sample.SpanMs=8000
    Check-Recorded ($null -eq (ConvertTo-RecordedCpuLine $sample 1767434400000 1)) 'exclude late CPU observations'
    $sample.SpanMs=1000
    foreach ($value in -1,101,([double]::NaN),$null) {
        $sample.HostPercent=$value
        Check-Recorded ($null -eq (ConvertTo-RecordedCpuLine $sample 1767434400000 1)) 'exclude invalid percentages'
    }
    [IO.File]::WriteAllText($c,$line,$utf)
    $builder.Read($c,$true)
    $final=$builder.Finish(5,5,5)
    Check-Recorded ($final.Summary.Samples -eq 1 -and $final.Windows[0].OffsetTicks -eq 12001 -and $final.Summary.MeanCpu -eq 3.12) 'incremental CPU journal realigns all relative times'
    $report=New-RecordedHistoryReport -History $final -Name 'Synthetic host'
    $json=Join-Path $Folder 'live.json'
    [IO.File]::WriteAllText($json,($report|ConvertTo-Json -Depth 25 -Compress),$utf)
    $saved=Read-DefenderReport $json
    $private=ConvertTo-RedactedReport $saved @{} 1
    Check-Recorded (-not $private.WatchHistory.Windows[0].TraceHash -and $private.WatchHistory.Windows[0].DuplicateStartWarnings -eq 2) 'redact original trace hashes'
    foreach ($case in 'TraceHash','TraceBytes','DuplicateStartWarnings') {
        $broken=Read-DefenderReport $json
        $broken.WatchHistory.Windows[0].$case=if ($case -eq 'TraceHash') { 'invalid' } else { -1 }
        Reject-Recorded $case { ConvertFrom-DefenderReportJson ($broken|ConvertTo-Json -Depth 25 -Compress) 'changed report' }
    }
    foreach ($case in 'fraction','negative','invalidMax','invalidField','overflow') {
        $bad=$raw|ConvertTo-Json -Depth 10|ConvertFrom-Json
        switch ($case) {
            fraction {$bad.TopPaths[0].Count=2.3}
            negative {$bad.TopFiles[0].TotalDuration=-1}
            invalidMax {$bad.TopFiles[0].MaxDuration=3000001}
            invalidField {$bad.TopProcesses[0].PSObject.Properties.Remove('Count')}
            overflow {$bad.TopExtensions[0].TotalDuration=[uint64]::MaxValue}
        }
        Reject-Recorded $case {New-RecordedWatchWindow -Native $bad @argsWindow}
    }
    Reject-Recorded 'local timestamps' {New-RecordedWatchWindow -Native $raw -StartUtc $start.ToLocalTime() -EndUtc $start.AddSeconds(10) -RecordSeconds 5 -TraceBytes 1 -TraceHash ('B'*64)} '\AInvalid bounds or trace identity'
    Reject-Recorded 'shorter interval' {Assert-RecordedSchedule 3 30 10 5} '\AIntervalSeconds must cover'
    Reject-Recorded 'excessive span' {Assert-RecordedSchedule 5000 30 3600 60} 'up to seven days'
    Reject-Recorded 'sample budget' {Assert-RecordedSchedule 3360 30 180 1} 'longer sampling interval'
    Assert-RecordedSchedule 3360 30 180 5
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'watch-recorded.html') -Force|Out-Null
    $report.ReportMetadata|Add-Member NoteProperty SnapshotMs ([datetimeoffset]::UtcNow.ToUnixTimeMilliseconds())
    $report.ReportMetadata|Add-Member NoteProperty NextUpdateSeconds 180
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'watch-preview.html') -LiveRefreshSeconds 12 -Force|Out-Null
    [IO.File]::Copy($json,(Join-Path $Root 'watch-recorded.json'),$true)
    foreach ($matchLength in $true,$false) {
        $repeat=Read-DefenderReport $json
        $repeat.WatchHistory.Windows[1].TraceHash=$repeat.WatchHistory.Windows[0].TraceHash
        if ($matchLength) { $repeat.WatchHistory.Windows[1].TraceBytes=$repeat.WatchHistory.Windows[0].TraceBytes }
        Reject-Recorded "repeated source trace even with matching size $matchLength" {ConvertFrom-DefenderReportJson ($repeat|ConvertTo-Json -Depth 25 -Compress) 'duplicate'}
    }
    # Force a known budget exhaustion without creating a real CPU sampler.
    $fake=[pscustomobject]@{Queue=[Collections.Concurrent.ConcurrentQueue[string]]::new();Lines=0;Dropped=0
        Closed=$true;State=@{BudgetHit=$true};Warned=$false}
    $fake.Queue.Enqueue($line)
    $fake.Queue.Enqueue('')
    $folderBase=[IO.Directory]::CreateDirectory((Join-Path $Folder 'partial')).FullName
    $first=[IO.Directory]::CreateDirectory((Join-Path $folderBase 'windows')).FullName
    $cpu=[IO.Directory]::CreateDirectory((Join-Path $folderBase 'cpu')).FullName
    # The test accepts synthetic fixtures in the checkout. Live checks below
    # exercise the production output guard before switching to test paths.
    if ($env:OS -eq 'Windows_NT') {
        $reason=''
        try { $null=Write-RecordedText $script:RepositoryRoot 'never.json' '{}' } catch { $reason=$_.Exception.Message }
        Check-Recorded ($reason -eq 'Keep evidence outside the blocked directories and cloud sync folders.') 'checkout refused before any write'
        $reason=''
        try { $null=Write-RecordedText '\\example.invalid\evidence' 'never.json' '{}' } catch { $reason=$_.Exception.Message }
        Check-Recorded ($reason -eq 'Use a private local filesystem path.') 'non-local location refused before any write'
    }
    $scriptRoot=$script:RepositoryRoot
    try {
        $script:RepositoryRoot=Join-Path $Folder 'test-blocked'
        $batch=[DefenderEvidence.WatchHistory+Builder]::new()
        $observed=@(Save-RecordedCpuSamples $fake $batch $cpu '001' 3>&1)
        Check-Recorded ($fake.Dropped -eq 1 -and $fake.Lines -eq 1 -and $fake.Warned -and
            @($observed|Where-Object {$_ -is [Management.Automation.WarningRecord]}).Count -eq 1) 'signal a final exhausted worker'
        $one=New-RecordedWatchWindow -Native $raw @argsWindow
        Add-RecordedCpuStatus $one $fake 0
        $null=Write-RecordedText $first '001.json' ($one|ConvertTo-Json -Depth 15 -Compress) -Builder $batch
        $review=$batch.Finish(5,5,5)
        Check-Recorded ($review.Windows[0].CpuStatus -eq 'Budget exhausted' -and $review.Windows[0].CpuDrops -eq 1 -and
            $review.Windows[0].CpuTailTicks -eq 350000000) 'persist unavailable time and reading loss separately'
        $fixture=New-RecordedHistoryReport $review 'Budget test'
        Write-DefenderDashboard -Reports @($fixture) -OutputPath (Join-Path $Root 'watch-budget.html') -Force | Out-Null
        $before=[IO.File]::ReadAllText((Join-Path $first '001.json'))
        Reject-Recorded 'interrupted window JSON' {Write-RecordedText $first '002.json' '{"schema":' -Builder $batch}
        Reject-Recorded 'interrupted CPU journal' {Write-RecordedText $cpu '002.jsonl' '{"t":' -Builder $batch -Journal}
        Reject-Recorded 'existing window' {Write-RecordedText $first '001.json' '{}' } '\ARefusing to overwrite'
        [IO.File]::WriteAllText((Join-Path $first 'interrupted.tmp'),'{"schema":',$utf)
        Check-Recorded ($before -ceq [IO.File]::ReadAllText((Join-Path $first '001.json')) -and
            -not (Test-Path -LiteralPath (Join-Path $first '002.json')) -and
            -not (Test-Path -LiteralPath (Join-Path $cpu '002.jsonl'))) 'no partial inputs published'
        $old=Import-MsDefenderWatchHistory -DataDirectory $folderBase -OutputPath $Folder
        $recovered=Read-DefenderReport $old.JsonReport
        Check-Recorded ($recovered.WatchHistory.Summary.Windows -eq 1 -and $recovered.WatchHistory.Summary.Samples -eq 1 -and
            $recovered.WatchHistory.Windows[0].CpuStatus -eq 'Budget exhausted') 'recover the last complete observation'
        $again=New-RecordedWatchWindow -Native $raw @options
        $again.traceHash=$one.traceHash
        $fresh=[DefenderEvidence.WatchHistory+Builder]::new()
        $fresh.Read((Join-Path $first '001.json'),$false)
        Reject-Recorded 'duplicate ETL during collection' { Write-RecordedText $first '003.json' ($again|ConvertTo-Json -Depth 15 -Compress) -Builder $fresh }
        Check-Recorded (-not (Test-Path -LiteralPath (Join-Path $first '003.json'))) 'invalid source kept outside committed windows'
        $pending=[pscustomobject]@{Trace=(Join-Path $Folder ('window-'+('c'*32)+'.etl'));Window=(New-RecordedWatchWindow -Native $raw @options)}
        [IO.File]::WriteAllText($pending.Trace,'synthetic',$utf)
        $notes=@()
        $caught=$false
        try {
            Publish-RecordedWindow $pending $null $fresh $first $cpu $Folder '001' -Final -WarningVariable notes -WarningAction SilentlyContinue
        } catch { $caught=$_.Exception.Message -like 'Refusing to overwrite*' }
        Check-Recorded ($caught -and ($notes -join '') -match 'private traces directory' -and [IO.File]::Exists($pending.Trace)) 'notify when failed publication preserves the private trace'
        foreach ($case in 'journal date','future window','scan sum','category count','category ticks') {
            $fresh=[DefenderEvidence.WatchHistory+Builder]::new()
            $fresh.Read((Join-Path $first '001.json'),$false)
            $candidate=New-RecordedWatchWindow -Native $raw @options
            switch ($case) {
                'journal date' {
                    Reject-Recorded $case {Write-RecordedText $cpu '004.jsonl' '{"t":"2024-01-03T10:00:00Z","pct":2}' -Builder $fresh -Journal}
                    Check-Recorded (-not (Test-Path -LiteralPath (Join-Path $cpu '004.jsonl'))) 'no orphan out-of-span readings'
                }
                'future window' {
                    $candidate.start=$start.AddDays(366).ToString('o')
                    $candidate.end=$start.AddDays(366).AddSeconds(30).ToString('o')
                }
                'scan sum' { $candidate.totalScanSeconds=900719925.4740991d }
                'category count' { $candidate.files[0].count=9007199254740991L }
                'category ticks' {
                    $candidate.files[0].seconds=900719925.4740991d
                    $candidate.files[0].maxSeconds=900719925.4740991d
                }
            }
            if ($case -ne 'journal date') {
                Reject-Recorded $case {Write-RecordedText $first '004.json' ($candidate|ConvertTo-Json -Depth 15 -Compress) -Builder $fresh}
                Check-Recorded (-not (Test-Path -LiteralPath (Join-Path $first '004.json'))) "no invalid $case published"
            }
        }
    } finally { $script:RepositoryRoot=$scriptRoot }
    Write-Host "[PASS] $($checks.Count) recording, preview and clock checks."
} $dir $OutputRoot
