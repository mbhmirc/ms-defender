function New-FileIoCapture {
    param($Window,[string]$ScopeRoot,[int]$ProcessId,[int]$Seconds,[int]$Limit,[uint32]$LostEvents,[uint32]$LostBuffers,[string]$FilterStatus)
    $ticks=0L
    $streams=0
    foreach ($row in $Window.Rows) {
        $ticks+=[long]$row[4]
        if ($row[2].IndexOf(':',2) -ge 0) { $streams++ }
    }
    $values=[ordered]@{
        ScopeRoot=$ScopeRoot;ProcessId=$ProcessId;DurationSeconds=$Seconds;Limit=$Limit;FilterStatus=$FilterStatus
        StreamRequests=$streams;SkippedDirectories=$Window.SkippedDirectories
        SessionClosed=$true;LostEvents=$LostEvents;LostBuffers=$LostBuffers;RetainedTicks=$ticks
    }
    foreach ($key in 'Eligible','Pairs','TotalTicks','Omitted','Pending','CapacityDrops','OpenFiles','ReusedRequests','ReusedObjects',
            'InvalidTimes','InvalidSchema','InvalidNames','MissingKeys','Unconfirmed','UnknownPids') {
        $values[$key]=$Window.$key
    }
    [pscustomobject]$values
}

function New-FileIoScanCoverage {
    param($Trace,$Snapshot,[uint32]$LostEvents,[uint32]$LostBuffers)
    $info=[ordered]@{
        LostEvents=$LostEvents;LostBuffers=$LostBuffers;MatchingScans=$Trace.Scans.Length
        OverlappingScans=$Trace.OverlappingScans;OverlappingOperations=$Trace.Overlap.Length
        Intersections=$Trace.Intersections;OperationTicks=$Trace.OperationTicks
    }
    foreach ($key in 'Pairs','Omitted','InvalidTimes','Pending','MissingActivity','OrphanStops','IdConflicts','DuplicateStarts',
            'AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema') {
        $info[$key]=$Snapshot.$key
    }
    [pscustomobject]$info
}

function ConvertFrom-FileIoFilter {
    param([string[]]$Lines)
    $found=$false
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $items=[Collections.Generic.List[object]]::new()
    foreach ($line in $Lines) {
        if (-not $found) {
            if ($line -match '^\s*-+\s+-+\s+-+\s+-+\s*$') { $found=$true }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -notmatch '^\s*(.+?)\s+([0-9]+)\s+([0-9]+(?:[.,][0-9]+)?)\s+([0-9]+)\s*$') {
            throw 'Unexpected filter list.'
        }
        $entry=[DefenderEvidence.IoFilter]::new()
        $entry.DriverName=$Matches[1]
        $entry.Instances=[int]$Matches[2]
        $entry.Altitude=[double]::Parse($Matches[3].Replace(',','.'),[cultureinfo]::InvariantCulture)
        $entry.VendorProduct=''
        if ([string]::IsNullOrWhiteSpace($entry.DriverName) -or $entry.DriverName.Trim() -cne $entry.DriverName -or
                $entry.DriverName.Length -gt 256 -or $entry.DriverName -match '[\x00-\x1f]' -or $entry.Altitude -gt 1e9 -or
                -not $seen.Add($entry.DriverName) -or $items.Count -ge 1024) { throw 'Invalid or duplicate filter.' }
        $items.Add($entry)
    }
    if ($items.Count -eq 0) {throw 'No filter inventory.'}
    $items.ToArray()
}

function Invoke-FileIoProbe {
    param([string]$Folder,[int]$Iterations)
    Initialize-DefenderJsonReader
    $list=[DefenderEvidence.IoSample]::Measure($Folder,$Iterations)
    $ref=@{}
    foreach ($op in 'Create','Read','Write','Delete') {
        $series=[int[]]@(foreach($item in $list) { $item.($op+'Us') })
        $ref[$op]=[DefenderEvidence.IoSample]::TrimmedMean($series)
    }
    [pscustomobject]@{
        BaselineUs=$ref;Samples=$list;Iterations=$list.Length;Trim=[int][math]::Floor($list.Length/5);SizeBytes=4096
    }
}

function Measure-MsDefenderFileBaseline {
    <#
    .SYNOPSIS
        Measure a local four-operation file latency reference with existing protections active.
    .DESCRIPTION
        Creates one temporary subdirectory, writes a different 4 KiB sample per
        iteration, checks each read, and removes only those files. Times create,
        write, open-read-close and delete. The reference discards the outer
        fifth of observations on each side before taking the integer mean.
        Cache state and installed filters affect these values.
    .PARAMETER Path
        Private local folder for the temporary workload, outside the checkout.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(3,100)][int]$Iterations=20
    )
    $ErrorActionPreference='Stop'
    $folder=Resolve-ValidationOutput $Path $script:RepositoryRoot
    Invoke-FileIoProbe $folder $Iterations
}

function Watch-MsDefenderFileIo {
    <#
    .SYNOPSIS
        Time completed Windows file requests beneath a local directory with ETW.
    .DESCRIPTION
        Run in an elevated 64-bit Windows shell. Receives a system event source
        in memory but keeps only the requested directory and optional PID.
        Requires a create during this capture to attribute a later request.
        No trace file, Defender setting change or driver installation.
        File latency includes the whole I/O path. It is not antivirus time.
    .PARAMETER ScopeRoot
        Existing directory on a local volume. Use exact spelling and case.
    .PARAMETER ProcessId
        Optional initiating PID. Zero allows all processes under ScopeRoot.
    .PARAMETER Calibrate
        Before collection, measure a temporary 4 KiB reference workload at
        OutputPath on the same drive, keeping raw timing samples in the report.
    .PARAMETER IncludeScans
        Run a separate short-lived engine session. Link observed scan requests
        by exact path and 100 ns time intersection. Save only matched relative
        scan times and aggregate coverage. This cannot prove a cause of delay.
    .PARAMETER IncludeFilters
        Record a read-only list of file system filters if available. A listed
        filter is not evidence that it participated in any given request.
    .PARAMETER Limit
        Maximum recent completed requests retained. Full counts and dropped
        requests are tracked even if the retained window is smaller.
    #>
    [CmdletBinding(DefaultParameterSetName='Fixed')]
    param(
        [Parameter(Mandatory)][string]$ScopeRoot,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,300)][int]$DurationSeconds=30,
        [ValidateRange(0,2147483647)][int]$ProcessId=0,
        [ValidateRange(1,100000)][int]$Limit=20000,
        [ValidateRange(1,10000)][int]$TopN=100,
        [Parameter(ParameterSetName='Fixed')][hashtable]$BaselineUs,
        [Parameter(Mandatory,ParameterSetName='Probe')][switch]$Calibrate,
        [Parameter(ParameterSetName='Probe')][ValidateRange(3,100)][int]$Iterations=20,
        [switch]$IncludeFilters,
        [switch]$IncludeScans,
        [switch]$NoProcessNames
    )
    $ErrorActionPreference='Stop'
    if ($env:OS -ne 'Windows_NT' -or [IntPtr]::Size -ne 8) { throw 'Use 64-bit Windows PowerShell or PowerShell 7 on Windows.' }
    $scope=(Resolve-LocalEvidencePath $ScopeRoot).TrimEnd('\')
    if ($scope.Length -lt 4 -or -not [IO.Directory]::Exists($scope)) { throw 'Specify an existing local directory below a drive root.' }
    $output=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $reference=$null
    if ($Calibrate) {
        if ([IO.Path]::GetPathRoot($output) -ne [IO.Path]::GetPathRoot($scope)) {throw 'Calibrate on the same drive as ScopeRoot.'}
        $reference=Invoke-FileIoProbe $output $Iterations
        $BaselineUs=$reference.BaselineUs
    }
    $trace=New-FileIoTrace $TopN $BaselineUs
    $inventory='Not collected'
    if ($IncludeFilters) {
        try {
            $lines=@(& (Join-Path ([Environment]::SystemDirectory) 'fltmc.exe') filters 2>$null)
            if ($LASTEXITCODE) {throw 'Inventory unavailable.'}
            foreach ($item in (ConvertFrom-FileIoFilter $lines)) { $trace.Filters.Add($item) }
            $inventory='Collected'
        } catch { $trace.Filters.Clear(); $inventory='Unavailable' }
    }
    Initialize-ScanReader
    $null=[IO.Directory]::CreateDirectory($output)
    $reader=[DefenderEvidence.FileSession]::new($scope,$Limit,$ProcessId,(-not $NoProcessNames))
    $scanner=$null
    try {
        if ($IncludeScans) {
            $scanner=[DefenderEvidence.ScanReader]::new(100000)
            $scanner.Start(($DurationSeconds+10))
        }
        $utc=[datetime]::UtcNow
        $reader.Start($DurationSeconds)
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while ($reader.Active -and $watch.ElapsedMilliseconds -lt ($DurationSeconds*1000)) {
            if ($reader.Finished) {throw 'The file event session ended early.'}
            if ($scanner -and ($scanner.Finished -or -not $scanner.Active)) { throw 'The scan session ended early.' }
            Start-Sleep -Milliseconds 50
        }
        $window=$reader.Complete()
        $capture=New-FileIoCapture $window $scope $ProcessId $DurationSeconds $Limit $reader.LostEvents $reader.LostBuffers $inventory
        $coverage=$null
        if ($scanner) {
            $scanner.Stop()
            if ($scanner.Active -or $scanner.StopStatus -ne 0 -or -not $scanner.Finished) {throw 'Incomplete scan capture.'}
            $snapshot=$scanner.Snapshot(100000)
            $inputs=$reader.ScopedScans($snapshot)
        }
    } finally {
        try { $reader.Dispose() }
        finally { if ($scanner) { $scanner.Dispose() } }
    }
    $trace.ReadWindows($window.Rows,$utc,(-not $NoProcessNames))
    if ($scanner) {
        $trace.Relate($inputs)
        $coverage=New-FileIoScanCoverage $trace $snapshot $scanner.LostEvents $scanner.LostBuffers
    }
    $output=Resolve-ValidationOutput $output $script:RepositoryRoot
    $result=Write-FileIoReport $trace $output $TopN ([Environment]::MachineName) $DurationSeconds $capture $reference $coverage -PrivateOutput
    [pscustomobject]@{
        JsonReport=$result.JsonReport;HtmlReport=$result.HtmlReport;Retained=$trace.Rows.Length;Pairs=$capture.Pairs
        Omitted=$capture.Omitted;Pending=$capture.Pending;LostEvents=$capture.LostEvents;LostBuffers=$capture.LostBuffers
        SessionClosed=$capture.SessionClosed;SchemaErrors=$capture.InvalidSchema;FilterStatus=$inventory;ScanCoverage=$coverage
    }
}
