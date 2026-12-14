function ConvertFrom-DefenderTrace {
    param($Raw,[string]$SourceHost,[int]$Seconds,[int]$TopN,[int]$MinDurationMs,[string]$Name,[int]$ScanLimit=0)
    $allScans=@(Get-Prop $Raw 'TopScans' | Where-Object { $null -ne $_ })
    $profile=Get-DefenderScanProfile -Scans $allScans -Overview (Get-Prop $Raw Overview) -Limit $ScanLimit -MinDurationMs $MinDurationMs
    # Keep ranked tables bounded regardless of the interval sample size.
    $ranked=@{}
    foreach ($k in 'TopFiles','TopProcesses','TopExtensions','TopPaths','TopScans') {
        $ranked[$k]=@(Get-Prop $Raw $k | Where-Object { $null -ne $_ } | Select-Object -First $TopN)
    }
    # Replays have no policy or recommendation output. Build the two
    # descriptive tables directly, using the same functions as a live audit.
    $contexts=@(Get-DefenderTopScanContexts -TopScans $ranked.TopScans -RawTicks)
    $hotspots=@(Get-DefenderExtensionHotspots -TopExtensions $ranked.TopExtensions -TopScanContexts $contexts -RawTicks)
    $rows=@(foreach ($category in 'File','Process','Extension','Scan','Path') {
        $key=switch ($category) { 'Process' {'TopProcesses'} 'Path' {'TopPaths'} default {"Top$($category)s"} }
        foreach ($entry in $ranked[$key]) {
            if ($null -eq $entry) { continue }
            $ms=Get-DurationMs $entry -RawTicks
            $item=Get-Prop $entry $category
            if ($category -eq 'Extension') { $item=Format-ExtensionDisplay $item }
            if (-not $item) { $item=Get-Prop $entry Path }
            if (-not $item) { $item=Get-Prop $entry ProcessPath }
            if (-not $item) { $item='Unknown' }
            $count=Get-Prop $entry Count
            [pscustomobject]@{Category=$category;Item=$item;DurationMs=$ms
                Count=if ($category -eq 'Scan') { 1 } else { $count }
                Impact=Get-ImpactLevel $ms}
        }
    })
    [pscustomobject]@{
        ReportMetadata=[pscustomobject]@{SchemaVersion=3;Kind='Replay';ComputerName=$SourceHost
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); RecordDuration=if ($Seconds) { $Seconds } else { $null }
            TopN=$TopN; MinDurationMs=$MinDurationMs; RawDurationUnit='ticks'; RecordingFile=$Name}
        TopScanContexts=$contexts; ExtensionHotspots=$hotspots
        ScanProfile=$profile
        PerformanceImpactTable=$rows; ExclusionSuggestions=@(); ExclusionDiscovery=@{Source='none'}
        SourceInfo=[pscustomobject]@{Name=$Name;Overview=Get-Prop $Raw 'Overview'}
    }
}

function Import-MsDefenderRecording {
    <#
    .SYNOPSIS
        Reanalyse existing ETL files or directories locally, without running a new trace.
        Supply a duration only if all selected recordings have that duration.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Path,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$SourceHost,
        [ValidateRange(0,86400)][int]$RecordingSeconds=0,
        [ValidateRange(1,1000)][int]$TopN=25,
        [ValidateRange(0,100000)][int]$ScanLimit=0,
        [ValidateRange(0,900000)][int]$MinDurationMs=0,
        [ValidateRange(1,100)][int]$Nested=3
    )
    $ErrorActionPreference='Stop'
    $files=@(foreach ($target in $Path) {
        $file=Get-Item -LiteralPath $target -ErrorAction Stop
        if ($file.PSIsContainer) { Get-ChildItem -LiteralPath $file.FullName -File -Filter '*.etl' }
        elseif ($file.Extension -eq '.etl') { $file }
        else { throw 'Expected an ETL file or folder.' }
    })
    if (-not $files.Count) { throw 'No ETL recordings found.' }
    if (-not $ScanLimit) { $ScanLimit=$TopN }
    if ($ScanLimit -lt $TopN) { throw 'ScanLimit must be at least TopN.' }
    $created=@(foreach ($file in $files) {
        $report=Read-DefenderRecording $file $SourceHost $RecordingSeconds $TopN $ScanLimit $MinDurationMs $Nested
        Save-DefenderReport $report $OutputPath 'DefenderPerf_Replay'
    })
    $created
    if ($created.Count -gt 1) { Export-MsDefenderDashboard -ReportPath $created.JsonReport }
}

function Read-DefenderRecording {
    param([IO.FileInfo]$File,[string]$SourceHost,[int]$RecordingSeconds,[int]$TopN,[int]$ScanLimit,[int]$MinDurationMs,[int]$Nested)
    $cmd=Get-Command Get-MpPerformanceReport -ErrorAction Stop
    $digest=(Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
    $params=@{
        Path=$file.FullName;TopFiles=$TopN;TopProcesses=$TopN;TopExtensions=$TopN;TopScans=$ScanLimit
        TopScansPerFile=$Nested;TopScansPerProcess=$Nested;TopScansPerExtension=$Nested
        MinDuration="$($MinDurationMs)ms";Raw=$true
    }
    foreach ($k in 'TopPaths','TopFilesPerPath','TopProcessesPerFile') {
        if ($cmd.Parameters.ContainsKey($k)) { $params[$k]=if ($k -eq 'TopPaths') { $TopN } else { $Nested } }
    }
    if ($cmd.Parameters.ContainsKey('Overview')) { $params.Overview=$true }
    $raw=Get-DefenderNativeReport $params
    $report=ConvertFrom-DefenderTrace $raw $SourceHost $RecordingSeconds $TopN $MinDurationMs $file.Name $ScanLimit
    $report.ReportMetadata | Add-Member NoteProperty DuplicateStartWarnings $raw.DuplicateStartWarnings
    $report.SourceInfo | Add-Member NoteProperty Format 'ETL'
    $report.SourceInfo | Add-Member NoteProperty Sha256 (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    if ($report.SourceInfo.Sha256 -ne $digest) { throw 'Recording changed during replay.' }
    $report
}

function Invoke-MsDefenderFleet {
    <#
    .SYNOPSIS
        Combine saved reports or collect audits concurrently through existing authenticated
        Windows PowerShell sessions with this project already installed. No session is created.
    #>
    [CmdletBinding(DefaultParameterSetName='Saved')]
    param(
        [Parameter(Mandatory,ParameterSetName='Saved')][string[]]$ReportPath,
        [Parameter(Mandatory,ParameterSetName='Remote')][System.Management.Automation.Runspaces.PSSession[]]$Session,
        [Parameter(Mandatory,ParameterSetName='Remote')][ValidatePattern('^[a-zA-Z]:\\')][string]$RemoteRoot,
        [Parameter(ParameterSetName='Remote')][ValidateRange(1,32)][int]$ThrottleLimit=4,
        [Parameter(ParameterSetName='Remote')][ValidateRange(10,900)][int]$RecordingSeconds=60,
        [Parameter(ParameterSetName='Remote')][ValidateRange(5,100)][int]$TopN=25,
        [Parameter(ParameterSetName='Remote')][switch]$IncludeDiagnostics,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$Redact
    )
    $ErrorActionPreference='Stop'
    $out=[IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
    $success=[Collections.Generic.List[object]]::new()
    $failures=[Collections.Generic.List[object]]::new()
    $sources=@()
    if ($PSCmdlet.ParameterSetName -eq 'Remote') {
        if (@($Session.ComputerName | Sort-Object -Unique).Count -ne $Session.Count) { throw 'Specify one session per server.' }
        $collect={
            param($Root,$Seconds,$Limit,$Detailed)
            $ErrorActionPreference='Stop'
            $stage='Preflight'
            try {
                $scriptFile=Join-Path $Root 'defender.ps1'
                if (-not (Test-Path -LiteralPath $scriptFile -PathType Leaf)) { throw 'Project missing' }
                if ((Get-Service WinDefend).Status -ne 'Running') { throw 'Antivirus unavailable' }
                $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:TEMP))
                if ($drive.AvailableFreeSpace -lt 1GB) { throw 'Insufficient space' }
                $stage='Capture'
                $folder=Join-Path $env:TEMP ('DefenderAudit_'+[guid]::NewGuid().ToString('N'))
                $LASTEXITCODE=0
                & $scriptFile -RecordingSeconds $Seconds -TopN $Limit -ReportPath $folder -IncludeDiagnostics:$Detailed -NoOpenReport *> $null
                if ($LASTEXITCODE) { throw 'Capture failed' }
                $stage='Read report'
                $file=Get-ChildItem -LiteralPath $folder -File -Filter 'DefenderPerf_*.json' | Select-Object -First 1
                [pscustomobject]@{Body=[IO.File]::ReadAllText($file.FullName);Stage='Complete'}
            } catch { [pscustomobject]@{Body=$null;Stage=$stage} }
        }
        $results=@(Invoke-Command -Session $Session -ThrottleLimit $ThrottleLimit -ScriptBlock $collect -ArgumentList $RemoteRoot,$RecordingSeconds,$TopN,([bool]$IncludeDiagnostics) -ErrorAction SilentlyContinue)
        foreach ($s in $Session) {
            $r=$results | Where-Object { $_.PSComputerName -eq $s.ComputerName } | Select-Object -First 1
            if (-not $r -or -not $r.Body) {
                $failures.Add([pscustomobject]@{Server=$s.ComputerName;Stage=if ($r) { $r.Stage } else { 'Connection' }})
            } else {
                try {
                    $data=ConvertFrom-Json -InputObject $r.Body -ErrorAction Stop
                    if (-not $data.ReportMetadata.ComputerName -or $data.PerformanceImpactTable -isnot [array]) { throw 'Invalid report' }
                    $success.Add($data)
                } catch { $failures.Add([pscustomobject]@{Server=$s.ComputerName;Stage='Invalid response'}) }
            }
        }
    } else {
        foreach ($path in $ReportPath) {
            try { $success.Add((Read-DefenderReport $path)) }
            catch { $failures.Add([pscustomobject]@{Server=[IO.Path]::GetFileName($path);Stage='Invalid or missing report'}) }
        }
    }
    $name='DefenderDashboard_Fleet_'+[guid]::NewGuid().ToString('N')
    $aliases=@{}
    $index=0
    $reports=@(foreach ($report in $success) {
        $index++
        if ($Redact) { ConvertTo-RedactedReport $report $aliases $index } else { $report }
    })
    $failed=@(foreach ($errorRow in $failures) {
        if ($Redact) { [pscustomobject]@{Server=Get-ReportAlias $aliases 'Host' $errorRow.Server;Stage=$errorRow.Stage} } else { $errorRow }
    })
    $manifest=Join-Path $out.FullName "$name.json"
    [ordered]@{Received=$reports.Count;Failed=$failed} | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $manifest -Encoding utf8 -NoClobber
    if (-not $reports.Count) { throw "No reports received. Review $manifest" }
    $reports[0] | Add-Member NoteProperty FleetErrors $failed -Force
    $page=Write-DefenderDashboard -Reports $reports -OutputPath (Join-Path $out.FullName "$name.html")
    [pscustomobject]@{HtmlReport=$page.FullName;Manifest=$manifest;Received=$reports.Count;Failed=$failed.Count}
}
