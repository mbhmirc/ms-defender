function ConvertFrom-DefenderTrace {
    param($Raw,[string]$SourceHost,[int]$Seconds,[int]$TopN,[int]$MinDurationMs,[string]$Name,[int]$ScanLimit=0,$PreparedProfile)
    $allScans=@(foreach ($entry in (Get-Prop $Raw TopScans)) { if ($null -ne $entry) { $entry } })
    $overview=Get-Prop $Raw Overview
    $profile=$PreparedProfile
    if (!$profile) { $profile=Get-DefenderScanProfile -Scans $allScans -Overview $overview -Limit $ScanLimit -MinDurationMs $MinDurationMs }
    # Keep ranked tables bounded regardless of the interval sample size.
    $ranked=@{}
    foreach ($k in 'TopFiles','TopProcesses','TopExtensions','TopPaths','TopScans') {
        $members=if ($k -eq 'TopScans') { $allScans } else { Get-Prop $Raw $k }
        $used=0
        $ranked[$k]=@(foreach ($entry in $members) {
            if ($null -eq $entry) { continue }
            $entry
            if (++$used -ge $TopN) { break }
        })
    }
    # Replays have no policy or recommendation output. Build the two
    # descriptive tables directly, using the same functions as a live audit.
    $contexts=@(Get-DefenderTopScanContexts -TopScans $ranked.TopScans -RawTicks)
    $hotspots=@(Get-DefenderExtensionHotspots -TopExtensions $ranked.TopExtensions -TopScanContexts $contexts -RawTicks)
    $rows=@(Get-DefenderImpactTable $ranked)
    [pscustomobject]@{
        ReportMetadata=[pscustomobject]@{SchemaVersion=3;Kind='Replay';ComputerName=$SourceHost
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture); RecordDuration=if ($Seconds) { $Seconds } else { $null }
            TopN=$TopN; MinDurationMs=$MinDurationMs; RawDurationUnit='ticks'; RecordingFile=$Name}
        TopScanContexts=$contexts; ExtensionHotspots=$hotspots
        ScanProfile=$profile
        PerformanceImpactTable=$rows; ExclusionSuggestions=@(); ExclusionDiscovery=@{Source='none'}
        SourceInfo=[pscustomobject]@{Name=$Name;Overview=$overview}
    }
}

function Import-MsDefenderRecording {
    <#
    .SYNOPSIS
        Reanalyse existing ETL files or directories locally, without running a new trace.
        Supply a duration only if all selected recordings have that duration.
    .PARAMETER LocalOnly
        Require local recordings and a private report folder outside this
        checkout. The standalone command and PlatformReader enable it.
    .PARAMETER PlatformReader
        Read one summary directly through the active signed Microsoft platform
        on 64-bit Windows. Use a private local destination. The initial call
        compiles the readers. The standard path uses Get-MpPerformanceReport.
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
        [ValidateRange(1,100)][int]$Nested=3,
        [switch]$PlatformReader,
        [switch]$LocalOnly
    )
    $ErrorActionPreference='Stop'
    $private=$LocalOnly -or $PlatformReader
    if ($private) { $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot }
    $files=@(foreach ($target in $Path) {
        if ($private) { $target=Resolve-LocalEvidencePath -Path $target -InputEntry }
        $file=Get-Item -LiteralPath $target -ErrorAction Stop
        if ($file.PSIsContainer) {
            # Win32 wildcard filtering can also return long extensions such as .etlx.
            Get-ChildItem -LiteralPath $file.FullName -File -Filter '*.etl' | Where-Object { $_.Extension -eq '.etl' }
        }
        elseif ($file.Extension -eq '.etl') { $file }
        else { throw 'Expected an ETL file or folder.' }
    })
    if (-not $files.Count) { throw 'No ETL recordings found.' }
    if ($private) {
        # Directory entries can themselves be redirected. Check the entire
        # input set before starting a reader or creating the first report.
        foreach ($file in $files) { $null=Resolve-LocalEvidencePath -Path $file.FullName -InputFile }
    }
    if (-not $ScanLimit) { $ScanLimit=$TopN }
    if ($ScanLimit -lt $TopN) { throw 'ScanLimit must be at least TopN.' }
    $created=@(foreach ($file in $files) {
        if ($PlatformReader) {
            $report=Read-DefenderPlatformRecording $file $SourceHost $RecordingSeconds $TopN $ScanLimit $MinDurationMs $Nested
        } else {
            $report=Read-DefenderRecording $file $SourceHost $RecordingSeconds $TopN $ScanLimit $MinDurationMs $Nested
            if ($private) { $report.ReportMetadata | Add-Member NoteProperty PrivateOutput $true }
        }
        Save-DefenderReport $report $OutputPath 'DefenderPerf_Replay' -Compact:$PlatformReader -PrivateOutput:$private
    })
    $created
    if ($created.Count -gt 1) { Export-MsDefenderDashboard -ReportPath $created.JsonReport }
}

function Read-PlatformReplaySummary($Stream,$TopN,$Nested,$ScanLimit,$MinDurationMs) {
    Initialize-ScanPlatformReader -Summary
    [DefenderProvider.SavedReader]::ReadSummary($Stream,$TopN,$Nested,$ScanLimit,$MinDurationMs)
}

function Read-DefenderPlatformRecording {
    param([IO.FileInfo]$File,[string]$SourceHost,[int]$RecordingSeconds,[int]$TopN,[int]$ScanLimit,[int]$MinDurationMs,[int]$Nested)
    $local=Resolve-LocalEvidencePath -Path $File.FullName -InputFile
    $stream=[IO.File]::Open($local,'Open','Read','Read')
    try {
        if (!$stream.Length -or $stream.Length -gt 2GB) {throw 'Expected a nonempty platform recording up to 2 GiB.'}
        $digest=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        $stream.Position=0
        try {
            $data=Read-PlatformReplaySummary $stream $TopN $Nested $ScanLimit $MinDurationMs
            if ($data.Documents.Length -ne 1 -or $data.Warnings.Length -ne 1 -or $data.Hash -cnotmatch '\A[A-F0-9]{64}\z' -or
                $data.Version -cnotmatch '\A[0-9]{1,5}(\.[0-9]{1,5}){3}\z') {throw 'Unexpected platform reader.'}
            $projection='DefenderEvidence.ScanBreakdown' -as [type]
            if (!$projection) { $projection='DefenderReplay.ScanBreakdown' -as [type] }
            if (!$projection) {
                Initialize-DefenderJsonReader
                $projection=[DefenderEvidence.ScanBreakdown]
            }
            $raw=$projection::ReadReplaySummary($data.Documents[0],$TopN,$Nested,$ScanLimit,$MinDurationMs,$data.Warnings[0])
        } catch {throw 'Platform replay failed. Check the signed Windows reader, trace, size and query limits.'}
        $stream.Position=0
        if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -cne $digest) {throw 'Recording changed during replay.'}
    } finally { $stream.Dispose() }
    if ($data.Warnings[0]) {Write-Warning 'The platform reported duplicate starts. Coverage may be incomplete.'}
    $report=ConvertFrom-DefenderTrace $raw $SourceHost $RecordingSeconds $TopN $MinDurationMs $File.Name $ScanLimit -PreparedProfile $raw.ScanProfile
    $report.ReportMetadata | Add-Member NoteProperty DuplicateStartWarnings $data.Warnings[0]
    $report.SourceInfo=[pscustomobject]@{
        Name=$File.Name;Overview=$raw.Overview;Format='ETL';Sha256=$digest
        Reader='Platform';ReaderVersion=$data.Version;ReaderSha256=$data.Hash
    }
    $report
}

function Read-DefenderRecording {
    param([IO.FileInfo]$File,[string]$SourceHost,[int]$RecordingSeconds,[int]$TopN,[int]$ScanLimit,[int]$MinDurationMs,[int]$Nested)
    $cmd=Get-Command Get-MpPerformanceReport -ErrorAction Stop
    $digest=(Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
    $params=@{
        Path=$file.FullName;TopFiles=$TopN;TopProcesses=$TopN;TopExtensions=$TopN;TopScans=$ScanLimit
        # Only extension attribution uses nested scans. Avoid expanding
        # per-process, per-file and per-folder tables that replay discards.
        TopScansPerExtension=$Nested
        MinDuration="$($MinDurationMs)ms";Raw=$true
    }
    if ($cmd.Parameters.ContainsKey('TopPaths')) {
        $params.TopPaths=$TopN
        if ($cmd.Parameters.ContainsKey('TopPathsDepth')) { $params.TopPathsDepth=1 }
    }
    if ($cmd.Parameters.ContainsKey('Overview')) { $params.Overview=$true }
    $raw=Get-DefenderNativeReport $params
    $report=ConvertFrom-DefenderTrace $raw $SourceHost $RecordingSeconds $TopN $MinDurationMs $file.Name $ScanLimit
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $digest) { throw 'Recording changed during replay.' }
    $report.ReportMetadata.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('DuplicateStartWarnings',$raw.DuplicateStartWarnings))
    $report.SourceInfo.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Format','ETL'))
    $report.SourceInfo.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Sha256',$digest))
    $report
}
