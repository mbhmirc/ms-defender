. (Join-Path $PSScriptRoot 'Replay.ps1')

. (Join-Path $PSScriptRoot 'FleetResources.ps1')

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
        [Parameter(ParameterSetName='Remote')][switch]$IncludeProcesses,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$Redact,
        [switch]$IncludeWorkbook,
        [switch]$Compact,
        [ValidateRange(0.1,100)][double]$ShareWarningPct=15
    )
    $ErrorActionPreference='Stop'
    $privateEvidence=$PSCmdlet.ParameterSetName -eq 'Remote'
    if ($privateEvidence) { $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath }
    $success=[Collections.Generic.List[object]]::new()
    $failures=[Collections.Generic.List[object]]::new()
    if ($PSCmdlet.ParameterSetName -eq 'Remote') {
        if (@($Session.ComputerName | Sort-Object -Unique).Count -ne $Session.Count) { throw 'Specify one session per server.' }
        $collect={
            param($Root,$Seconds,$Limit,$Detailed,$Families)
            $ErrorActionPreference='Stop'
            $stage='Preflight'
            $folder=$null;$trace=$null;$temp=$null;$earlier=@()
            $reply=[pscustomobject]@{Body=$null;Stage=$null;Removed=$true}
            try {
                $scriptFile=Join-Path $Root 'defender.ps1'
                if (-not (Test-Path -LiteralPath $scriptFile -PathType Leaf)) { throw 'Project missing' }
                if ((Get-Service WinDefend).Status -ne 'Running') { throw 'Antivirus unavailable' }
                $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:TEMP))
                if ($drive.AvailableFreeSpace -lt 1GB) { throw 'Insufficient space' }
                $stage='Capture'
                # defender.ps1 refuses 8.3 names such as ADMINI~1. Use the long form of TEMP.
                $temp=(Get-Item -LiteralPath $env:TEMP).FullName
                $folder=Join-Path $temp ('DefenderAudit_'+[guid]::NewGuid().ToString('N'))
                $earlier=@([IO.Directory]::GetFiles($temp,'DefenderPerf_*.etl'))
                $LASTEXITCODE=0
                $options=@{}
                if ($Families) { $options.IncludeProcesses=$true }
                & $scriptFile @options -RecordingSeconds $Seconds -TopN $Limit -ReportPath $folder -IncludeDiagnostics:$Detailed -NoOpenReport *> $null
                if ($LASTEXITCODE) { throw 'Capture failed' }
                $stage='Read report'
                $file=Get-ChildItem -LiteralPath $folder -File -Filter 'DefenderPerf_*.json' | Select-Object -First 1
                $reply.Body=[IO.File]::ReadAllText($file.FullName)
                $stage='Complete'
                # The recording is in TEMP, beside the folder. Remove it only
                # when the report names a recording directly under TEMP.
                try {
                    $trace=[string](ConvertFrom-Json $reply.Body).ReportMetadata.RecordingFile
                    $parent=[IO.Path]::GetDirectoryName($trace)
                    if ([IO.Path]::GetFileName($trace) -notmatch '\ADefenderPerf_[0-9_]+\.etl\z' -or
                        $parent -notin $temp.TrimEnd('\'),$env:TEMP.TrimEnd('\')) { $trace=$null }
                } catch { $trace=$null }
            } catch { $reply.Body=$null }
            finally {
                # The report, transcript and recording hold private paths. Leave
                # none of them on the server, including after a failed capture.
                foreach ($item in $folder,$trace) {
                    if (-not $item -or -not (Test-Path -LiteralPath $item)) { continue }
                    try { Remove-Item -LiteralPath $item -Recurse -Force -ErrorAction Stop }
                    catch { $reply.Removed=$false }
                }
                # No report names the recording of a failed capture. Leave it
                # for the operator, but say that it is there.
                if ($folder) {
                    try { if (@([IO.Directory]::GetFiles($temp,'DefenderPerf_*.etl') | Where-Object { $_ -notin $earlier }).Count) { $reply.Removed=$false } }
                    catch { $reply.Removed=$false }
                }
            }
            $reply.Stage=$stage
            $reply
        }
        $results=@(Invoke-Command -Session $Session -ThrottleLimit $ThrottleLimit -ScriptBlock $collect -ArgumentList $RemoteRoot,$RecordingSeconds,$TopN,([bool]$IncludeDiagnostics),([bool]$IncludeProcesses) -ErrorAction SilentlyContinue)
        foreach ($s in $Session) {
            $r=$results | Where-Object { $_.PSComputerName -eq $s.ComputerName } | Select-Object -First 1
            if ($r -and (Get-Prop $r Removed) -eq $false) {
                Write-Warning "Private files remain on $($s.ComputerName). Remove DefenderAudit_* and DefenderPerf_*.etl from the TEMP folder of the session account."
            }
            if (-not $r -or -not $r.Body) {
                $failures.Add([pscustomobject]@{Server=$s.ComputerName;Stage=if (-not $r) { 'Connection' } elseif ($r.Stage -is [string] -and $r.Stage -cin @('Preflight','Capture','Read report')) { $r.Stage } else { 'Invalid response' }})
            } else {
                try {
                    $data=ConvertFrom-DefenderReportJson $r.Body 'Worker report'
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
    # A failure entry can include the original name even if the corresponding
    # input could not be opened. Check the manifest before creating any files.
    $privateEvidence=$privateEvidence -or $failures.Count -gt 0 -or (Test-PrivateEvidenceOutput $success.ToArray() -IgnoreExclusionLists:$Redact)
    $outsideCheckout=Test-CheckoutRestrictedEvidence $success.ToArray()
    if ($outsideCheckout) { $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot }
    elseif ($privateEvidence) { $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath }
    $out=[IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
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
    $profile=$null
    if ($reports.Count) {
        $profile=Get-DefenderFleetProfile $success.ToArray() $ShareWarningPct
        if ($Redact) { Protect-DefenderFleetProfile $profile $reports }
    }
    if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $manifest -OutsideCheckout:$outsideCheckout }
    [ordered]@{Received=$reports.Count;Failed=$failed;Profile=$profile} | ConvertTo-Json -Depth 10 -Compress |
        Out-File -LiteralPath $manifest -Encoding utf8 -NoClobber
    if (-not $reports.Count) { throw "No reports received. Review $manifest" }
    $reports[0] | Add-Member NoteProperty FleetErrors $failed -Force
    $book=$null
    if ($IncludeWorkbook) {
        $book=Write-DefenderWorkbookData -Reports $reports -Dest (Join-Path $out.FullName "$name.xlsx") -Redact:$Redact -Profile $profile -Failed $failed -PrivateOutput:$privateEvidence -OutsideCheckout:$outsideCheckout
    }
    if ($Compact) {
        # Only the in-memory copies are trimmed. Individual input files
        # and the per-process rankings in the manifest stay intact.
        foreach ($report in $reports) {
            foreach ($sample in (Get-Prop $report ResourceSamples)) {
                if ($null -ne $sample) { $sample.PSObject.Properties.Remove('Processes') }
            }
        }
    }
    $page=Write-DefenderDashboard -Reports $reports -OutputPath (Join-Path $out.FullName "$name.html") -FleetProfile $profile -PrivateOutput:$privateEvidence -OutsideCheckout:$outsideCheckout
    [pscustomobject]@{
        HtmlReport=$page.FullName;Manifest=$manifest;Received=$reports.Count;Failed=$failed.Count
        Measured=$profile.Measured;Eligible=$profile.Eligible;Review=$profile.Review;Workbook=if ($book) { $book.FullName } else { $null }
    }
}
