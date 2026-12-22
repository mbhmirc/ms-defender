#Requires -Version 5.1
# No Defender command or recording is invoked. The caller supplies one
# deterministic raw result, including a nested extension.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$entry=Join-Path $repo 'defender-replay.ps1'
$checks=0
function Confirm-ReplayCommand([bool]$Pass,[string]$Context) {
    if (!$Pass) {throw "Saved recording command failed for $Context"}
    $script:checks++
}
Confirm-ReplayCommand ([IO.File]::Exists($entry)) 'standalone command'
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('light-'+[guid]::NewGuid().ToString('N')))).FullName
$saved=[IO.Directory]::CreateDirectory((Join-Path $dir 'input [pair]')).FullName
$out=Join-Path $dir 'results'
foreach($n in 'a','b') { [IO.File]::WriteAllText((Join-Path $saved "$n.etl"),'Fixture '+$n) }
$first=Join-Path $saved 'a.etl'
[IO.File]::WriteAllText((Join-Path $saved 'a.etlx'),'PerfView index')
$seen=[Collections.Generic.List[string]]::new()
$providerCommands=[Collections.Generic.List[string]]::new()
function Get-MpPerformanceReport {
    [CmdletBinding()]
    param([string]$Path,[switch]$Raw,[bool]$Overview,$TopFiles,$TopProcesses,$TopExtensions,$TopPaths,
        $TopPathsDepth,$TopScans,$TopScansPerExtension,$MinDuration)
    if (!$Raw -or !$Overview -or !$Path.EndsWith('.etl') -or !$Path.StartsWith($saved) -or $TopPathsDepth -ne 1 -or
        $TopFiles -ne 2 -or $TopProcesses -ne 2 -or $TopExtensions -ne 2 -or $TopPaths -ne 2 -or
        $TopScans -ne 8 -or $TopScansPerExtension -ne 1 -or $MinDuration -ne '1ms') {throw 'Wrong replay arguments'}
    # Inspect the command surface at the point where a provider would run.
    foreach ($name in 'Get-DefenderNativeReport','Invoke-MsDefenderFleet','Initialize-ScanPlatformReader','Initialize-DefenderJsonReader') {
        if (Get-Command $name -ListImported -ErrorAction SilentlyContinue) { $providerCommands.Add($name) }
    }
    $seen.Add($Path)
    $clock=133828416000000001L
    $row=[pscustomobject]@{Path='D:\Temp\fixture.c';ProcessPath='D:\App\fixture.exe';ProcessId=7;
        Duration=12345;StartTime=$clock+3;ScanType='FileScan';SkipReason='Not skipped';Reason='File open'}
    [pscustomobject]@{
        TopScans=@($row)
        TopExtensions=@([pscustomobject]@{Extension='c';Count=1;TotalDuration=12345;Scans=@($row)})
        Overview=[pscustomobject]@{StartTime=$clock;EndTime=$clock+300000;RealTimeScans=0;OnDemandScans=0;
            FileScans=1;ProcessScans=0;SkipScanCount=0}
    }
}
$opts=@{OutputPath=$out;TopN=2;Nested=1;ScanLimit=8;MinDurationMs=1;RecordingSeconds=20;SourceHost='Local test'}
# Earlier tests in the same session import the full module. Remove it so the
# isolation checks always run. The module is imported again further down.
Get-Module -Name MSDefender -All | Remove-Module -Force
Confirm-ReplayCommand (!(Get-Module -Name MSDefender) -and
    !(Get-Command -Name Get-DefenderNativeReport -ListImported -ErrorAction SilentlyContinue)) 'start without the full module'
$single=& $entry -Path $first @opts
Confirm-ReplayCommand ($seen.Count -eq 1 -and $seen[0] -ceq $first -and [IO.File]::Exists($single.HtmlReport)) 'one trace'
Confirm-ReplayCommand ($providerCommands.Count -eq 1 -and $providerCommands[0] -eq 'Get-DefenderNativeReport') 'standalone loads only the requested reader'
Confirm-ReplayCommand (!(Get-Module -Name MSDefender)) 'no implicit full module import'
Confirm-ReplayCommand (!(Get-Command -Name Get-DefenderNativeReport -ListImported -ErrorAction SilentlyContinue)) 'no leaked functions'
$view=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($single.JsonReport))
Confirm-ReplayCommand ($view.ReportMetadata.PrivateOutput -and $view.ReportMetadata.TopN -eq 2 -and
    $view.ReportMetadata.RecordDuration -eq 20 -and $view.ReportMetadata.ComputerName -ceq 'Local test') 'scope and private marker'
Confirm-ReplayCommand ($view.ScanProfile.Rows[0].DurationMs -eq 1.2345 -and $view.ScanProfile.StartRemainderTicks -eq 1 -and
    $view.ScanProfile.Rows[0].OffsetMs -eq 0.0003 -and $view.ScanProfile.Coverage -ceq 'Partial' -and
    $view.SourceInfo.Sha256 -ceq (Get-FileHash -LiteralPath $first).Hash) 'clock and digest'
$batch=@(& $entry -Path $saved @opts)
Confirm-ReplayCommand ($seen.Count -eq 3 -and $batch.Count -eq 3 -and [IO.File]::Exists($batch[2].FullName)) 'directory replay and combined view'
foreach($export in $batch[0..1]) {
    $reopened=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($export.JsonReport))
    Confirm-ReplayCommand ($reopened.ReportMetadata.PrivateOutput -and $reopened.PerformanceImpactTable.Count -eq 2) 'batch retains scope'
}
$invalid=$false
try {& $entry -Path $first -OutputPath $out -TopN 2 -ScanLimit 1|Out-Null} catch {$invalid=$_.Exception.Message -like '*ScanLimit*'}
Confirm-ReplayCommand ($invalid -and $seen.Count -eq 3) 'scope before querying'
Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force
$common=(Get-Command Import-MsDefenderRecording).Parameters
$cli=(Get-Command $entry).Parameters
foreach ($key in 'Path','OutputPath','SourceHost','TopN','RecordingSeconds','MinDurationMs','ScanLimit','Nested','PlatformReader') {
    Confirm-ReplayCommand ($common[$key].ParameterType -eq $cli[$key].ParameterType) "same option $key"
}
$shared=& $entry -Path $first @opts
Confirm-ReplayCommand ($seen.Count -eq 4 -and [IO.File]::Exists($shared.JsonReport)) 'standalone with full module loaded'
if ($env:OS -eq 'Windows_NT') {
    $prior=$env:OneDrive
    try {
        $blocked=Join-Path $dir 'mock-sync'
        $env:OneDrive=$blocked
        foreach($unsafe in $blocked,$repo) {
            $refused=$false
            try {& $entry -Path $first -OutputPath $unsafe|Out-Null} catch {$refused=$_.Exception.Message -like '*blocked*'}
            Confirm-ReplayCommand ($refused -and $seen.Count -eq 4) 'refuse unsafe destination before querying'
        }
        foreach ($blocked in $env:OneDrive,(Join-Path $PSScriptRoot ('results/blocked-'+[guid]::NewGuid().ToString('N')))) {
            foreach($op in 'dashboard','book','fleet','local','compare','masked','maskedbook','maskedfleet') {
                $refused=$false
                try {
                    switch ($op) {
                        dashboard {Export-MsDefenderDashboard -ReportPath $single.JsonReport -OutputPath (Join-Path $blocked 'test.html')|Out-Null}
                        book {Export-MsDefenderWorkbook -ReportPath $single.JsonReport -OutputPath (Join-Path $blocked 'test.xlsx')|Out-Null}
                        fleet {Invoke-MsDefenderFleet -ReportPath $single.JsonReport -OutputPath $blocked|Out-Null}
                        compare {& (Join-Path $repo 'defender-compare.ps1') -BaselineReport $single.JsonReport -CurrentReport $shared.JsonReport -OutputPath $blocked -NoOpenReport|Out-Null}
                        masked {Export-MsDefenderDashboard -ReportPath $single.JsonReport -OutputPath (Join-Path $blocked 'masked.html') -Redact|Out-Null}
                        maskedbook {Export-MsDefenderWorkbook -ReportPath $single.JsonReport -OutputPath (Join-Path $blocked 'masked.xlsx') -Redact|Out-Null}
                        maskedfleet {Invoke-MsDefenderFleet -ReportPath $single.JsonReport -OutputPath $blocked -Redact|Out-Null}
                        local {Import-MsDefenderRecording -Path $first -OutputPath $blocked -LocalOnly|Out-Null}
                    }
                } catch {$refused=$_.Exception.Message -like '*blocked*'}
                Confirm-ReplayCommand ($refused -and ![IO.Directory]::Exists($blocked)) "preserve privacy on $op"
            }
        }
        $env:OneDrive=$saved
        $refused=$false
        try {& $entry -Path $first @opts|Out-Null} catch {$refused=$_.Exception.Message -like '*blocked*'}
        Confirm-ReplayCommand ($refused -and $seen.Count -eq 4) 'refuse synced inputs'
    } finally { $env:OneDrive=$prior }
}
Write-Host "[PASS] $checks standalone replay checks."
