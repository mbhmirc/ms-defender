#Requires -Version 5.1
<#
.SYNOPSIS
    Monitor Defender CPU in the Windows notification area and keep a local journal.
    One-off or scheduled recordings require launching this script elevated.
    Exit stops only jobs started by this instance. No service is installed.
#>
[CmdletBinding()]
param(
    [string]$HistoryDirectory=(Join-Path $env:LOCALAPPDATA 'DefenderPerformance'),
    [ValidateRange(1,300)][int]$IntervalSeconds=5,
    [ValidateRange(1,90)][int]$RetentionDays=7,
    [ValidateRange(1,100)][int]$AlertCpu=30,
    [ValidateRange(15,300)][int]$RecordingSeconds=60,
    [ValidateRange(0,10080)][int]$RecordEveryMinutes=0,
    [switch]$SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The notification area requires Windows.' }
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$admin=([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($RecordEveryMinutes -and -not $admin) { throw 'Scheduled recordings require an elevated session.' }
. (Join-Path $PSScriptRoot 'ElevationHelpers.ps1')
$folderWarning=if ($admin) { Get-ScriptFolderWarning -Path $PSScriptRoot }
if ($folderWarning) { Write-Warning $folderWarning }
$base=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HistoryDirectory)
# defender.ps1 refuses a report folder in the checkout, OneDrive or off the
# local disk. Find that out once here, not from a failed recording.
. (Join-Path $PSScriptRoot 'analysis\LocalOutput.ps1')
$captureBlock=$null
try { $null=Resolve-ValidationOutput -Path $base -Repository $PSScriptRoot } catch { $captureBlock=$_.Exception.Message }
if ($captureBlock) {
    $captureBlock="Recordings cannot be kept in the history folder. $captureBlock Restart with -HistoryDirectory set to a private local folder."
    if ($RecordEveryMinutes) { throw $captureBlock }
    Write-Warning "Record now is off. $captureBlock"
}
$page=Join-Path $base ('DefenderHistory\DefenderDashboard_Live_'+[Environment]::MachineName+'.html')
$menu=[Windows.Forms.ContextMenuStrip]::new()
$icon=[Windows.Forms.NotifyIcon]::new()
$timer=[Windows.Forms.Timer]::new()
$context=[Windows.Forms.ApplicationContext]::new()
$clock=[Diagnostics.Stopwatch]::StartNew()
$state=@{Collector=$null;Capture=$null;LastAlert=-300;LastRead=0;Next=$RecordEveryMinutes*60;Exit=$false;Latest=$null}
$module=Join-Path $PSScriptRoot 'MSDefender\MSDefender.psd1'
$scriptFile=Join-Path $PSScriptRoot 'defender.ps1'

function Show-MonitorMessage([string]$Text) {
    $icon.Text=$Text.Substring(0,[math]::Min(63,$Text.Length))
    if (-not $SelfTest) { $icon.ShowBalloonTip(5000,'Defender performance',$Text,[Windows.Forms.ToolTipIcon]::Info) }
}
function Start-MonitorCapture {
    if (-not $admin -or $captureBlock -or $state.Capture -or $state.Exit -or $SelfTest) { return }
    $state.Capture=Start-Job -ScriptBlock {
        param($ScriptFile,$Root,$Seconds)
        $ErrorActionPreference='Stop'
        $directory=Join-Path $Root ('Capture_'+[guid]::NewGuid().ToString('N'))
        & $ScriptFile -RecordingSeconds $Seconds -ReportPath $directory -NoOpenReport *> $null
        if ($LASTEXITCODE) { throw 'Audit failed.' }
        $file=Get-ChildItem -LiteralPath $directory -Filter 'DefenderPerf_*.html' -File | Select-Object -First 1
        if (-not $file) { throw 'No report.' }
        $file.FullName
    } -ArgumentList $scriptFile,$base,$RecordingSeconds
    $record.Enabled=$false
    $record.Text='Recording in progress'
}
function Update-MonitorReading($Sample) {
    $state.LastRead=$clock.Elapsed.TotalSeconds
    $cpu=$Sample.DefenderCpu
    $icon.Text=if ($null -eq $cpu) { 'Defender CPU unavailable' } else { "Defender CPU $cpu% of host" }
    if ($cpu -ge $AlertCpu -and $state.LastRead -ge $state.LastAlert+300) {
        $state.LastAlert=$state.LastRead
        Show-MonitorMessage "Defender CPU reached $cpu% of host capacity."
    }
}
try {
    $icon.Icon=[Drawing.SystemIcons]::Information
    $icon.Text='Starting Defender monitor'
    $icon.ContextMenuStrip=$menu
    $open=$menu.Items.Add('Open live dashboard')
    $record=$menu.Items.Add('Record now')
    $last=$menu.Items.Add('Open latest recording')
    $quit=$menu.Items.Add('Exit')
    $last.Enabled=$false
    $open.Enabled=$false
    $record.Enabled=$admin -and -not $captureBlock
    if (-not $admin) { $record.Text='Recording requires elevation' }
    elseif ($captureBlock) { $record.Text='Recording needs a private local folder' }
    $open.add_Click({ if (Test-Path -LiteralPath $page) { Open-ReportFile -Path $page -Administrator $admin } })
    $record.add_Click({ Start-MonitorCapture })
    $last.add_Click({ if ($state.Latest) { Open-ReportFile -Path $state.Latest -Administrator $admin } })
    $quit.add_Click({
        $state.Exit=$true
        if ($state.Capture) { Show-MonitorMessage 'Exiting when the active recording finishes.' }
        else { $context.ExitThread() }
    })
    $timer.Interval=1000
    $timer.add_Tick({
        if ($state.Exit -and -not $state.Capture) { $context.ExitThread();return }
        if ($state.Collector) {
            $readings=@(Receive-Job -Job $state.Collector -ErrorAction SilentlyContinue -WarningAction SilentlyContinue)
            if ($readings.Count) { Update-MonitorReading $readings[-1] }
            $open.Enabled=Test-Path -LiteralPath $page
            if ($state.Collector.State -notin 'NotStarted','Running') {
                Show-MonitorMessage 'Collector stopped. Check storage and performance counters.'
                $state.Exit=$true
            } elseif ($clock.Elapsed.TotalSeconds-$state.LastRead -gt [math]::Max(30,3*$IntervalSeconds)) {
                $icon.Text='Defender monitor - readings stale'
            }
        }
        if ($state.Capture -and $state.Capture.State -notin 'NotStarted','Running') {
            $report=@(Receive-Job -Job $state.Capture -ErrorAction SilentlyContinue)
            Remove-Job -Job $state.Capture -Force
            $state.Capture=$null
            $record.Enabled=$admin
            $record.Text='Record now'
            $state.Next=$clock.Elapsed.TotalSeconds+60*$RecordEveryMinutes
            if ($report.Count -and (Test-Path -LiteralPath $report[-1] -PathType Leaf)) {
                $state.Latest=$report[-1]
                $last.Enabled=$true
                Show-MonitorMessage 'Recording complete. Choose Open latest recording.'
            } else { Show-MonitorMessage 'Recording failed. Check the local audit log.' }
        }
        if ($RecordEveryMinutes -and $clock.Elapsed.TotalSeconds -ge $state.Next) { Start-MonitorCapture }
    })
    if ($SelfTest) {
        Update-MonitorReading @{DefenderCpu=$null}
        if ($icon.Text -notmatch 'unavailable') { throw 'Missing reading displayed incorrectly.' }
        Update-MonitorReading @{DefenderCpu=8}
        if ($icon.Text -notmatch '8%' -or $menu.Items.Count -ne 4 -or $last.Enabled) { throw 'Tray test failed.' }
        $quit.PerformClick()
        if (-not $state.Exit -or $state.Capture -or $state.Collector) { throw 'Unexpected tray job.' }
        Write-Host '[PASS] Windows tray menu, sample and exit handling'
        return
    }
    $state.Collector=Start-Job -ScriptBlock {
        param($Module,$Folder,$Interval,$Days)
        $ErrorActionPreference='Stop'
        Import-Module $Module
        Watch-MsDefenderPerformance -HistoryDirectory $Folder -LiveDashboard -IntervalSeconds $Interval -RetentionDays $Days -WarningAction SilentlyContinue
    } -ArgumentList $module,$base,$IntervalSeconds,$RetentionDays
    $icon.Visible=$true
    if ($captureBlock) { Show-MonitorMessage "Record now is off. $captureBlock" }
    $timer.Start()
    [Windows.Forms.Application]::Run($context)
} finally {
    $timer.Stop()
    $icon.Visible=$false
    foreach ($job in $state.Collector,$state.Capture) {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
    $timer.Dispose();$icon.Dispose();$menu.Dispose();$context.Dispose()
}
