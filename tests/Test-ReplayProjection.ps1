#Requires -Version 5.1
# Compile only project sources and read synthetic replies. No native command,
# recording, Windows certificate lookup or Defender preference query is run.
[CmdletBinding()]
param([ValidateSet('Summary','Full','Provider')][string]$First)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT' -or [IntPtr]::Size -ne 8) {
    Write-Host '[SKIP] Windows platform reader starts in a 64-bit Windows shell.'
    return
}
if (!$First) {
    # A GUI or custom host is not a console shell, so take the shell from PSHOME.
    $shell=Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') {'pwsh.exe'} else {'powershell.exe'})
    if (![IO.File]::Exists($shell)) {throw "No console shell at $shell"}
    foreach ($order in 'Summary','Full','Provider') {
        $global:LASTEXITCODE=-1
        $lines=@(& $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -First $order)
        $lines | Write-Host
        if ($LASTEXITCODE) {throw "Replay reader load order failed for $order"}
        if (@($lines -match "^\[PASS\] [1-9]\d* summary reader checks starting with $order\.$").Count -ne 1) {
            throw "Replay reader load order did not finish for $order"
        }
    }
    return
}
. (Join-Path $PSScriptRoot '../analysis/ScanBreakdown.ps1')
. (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
$checks=0
function Confirm-Reader([bool]$Pass,[string]$Label) {
    if (!$Pass) {throw "Replay reader failed $Label in $First order."}
    $script:checks++
}
Confirm-Reader (!('DefenderProvider.SavedReader' -as [type]) -and !('DefenderEvidence.ScanBreakdown' -as [type]) -and
    !('DefenderReplay.ScanBreakdown' -as [type])) 'isolated fresh process'
if ($First -eq 'Full') { Initialize-DefenderJsonReader }
if ($First -eq 'Provider') { Initialize-ScanPlatformReader }
Initialize-ScanPlatformReader -Summary
$provider='DefenderProvider.SavedReader' -as [type]
$short='DefenderReplay.ScanBreakdown' -as [type]
$full='DefenderEvidence.ScanBreakdown' -as [type]
Confirm-Reader ($null -ne $provider) 'provider assembly'
if ($First -eq 'Full') {
    Confirm-Reader ($null -eq $short -and $null -ne $full) 'reuse full projection'
    $projection=$full
} else {
    Confirm-Reader ($null -ne $short -and $null -eq $full) 'defer other readers'
    Confirm-Reader (($short.Assembly -eq $provider.Assembly) -eq ($First -eq 'Summary')) 'share first compile when possible'
    $projection=$short
}
$empty='{Overview:{StartTime:133828416000000001,EndTime:133828416000100001,RealTimeScans:0,OnDemandScans:0,FileScans:0,ProcessScans:0,SkipScanCount:0,PerfHints:[]},TopScans:[],TopFiles:[],TopProcesses:[],TopExtensions:[],TopPaths:[]}'
$sample='{Overview:{StartTime:133828416000000001,EndTime:133828416000100001,RealTimeScans:0,OnDemandScans:0,FileScans:1,ProcessScans:0,SkipScanCount:0,PerfHints:[]},TopScans:[{Path:"demo.txt",ScanType:"FileScan",Reason:"Open",SkipReason:"None",ThreadId:1,StartTime:133828416000000102,EndTime:133828416000003103,Duration:3001,Extra:[]}],TopFiles:[],TopProcesses:[],TopExtensions:[],TopPaths:[]}'
$before=@(foreach ($doc in $empty,$sample) {
    $value=$projection::ReadReplaySummary($doc,2,3,20,0,0)
    ConvertTo-Json -InputObject $value -Depth 20 -Compress
})
Confirm-Reader ($value.ScanProfile.Measured -eq 1 -and $value.TopScans[0].Duration -eq 3001) 'exact ticks'
Initialize-DefenderJsonReader
Initialize-ScanPlatformReader -Summary
Initialize-ScanPlatformReader
Confirm-Reader (('DefenderProvider.SavedReader' -as [type]) -eq $provider -and
    ('DefenderEvidence.SensorDocument' -as [type]) -ne $null) 'load other analyses in the same process'
if ($First -ne 'Full') {
    Confirm-Reader (('DefenderReplay.ScanBreakdown' -as [type]) -eq $short) 'same summary projection'
}
$i=0
foreach ($doc in $empty,$sample) {
    $after=[DefenderEvidence.ScanBreakdown]::ReadReplaySummary($doc,2,3,20,0,0)
    Confirm-Reader ((ConvertTo-Json -InputObject $after -Depth 20 -Compress) -ceq $before[$i++]) 'full report parity'
}
foreach ($invalid in $sample.Replace('Duration:3001,', 'Duration:3000,'),$empty.Replace('Overview:','Overview:{},Overview:'),
        ($empty+'{}'),$empty.Replace('TopFiles:[]','TopFiles:{}')) {
    foreach ($reader in $projection,[DefenderEvidence.ScanBreakdown]) {
        $blocked=$false
        try { $null=$reader::ReadReplaySummary($invalid,2,3,20,0,0) } catch { $blocked=$true }
        Confirm-Reader $blocked 'reject inconsistent or malformed replies'
    }
}
Write-Host "[PASS] $checks summary reader checks starting with $First."
