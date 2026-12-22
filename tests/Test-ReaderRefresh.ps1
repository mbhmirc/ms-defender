#Requires -Version 5.1
# A loaded C# type cannot be replaced. Each case needs its own process, so the
# parent only starts the same shell again. Synthetic types and copies only.
[CmdletBinding()]
param([ValidateSet('Import','Report','Diagnostics','Platform','Replay','Gzip','Once','Source')][string]$Case)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$Case) {
    $shell=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    foreach ($name in 'Import','Report','Diagnostics','Platform','Replay','Gzip','Once','Source') {
        & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -Case $name
        if ($LASTEXITCODE) {throw "Reader refresh failed for $name"}
    }
    return
}
$root=Split-Path -Parent $PSScriptRoot
$module=Join-Path $root 'MSDefender/MSDefender.psd1'
$checks=0
function Confirm-Refresh([bool]$Pass,[string]$Label) {
    if (!$Pass) {throw "Reader refresh failed for $Label"}
    $script:checks++
}
function Get-RefreshError([scriptblock]$Action) {
    try { $null=& $Action } catch { return $_.Exception.Message }
    return ''
}
$expected='*Restart PowerShell to load the updated readers*'
if ($Case -eq 'Import') {
    Add-Type -TypeDefinition 'namespace DefenderEvidence { public static class FileIoTrace {} }'
    $why=Get-RefreshError { Import-Module $module -Force }
    Confirm-Refresh ($why -like $expected) "older report readers at import: $why"
} elseif ($Case -eq 'Diagnostics') {
    Add-Type -TypeDefinition 'namespace DefenderEvidence { public static class SignatureHistory {} }'
    $why=Get-RefreshError { Import-Module $module -Force }
    Confirm-Refresh ($why -like $expected) "older diagnostic readers at import: $why"
} elseif ($Case -in 'Platform','Replay','Gzip') {
    $older=@{Platform='DefenderProvider SavedReader';Replay='DefenderReplay ScanBreakdown';Gzip='DefenderEvidence SingleGzipStream'}[$Case].Split(' ')
    Add-Type -TypeDefinition ('namespace '+$older[0]+' { public static class '+$older[1]+' {} }')
    $why=Get-RefreshError { Import-Module $module -Force }
    Confirm-Refresh ($why -like $expected) "older $Case reader at import: $why"
} elseif ($Case -eq 'Once') {
    # History and fleet views read many reports. Load the check only once.
    . (Join-Path $root 'defender-report-lib.ps1')
    . (Join-Path $root 'dashboard/Export-Dashboard.ps1')
    $text='{"ReportMetadata":{"ComputerName":"Synthetic"},"PerformanceImpactTable":[]}'
    $point=Set-PSBreakpoint -Command Test-DefenderReaderLoaded -Action {}
    $null=ConvertFrom-DefenderReportJson $text 'synthetic.json'
    $hits=$point.HitCount
    foreach ($n in 1..3) { $null=ConvertFrom-DefenderReportJson $text 'synthetic.json' }
    Confirm-Refresh ($hits -gt 0 -and $point.HitCount -eq $hits) "one check for several reports: $hits then $($point.HitCount)"
} elseif ($Case -eq 'Report') {
    # The standalone scripts load the exporter without the module.
    . (Join-Path $root 'defender-report-lib.ps1')
    . (Join-Path $root 'dashboard/Export-Dashboard.ps1')
    Add-Type -TypeDefinition 'namespace DefenderEvidence { public static class SignatureHistory {} }'
    $text='{"ReportMetadata":{"ComputerName":"Synthetic"},"PerformanceImpactTable":[],"SupportBundle":{"SensorIdentity":{}}}'
    $why=Get-RefreshError { ConvertFrom-DefenderReportJson $text 'synthetic.json' }
    Confirm-Refresh ($why -like $expected) "a report is not blamed for older readers: $why"
} else {
    $temp=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('readers-'+[guid]::NewGuid().ToString('N')))).FullName
    try {
        foreach ($file in [IO.Directory]::GetFiles((Join-Path $root 'analysis'))) {
            if ([IO.Path]::GetExtension($file) -in '.cs','.ps1') { [IO.File]::Copy($file,(Join-Path $temp ([IO.Path]::GetFileName($file)))) }
        }
        # A new module object stands in for Import-Module -Force.
        $load={ New-Module -ArgumentList $temp -ScriptBlock { param($Folder) . (Join-Path $Folder 'JsonReader.ps1'); . (Join-Path $Folder 'WindowsInterval.ps1') } }
        $start={ Initialize-DefenderJsonReader; Initialize-DefenderCounterReader WindowsInterval }
        $first=& $load
        & $first $start
        Confirm-Refresh ($null -ne ('DefenderEvidence.FileIoTrace' -as [type])) 'first compile'
        & $first $start
        & (& $load) $start
        Confirm-Refresh $true 'unchanged source is reused'
        foreach ($leaf in 'IoValidation.cs','WindowsInterval.cs') {
            $source=Join-Path $temp $leaf
            $text=[IO.File]::ReadAllText($source)
            $lf=$text.Replace("`r`n","`n")
            foreach ($same in $lf,$lf.Replace("`n","`r`n")) {
                [IO.File]::WriteAllText($source,$same)
                & (& $load) $start
                Confirm-Refresh $true 'line endings do not matter'
            }
            [IO.File]::WriteAllText($source,$text+"`n// newer`n")
            $why=Get-RefreshError { & (& $load) $start }
            Confirm-Refresh ($why -like $expected) "changed $leaf is reported: $why"
            [IO.File]::WriteAllText($source,$text)
        }
        & (& $load) $start
    } finally { [IO.Directory]::Delete($temp,$true) }
}
Write-Host "[PASS] $checks loaded reader checks for $Case."
