#Requires -Version 5.1
# Compare every embedded script, rule table and byte of the offline template.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$folder=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('assets-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Out)
    $assets=Join-Path $script:RepositoryRoot 'dashboard'
    $checks=0
    $main=[IO.File]::ReadAllText((Join-Path $assets 'dashboard.js'))
    $expected=$main
    foreach ($match in [regex]::Matches($main,'/\*@@([A-Z-]+)@@\*/')) {
        $leaf=$match.Groups[1].Value.ToLowerInvariant()+'.js'
        $expected=$expected.Replace($match.Value,[IO.File]::ReadAllText((Join-Path $assets $leaf)))
        $checks++
    }
    foreach ($rule in @(
        @('ANALYZER_FIELDS','AnalyzerFields','{}'),@('SENSOR_FIELDS','SensorFields','{}'),
        @('OPTION_RULES','AnalyzerOptions','{}'),
        @('FIREWALL_RULE_FIELDS','FirewallRules','[]'),@('BUILD_RULES','BuildPatterns','{}'),
        @('CONFIGURATION_RULES','Configuration','[]'),@('RECORD_RULES','EvidenceSets','[]')
    )) {
        $model=[IO.File]::ReadAllText((Join-Path $script:RepositoryRoot ('analysis/'+$rule[1]+'.json')))
        $expected=$expected.Replace(('/*@@'+$rule[0]+'@@*/'+$rule[2]),$model.Trim())
        $checks++
    }
    $expected=$expected.Replace(([string][char]13+[char]10),[string][char]10)
    if ($expected.Contains('/*@@') -or $checks -lt 40) { throw 'Unresolved or missing modules' }
    $code=Join-DefenderDashboardScript $main
    if (![string]::Equals($code,$expected,[StringComparison]::Ordinal)) {throw 'Generated script differs'}
    $checks++
    foreach ($variant in @(
        $main.Replace('/*@@BUILD@@*/',''),($main+'/*@@BUILD@@*/'),
        $main.Replace('/*@@BUILD@@*/','/*@@NOT-IN-PROJECT@@*/'),
        $main.Replace('/*@@BUILD@@*/','/*@@build@@*/')
    )) {
        $failed=$false
        try { $null=Join-DefenderDashboardScript $variant }
        catch { $failed=$_.Exception.Message -like '*dashboard component*' }
        if (!$failed) {throw 'Expected missing, duplicate or invalid module to be rejected'}
        $checks++
    }
    $hostile='@@DATA@@ @@FALLBACK@@ @@STYLE@@ @@APP@@ @@HASH@@ /*@@BUILD@@*/ $1 </script> & <quote>'
    $inputReport=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{ComputerName='Synthetic';GeneratedAt='2026-03-01 09:00:00 UTC'}
        PerformanceImpactTable=@(
            [pscustomobject]@{Category='Test';Item=$hostile;DurationMs=0;Count=2},
            @{Category='Other';Item='Missing fields';Count=0},
            [pscustomobject]@{Count=3}
        )
        Unlisted='Must stay outside HTML'
    }
    $dest=Join-Path $Out 'offline.html'
    $null=Write-DefenderDashboard -Reports @($inputReport) -OutputPath $dest
    $page=[IO.File]::ReadAllText($dest)
    $bytes=[Text.Encoding]::UTF8.GetBytes($code)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $hash=[Convert]::ToBase64String($sha.ComputeHash($bytes)) } finally {$sha.Dispose()}
    $plain=[regex]::Match($page,'<script>(.*?)</script>','Singleline').Groups[1].Value
    if ($plain -cne $expected -or !$page.Contains("script-src 'sha256-$hash'") -or $page.Contains('Must stay outside HTML')) {
        throw 'CSP or embedded code mismatch'
    }
    $text=[regex]::Match($page,'<script id="report-data" type="application/json">(.*?)</script>','Singleline').Groups[1].Value
    # A lazy match stops at the first end tag, so look for a nested one in the whole page.
    $endTags=[regex]::Matches([IO.File]::ReadAllText((Join-Path $assets 'index.html')),'(?i)</script').Count
    if ($endTags -lt 2 -or [regex]::Matches($page,'(?i)</script').Count -ne $endTags -or !$text.Contains('\u003c/script\u003e')) {throw 'Unescaped end tag in the embedded data'}
    $data=ConvertFrom-Json -InputObject $text
    if ($data.Reports[0].PerformanceImpactTable[0].Item -cne $hostile) {throw 'Nested template replacement'}
    if (!$page.Contains([Net.WebUtility]::HtmlEncode($hostile)) -or
        !$page.Contains('<td>Other</td><td>Missing fields</td><td></td><td>0</td>') -or
        !$page.Contains('<td></td><td></td><td></td><td>3</td>')) {throw 'Changed HTML fallback'}
    # The published preview must embed the current script, policy hash and style.
    $lf=[string][char]10
    $crlf=[string][char]13+$lf
    $demo=[IO.File]::ReadAllText((Join-Path $script:RepositoryRoot 'docs/demo.html')).Replace($crlf,$lf)
    $demoCode=[regex]::Match($demo,'<script>(.*?)</script>','Singleline').Groups[1].Value
    $demoStyle=[regex]::Match($demo,'<style>(.*?)</style>','Singleline').Groups[1].Value
    $css=[IO.File]::ReadAllText((Join-Path $assets 'dashboard.css')).Replace($crlf,$lf)
    if ($demoCode -cne $code -or !$demo.Contains("script-src 'sha256-$hash'") -or $demoStyle -cne $css) {
        throw 'docs/demo.html is out of date. Regenerate it from examples/New-SampleDashboard.ps1 output with Export-MsDefenderDashboard -Redact.'
    }
    Write-Host "[PASS] $($checks+5) script assembly, fallback and published preview checks."
} $folder
