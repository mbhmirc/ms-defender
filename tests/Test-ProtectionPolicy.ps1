#Requires -Version 5.1
# Synthetic XML. This test never changes the current policy.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Confirm-Policy([bool]$Pass,[string]$Test) {
    if (-not $Pass) {throw "Protection policy failed for $Test"}
    $script:checks++
}
$root=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('policy-'+[guid]::NewGuid().ToString('N')))).FullName
$dir=[IO.Directory]::CreateDirectory((Join-Path $root 'input')).FullName
$name='MitigationPolicies-20260305-123446.xml'
$source=Join-Path $dir $name
$xml=@'
<?xml version="1.0" encoding="utf-8"?>
<MitigationPolicy>
    <SystemConfig><DEP Enable="true"/><ASLR ForceRelocateImages="false" RequireInfo="true"/></SystemConfig>
    <AppConfig Executable="TestApp.exe">
        <DEP Enable="false" OverrideDEP="true" />
        <SystemCalls DisableWin32kSystemCalls="true"/>
        <ASLR ForceRelocateImages="false"/>
    </AppConfig>
    <AppConfig Executable="D:\Tools\testapp.exe">
        <DEP Enable="true" />
        <Fonts DisableNonSystemFonts="true" AuditOnly="true"/>
    </AppConfig>
    <AppConfig Executable="Quote &amp; &lt;/script&gt;&lt;script&gt;bad()&lt;/script&gt;">
        <ASLR BottomUp="false" HighEntropy="true"/>
    </AppConfig>
</MitigationPolicy>
'@
[IO.File]::WriteAllText($source,$xml)
$hash=(Get-FileHash -LiteralPath $source).Hash
$saved=Import-MsDefenderPolicy -Path $source -Format ExploitProtection -OutputPath $root
$r=Get-Content -LiteralPath $saved.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
$policy=$r.Endpoint.MitigationPolicy
Confirm-Policy ($r.ReportMetadata.Kind -eq 'Diagnostics' -and $r.Endpoint.PolicyOnly -and $r.ReportMetadata.SourceSha256 -eq $hash) 'a stand-alone report with original file identity'
Confirm-Policy ($policy.Applications -eq 3 -and $policy.SystemSections -eq 1 -and $policy.Settings.Count -eq 12 -and $policy.Conflicts -eq 0) 'separate system and application attributes'
$flag=$policy.Settings | Where-Object { $_.Application -eq 'TestApp.exe' -and $_.Setting -eq 'Enable' }
Confirm-Policy ($flag.Value -is [bool] -and -not $flag.Value -and $flag.Mitigation -eq 'DEP' -and $flag.Scope -eq 'Application') 'explicit false is not absence'
Confirm-Policy ($flag.SourceFile -eq $name -and $flag.SourceHash -eq $hash -and $flag.Line -eq 5) 'full file provenance and line'
Confirm-Policy (@($policy.Settings | Where-Object Application -eq 'D:\Tools\testapp.exe').Count -eq 3) 'preserve full application context'
Confirm-Policy ($policy.Settings[0].Scope -eq 'System' -and -not $policy.Settings[0].Application) 'system and named applications do not collapse'
Confirm-Policy (-not [IO.File]::ReadAllText($saved.HtmlReport).Contains('</script><script>bad()')) 'safe embedded strings'
$live=& (Get-Module MSDefender) {
    param([string]$Root,[string]$Source)
    function Get-MpComputerStatus { @{RealTimeProtectionEnabled=$true} }
    function Get-MpPreference { @{} }
    function Get-DefenderEndpointEvidence { param($Status,$Preferences,[switch]$Detailed,$Limit) [pscustomobject]@{} }
    function Get-ProcessMitigation {
        [CmdletBinding()]param([string]$RegistryConfigFilePath)
        [IO.File]::Copy($Source,$RegistryConfigFilePath)
    }
    Export-MsDefenderDiagnostics -OutputPath $Root -IncludeMitigations
} $root $source
$snap=Get-Content -LiteralPath $live.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
Confirm-Policy ($snap.Endpoint.MitigationPolicy.SourceHash -eq $hash -and
    (Test-Path -LiteralPath (Join-Path $root $snap.Endpoint.MitigationPolicy.SourceFile))) 'explicit read-only export alongside diagnostics'
Copy-Item -LiteralPath $saved.HtmlReport -Destination (Join-Path $OutputRoot 'mitigation-policy.html') -Force
$cab=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
Confirm-Policy ($cab.MitigationPolicy.Settings.Count -eq 12 -and $cab.Manifest.Files[0].Parser -eq 'MitigationPolicy' -and $cab.Manifest.Files[0].ParserStatus -eq 'Parsed') 'CAB directory and direct policy use the same reader'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$bundle=Join-Path $root 'policy.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($dir,$bundle)
$package=Import-MsDefenderSupportBundle -Path $bundle -OutputPath $root
$fromZip=Get-Content -LiteralPath $package.JsonReport -Encoding UTF8 -Raw | ConvertFrom-Json
Confirm-Policy ($fromZip.CABIntelligence.MitigationPolicy.Settings.Count -eq 12 -and $fromZip.CABIntelligence.MitigationPolicy.SourceHash -eq $hash) 'packed policy agrees'
Copy-Item -LiteralPath $package.HtmlReport -Destination (Join-Path $OutputRoot 'mitigation-zip.html') -Force
$copy=Join-Path $dir 'MitigationPolicy.xml'
[IO.File]::WriteAllText($copy,$xml)
$same=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
Confirm-Policy ($same.MitigationPolicy.Settings.Count -eq 12 -and @($same.Manifest.Files | Where-Object ParserStatus -eq 'Additional snapshot').Count -eq 1) 'identical policy snapshots read once'
[IO.File]::WriteAllText($copy,$xml.Replace('OverrideDEP="true"','OverrideDEP="false"'))
$conflict=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
Confirm-Policy (-not $conflict.MitigationPolicy -and @($conflict.Manifest.Files | Where-Object ParserStatus -eq 'Conflict').Count -eq 2) 'multiple different snapshots withheld'
$alt=Import-MsDefenderPolicy -Path $copy -Format ExploitProtection -OutputPath $root
Export-MsDefenderDashboard -ReportPath $saved.JsonReport,$alt.JsonReport -OutputPath (Join-Path $OutputRoot 'mitigation-diff.html') -Force | Out-Null
$redacted=$false
try {Export-MsDefenderDashboard -ReportPath $saved.JsonReport -OutputPath (Join-Path $root 'denied.html') -Redact | Out-Null}
catch {$redacted=$_.Exception.Message -like '*no redacted performance view*'}
Confirm-Policy $redacted 'private application targets never in redacted HTML'
$duplicate='<MitigationPolicy><AppConfig Executable="A.exe"><DEP Enable="true" /></AppConfig><AppConfig Executable="a.exe"><DEP Enable="false"/></AppConfig></MitigationPolicy>'
[IO.File]::WriteAllText($copy,$duplicate)
$dup=Import-MsDefenderPolicy -Path $copy -Format ExploitProtection -OutputPath $root
$dupPolicy=(Get-Content -LiteralPath $dup.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json).Endpoint.MitigationPolicy
Confirm-Policy ($dupPolicy.Conflicts -eq 1 -and @($dupPolicy.Settings | Where-Object Status -eq 'Conflict').Count -eq 2) 'contradictions do not get resolved by order'
[IO.File]::WriteAllText($copy,'<MitigationPolicy><SystemConfig><DEP Enable="0" Options="private-argument" /></SystemConfig><Other><DEP Enable="true"/></Other></MitigationPolicy>')
$unknown=Import-MsDefenderPolicy -Path $copy -Format ExploitProtection -OutputPath $root
$body=[IO.File]::ReadAllText($unknown.JsonReport)
$partial=($body|ConvertFrom-Json).Endpoint.MitigationPolicy
Confirm-Policy ($partial.Unparsed -gt 0 -and $partial.Settings.Count -eq 1 -and -not $partial.Settings[0].Value -and $body -notmatch 'private-argument') 'unrecognised scopes and non-boolean values are counted, withheld and not reinterpreted'
foreach ($invalid in '<unrelated/>','<MitigationPolicy>','<MitigationPolicy><AppConfig><DEP Enable="true"/></AppConfig></MitigationPolicy>',
    '<!DOCTYPE policy [<!ENTITY x "x">]><MitigationPolicy><SystemConfig/></MitigationPolicy>',
    '<MitigationPolicy xmlns="urn:unrelated"><SystemConfig><DEP Enable="true"/></SystemConfig></MitigationPolicy>',
    ('<MitigationPolicy>'+('<wrapper>'*40)+('</wrapper>'*40)+'</MitigationPolicy>')) {
    [IO.File]::WriteAllText($copy,$invalid)
    $blocked=$false
    try {Import-MsDefenderPolicy -Path $copy -Format ExploitProtection -OutputPath $root | Out-Null}
    catch { $blocked=$true }
    Confirm-Policy $blocked 'malformed, incomplete, untrusted or oversized structure'
    [IO.File]::Open($copy,'Open','ReadWrite','None').Dispose()
}
$badDir=[IO.Directory]::CreateDirectory((Join-Path $root 'damaged')).FullName
[IO.File]::WriteAllText((Join-Path $badDir $name),'<MitigationPolicy>')
$badCab=Get-MsDefenderCabIntelligence -ExtractedDirectory $badDir
Confirm-Policy (-not $badCab.MitigationPolicy -and $badCab.Manifest.Files[0].ParserStatus -eq 'Failed' -and
    $badCab.Findings[0].FindingId -eq 'MitigationPolicy.ParseFailed') 'one unreadable policy does not prevent CAB analysis'
$book=Export-MsDefenderWorkbook -ReportPath $saved.JsonReport,$package.JsonReport -OutputPath (Join-Path $root 'policy.xlsx')
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try {$names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name)} finally {$reader.Dispose()}
    $sheet=[array]::IndexOf($names,'MitigationSettings')+1
    Confirm-Policy ($sheet -gt 0) 'mitigation sheet'
    $reader=[IO.StreamReader]::new($zip.GetEntry("xl/worksheets/sheet$sheet.xml").Open())
    try {$rows=([xml]$reader.ReadToEnd()).worksheet.sheetData.row} finally {$reader.Dispose()}
    Confirm-Policy ($rows.Count -eq 25 -and $rows[1].c.t -contains 'b') 'both evidence sources and typed flags in Excel'
} finally { $zip.Dispose() }
Write-Host "[PASS] $checks exploit protection, policy drift and source coverage checks."
