#Requires -Version 5.1
# Disposable Windows smoke test. Never log the CAB, policy values or identifiers.
[CmdletBinding()]
param([string]$OutputRoot=$env:TEMP)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'MSDefender/MSDefender.psd1') -Force
$started=(Get-Date).AddSeconds(-1)
$cmd=Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
& $cmd -GetFiles *> $null
if ($LASTEXITCODE) { throw 'Support package collection failed.' }
$cab=Get-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support\MpSupportFiles.cab')
if ($cab.LastWriteTime -lt $started) { throw 'No fresh cabinet.' }
$owned=New-Item -ItemType Directory -Path (Join-Path $OutputRoot ('cab-schema-'+[guid]::NewGuid().ToString('N')))
try {
    $stage='import'
    $result=Import-MsDefenderSupportBundle -Path $cab.FullName -OutputPath $owned.FullName -WarningAction SilentlyContinue
    $stage='load'
    $data=Get-Content -LiteralPath $result.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    $c=$data.CABIntelligence
    $s=$data.SupportBundle
    Write-Host "Files=$($s.Files.Count) warnings=$($s.ParseWarnings) settings=$($c.Settings.Count) unknown=$($c.SettingsSummary.Unsupported) sources=$($c.SettingsSummary.Sources.Count)"
    Write-Host "Evidence=$($c.ExclusionEvidence.Count) changes=$($c.PolicySummary.ChangeEvents) change-fields=$($c.ChangeHistory.Count) MPLogs=$($c.MPLogHighlights.FileCount) estimates=$($c.MPLogHighlights.ImpactRecordCount)"
    $stage='independent extraction'
    $expand=Join-Path ([Environment]::SystemDirectory) expand.exe
    & $expand $cab.FullName '-F:MPSupportEffectiveConfig.json' $owned.FullName *> $null
    if ($LASTEXITCODE) { throw 'Missing effective settings file.' }
    $source=Get-Content -LiteralPath (Join-Path $owned.FullName 'MPSupportEffectiveConfig.json') -Raw | ConvertFrom-Json
    $stage='projection'
    $lists=@($source.settings | Where-Object { $_.mdmName -in 'ExcludedPaths','ExcludedExtensions','ExcludedProcesses' })
    foreach ($item in $lists) {
        $types=@(foreach ($v in $item.val) {
            if ($v -is [string]) { 'text' } elseif ($v -is [pscustomobject]) {
                @($v.PSObject.Properties.Name | Where-Object { $_ -match '^(key|value|name|data|val|type|source|origin|org|configuredBy|settingName|path|tr)$' }) -join '+'
            } else { 'other' }
        })
        $summary=@($types | Group-Object | ForEach-Object { $_.Name+'='+$_.Count })
        Write-Host "List $($item.mdmName) element types $($summary -join ', ')"
    }
    if ($source.settings.Count -ne $c.Settings.Count -or $s.ParseWarnings -or -not $c.Settings.Count) { throw 'Incomplete projection' }
    foreach ($key in 'DisableLocalAdminMerge','DisableRealtimeMonitoring','PUAProtection','DisableAutoExclusions') {
        $ref=$source.settings | Where-Object settingName -eq $key | Select-Object -First 1
        $row=$c.Settings | Where-Object Setting -eq $key | Select-Object -First 1
        if (-not $ref -or -not $row -or $row.Source -ne $ref.configuredBy -or $row.Value -ne $ref.val) { throw 'Value or source mismatch.' }
    }
    if (-not (Test-Path -LiteralPath $result.HtmlReport) -or $data.ReportMetadata.SourceSha256 -ne (Get-FileHash $cab.FullName).Hash) { throw 'Invalid evidence output.' }
    Write-Host '[PASS] Fresh CAB, settings count, four value and source pairs, original digest and offline report.'
} catch {
    $line=$_.InvocationInfo.ScriptLineNumber
    $type=$_.Exception.GetType().Name
    throw "Support smoke test failed in $stage at line $line ($type). Raw data kept local."
} finally { Remove-Item -LiteralPath $owned.FullName -Recurse -Force }
