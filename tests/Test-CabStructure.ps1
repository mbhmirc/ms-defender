#Requires -Version 5.1
<#
.SYNOPSIS
    Compare a fresh Defender support CAB import with an independent extraction.
.DESCRIPTION
    Runs MpCmdRun.exe -GetFiles, which replaces an existing MpSupportFiles.cab.
    Copy a CAB you need to keep first. Requires -ReplaceSupportCab and an
    elevated session. Changes no Defender settings and removes its own copy.
    Never log the CAB, policy values or identifiers.
.EXAMPLE
    .\tests\Test-CabStructure.ps1 -ReplaceSupportCab
#>
[CmdletBinding()]
param([string]$OutputRoot=$env:TEMP,[switch]$ReplaceSupportCab)
if (-not $ReplaceSupportCab) { throw 'This live check replaces the existing MpSupportFiles.cab. Copy a CAB you need to keep, then pass -ReplaceSupportCab.' }
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'validation/LocalOutput.ps1')
$OutputRoot=Resolve-ValidationOutput $OutputRoot $root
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
    $statuses=@($s.Files | Group-Object Status | ForEach-Object { $_.Name+'='+$_.Count })
    Write-Host "Coverage $($statuses -join ', ')"
    $families=@($s.Files | Group-Object Parser | ForEach-Object { $_.Name+'='+$_.Count })
    Write-Host "Readers $($families -join ', ')"
    $known='ACPIInfo|cbs|CopyAcceleratorDllInjection|diagerr|diagwrn|DusRegistry|FsutilUsnJournalInfo|MitigationPolicies|MPAiRuntimeProtection_ManagedAgentsSupport|mrt|PrinterInfo|ReAgent|SecurityHealthAppx|SecurityHealthRegistry|setupact|setuperr|SnapshotInfo|SystemInfo|WdatpInfo|wfpstate|WindowsProxyInfo|WSCRegistry|application|system'
    $limited=@($s.Files | Where-Object { $_.Status -notin 'Analysed','CAB parser' } | ForEach-Object {
        if ([IO.Path]::GetFileName($_.File) -match "^($known)\.(xml|txt|log|evtx)$") { $Matches[1] }
    } | Sort-Object -Unique)
    Write-Host "Limited standard types $($limited -join ', ')"
    $fail=@($s.Files | Where-Object Status -eq 'Unreadable or malformed' | Group-Object Signals | ForEach-Object { $_.Name+'='+$_.Count })
    Write-Host "Reader limits $($fail -join ', ')"
    $stage='independent extraction'
    $expand=Join-Path ([Environment]::SystemDirectory) expand.exe
    $independent=Join-Path $owned.FullName 'reference'
    [void][IO.Directory]::CreateDirectory($independent)
    & $expand $cab.FullName '-F:*' $independent *> $null
    if ($LASTEXITCODE) { throw 'Independent extraction failed.' }
    $stage='effective settings file'
    $spec=Get-ChildItem -LiteralPath $independent -File -Recurse -Filter MPSupportEffectiveConfig.json | Select-Object -First 1
    if (-not $spec) { throw 'Missing effective settings file.' }
    $source=Get-Content -LiteralPath $spec.FullName -Raw | ConvertFrom-Json
    $stage='projection'
    if ($s.Files.Count -ne @(Get-ChildItem -LiteralPath $independent -File -Recurse).Count) { throw 'Incomplete archive inventory.' }
    $types=@(foreach ($row in $s.Files) {
        if ($row.Status -notin 'Inventory only','Unreadable or malformed','Line count only') { continue }
        $ext=[IO.Path]::GetExtension($row.File)
        if ($ext -notmatch '^\.[a-z0-9]{1,10}$') { $ext='other' }
        $category='unknown'
        $f=Join-Path $independent $row.File
        if ($row.Bytes -gt 0 -and (Test-Path -LiteralPath $f -PathType Leaf)) {
            $reader=[IO.File]::OpenRead($f)
            try {
                $block=[byte[]]::new(512)
                $n=$reader.Read($block,0,512)
                $raw=[Text.Encoding]::ASCII.GetString($block,0,$n)
                $category=if ($raw -match '^(MSCF|PK|MZ|ElfFile|MDMP|PML_)') { 'binary' }
                    elseif ($raw.Replace("`0",'') -match '^[?\s]*<') { 'XML' }
                    elseif ($raw.Replace("`0",'') -match '^[?\s]*[\[{]') { 'structured' }
                    elseif ($raw.Replace("`0",'') -notmatch '[\x01-\x08\x0e-\x1f]') { 'text-like' }
                    else { 'other' }
            } finally { $reader.Dispose() }
        }
        "$($row.Status) $ext $category"
    })
    $groups=@($types | Group-Object | ForEach-Object { $_.Name+'='+$_.Count })
    Write-Host "Format categories $($groups -join ', ')"
    $events=Get-ChildItem -LiteralPath $independent -File -Recurse -Filter MPOperationalEvents.txt | Select-Object -First 1
    if ($events) {
        $raw=([IO.File]::ReadAllText($events.FullName)).Replace("`0",'')
        $stats=[ordered]@{
            Id='(?im)\bEvent\s*ID\s*:\s*5007\b';Date='(?im)^\s*\d{1,4}[-/]\d{1,2}[-/]\d{1,4}[ T].{0,100}\b5007\b'
            OnOwn='(?im)^\s*5007\s*$';Field='(?im)^\s*(Old|New) Value:'
        }
        foreach ($k in @($stats.Keys)) { $stats[$k]=[regex]::Matches($raw,$stats[$k]).Count }
        Write-Host ('Event schema '+($stats | ConvertTo-Json -Compress))
    }
    $rawLog=Get-ChildItem -LiteralPath $independent -File -Recurse -Filter 'MPLog-*.log' | Select-Object -First 1
    if ($rawLog) {
        $str=([IO.File]::ReadAllText($rawLog.FullName)).Replace("`0",'')
        $stats=[ordered]@{
            Images='(?i)ProcessImageName'; Impacts='(?i)Estimated\s*Impact'; Header='(?im)^\s*ProcessImageName\s*[:=]'
            Timestamped='(?im)^\d{4}-\d\d-\d\dT[0-9:.]+Z?\s+ProcessImageName'; ImpactColon='(?i)Estimated\s*Impact\s*:'
            ImageBracket='(?i)ProcessImageName\s*\['; ImpactBracket='(?i)Estimated\s*Impact\s*\['
            ImpactEq='(?i)Estimated\s*Impact\s*='; ImageColon='(?i)ProcessImageName\s*:'
            Protection='(?i)\bReal(time|-time) protection\b'
        }
        foreach ($k in @($stats.Keys)) { $stats[$k]=[regex]::Matches($str,$stats[$k]).Count }
        Write-Host ('Log schema '+($stats | ConvertTo-Json -Compress))
    }
    $lists=@($source.settings | Where-Object { $_.mdmName -in 'ExcludedPaths','ExcludedExtensions','ExcludedProcesses' })
    foreach ($item in $lists) {
        $types=@(foreach ($v in $item.val) {
            if ($v -is [string]) {
                if ($v -match '^[A-Za-z]:\\') { 'WindowsPath' }
                elseif ($v -match '^\s*[\[\{]') { 'Structured' }
                else { 'text' }
            } elseif ($v -is [pscustomobject]) {
                @($v.PSObject.Properties.Name | Where-Object { $_ -match '^(key|value|name|data|val|type|source|origin|org|configuredBy|settingName|path|tr)$' }) -join '+'
            } else { 'other' }
        })
        $summary=@($types | Group-Object | ForEach-Object { $_.Name+'='+$_.Count })
        Write-Host "List $($item.mdmName) element types $($summary -join ', ')"
    }
    if ($source.settings.Count -ne $c.Settings.Count -or $s.ParseWarnings -or -not $c.Settings.Count) { throw 'Incomplete projection' }
    foreach ($key in 'DisableLocalAdminMerge','DisableRealtimeMonitoring','PUAProtection','DisableAutoExclusions') {
        $stage=$key
        $ref=$source.settings | Where-Object settingName -eq $key | Select-Object -First 1
        $row=$c.Settings | Where-Object Setting -eq $key | Select-Object -First 1
        if (-not $ref -or -not $row -or $row.Source -ne $ref.configuredBy -or $row.Value -ne $ref.val) { throw 'Value or source mismatch.' }
    }
    $stage='full setting check'
    $pairs=0
    for ($i=0;$i -lt $source.settings.Count;$i++) {
        $raw=$source.settings[$i]
        $outRow=$c.Settings[$i]
        if ($raw.configuredBy -and $raw.configuredBy -ne $outRow.Source) { throw 'Source mismatch.' }
        if ($raw.val -is [int] -or $raw.val -is [long] -or $raw.val -is [bool]) {
            if ($null -eq $outRow.Value -or ([string]$raw.val) -ne ([string]$outRow.Value)) { throw 'Scalar value mismatch.' }
            $pairs++
        }
    }
    Write-Host "Verified source labels=$($source.settings.Count), scalar values=$pairs"
    $stage='digest'
    if (-not (Test-Path -LiteralPath $result.HtmlReport) -or $data.ReportMetadata.SourceSha256 -ne (Get-FileHash $cab.FullName).Hash) { throw 'Invalid evidence output.' }
    Write-Host '[PASS] Fresh CAB, settings count, four value and source pairs, original digest and offline report.'
} catch {
    $line=$_.InvocationInfo.ScriptLineNumber
    $type=$_.Exception.GetType().Name
    throw "Support smoke test failed in $stage at line $line ($type). Raw data kept local."
} finally { Remove-Item -LiteralPath $owned.FullName -Recurse -Force }
