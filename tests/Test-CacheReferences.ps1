#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('cache-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Cache([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Cache review failed for $Name"}
    $checks.Add($Name)
}
function Write-Sample([string]$Name,[string]$Body) {
    $target=Join-Path $src $Name
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
    [IO.File]::WriteAllText($target,$Body,[Text.UTF8Encoding]::new($false))
}
Write-Sample 'first/networkProtectionSettings' 'networkProtectionSettings_11.0-123'
Write-Sample 'first/networkProtectionSettings_11.0-123' '{"geoidMap":[{"key":"private-country","value":"private-id"}],"samplingBuckets":[{"key":"a","value":1},{"key":"b","value":0}],"processSamplingBuckets":[{"key":"a","value":1},{"key":"b","value":0.2},{"key":"c","value":0}],"unknown":"private-token"}'
Write-Sample 'first/networkProtectionSettings_old' '{"geoidMap":[{},{}]}'
Write-Sample 'first/customSettings' 'customSettings_105'
Write-Sample 'first/customSettings_105' '{"forceServiceDetermination":true,"inScopeProcessPatterns":["secret-value","secret-file"],"unknown":"private-token"}'
Write-Sample 'second/customSettings' 'customSettings_105'
Write-Sample 'second/customSettings_105' '{"forceServiceDetermination":false,"inScopeProcessPatterns":[]}'
Write-Sample 'first/customSupportedUris' '../second/customSupportedUris_5'
Write-Sample 'second/customSupportedUris_5' 'https://private.endpoint.invalid/'
Write-Sample 'first/customDncList' 'customDncList_2'
Write-Sample 'other/customDncList_2' 'private-endpoint'
Write-Sample 'first/supportedUris' 'supportedUris_3'
Write-Sample 'first/supportedUris_3' 'https://private.endpoint.invalid/'
Write-Sample 'first/topTraffic' 'topTraffic_2.exe'
Write-Sample 'first/topTraffic_2.exe' 'Never open this'
Write-Sample 'odd/customSettings' 'customSettings_1'
Write-Sample 'odd/customSettings_1' '{"forceServiceDetermination":"yes","inScopeProcessPatterns":"bad"}'
Write-Sample 'bad/networkProtectionSettings' 'networkProtectionSettings_2'
Write-Sample 'bad/networkProtectionSettings_2' '{broken'
Write-Sample 'data.db' ("SQLite format 3"+[char]0+'private-token')
Write-Sample ('b'*40) 'random text data'
Write-Sample 'notcustomSettings' 'customSettings_1'
$direct=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
Check-Cache ($null -ne $direct.PSObject.Properties['CacheReferences']) 'inspect known reference families'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package=Join-Path $dir 'test.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($src,$package)
$import=Import-MsDefenderSupportBundle -Path $package -OutputPath $dir
$saved=Get-Content -LiteralPath $import.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
foreach ($cab in $direct,$saved.CABIntelligence) {
    $links=$cab.CacheReferences
    Check-Cache ($links.Count -eq 9) 'one row per known reference'
    $map=$links|Where-Object Reference -eq 'first/networkProtectionSettings'
    Check-Cache ($map.Status -eq 'Structure read' -and $map.Variants -eq 2 -and $map.GeoMappings -eq 1 -and $map.SamplingBuckets -eq 2 -and $map.ProcessBuckets -eq 3) 'referenced snapshot only'
    $settings=$links|Where-Object Reference -eq 'first/customSettings'
    Check-Cache ($settings.ProcessPatterns -eq 2 -and $settings.ForceServiceDetermination -eq $true -and $settings.Target -eq 'first/customSettings_105') 'no cross-folder collision'
    Check-Cache ($settings.TargetHash -eq (Get-FileHash -LiteralPath (Join-Path $src $settings.Target)).Hash -and $settings.ReferenceHash -eq (Get-FileHash -LiteralPath (Join-Path $src $settings.Reference)).Hash) 'both source hashes'
    $other=$links|Where-Object Reference -eq 'second/customSettings'
    Check-Cache ($other.ProcessPatterns -eq 0 -and $other.ForceServiceDetermination -eq $false) 'zero and false do not mean missing'
    Check-Cache (($links|Where-Object Family -eq 'customSupportedUris').Status -eq 'Invalid reference') 'path traversal rejected'
    Check-Cache (($links|Where-Object Family -eq 'customDncList').Status -eq 'Missing member') 'other folders ignored'
    Check-Cache (($links|Where-Object Family -eq 'supportedUris').Status -eq 'Linked only') 'no traffic or URI extraction'
    Check-Cache (($links|Where-Object Family -eq 'topTraffic').Status -eq 'Unavailable') 'no executable opened'
    Check-Cache (@($links|Where-Object Status -eq 'Unreadable structure').Count -eq 2) 'invalid or unexpected structure'
    Check-Cache (($links|ConvertTo-Json -Depth 6) -notmatch 'secret-|private-|https?:|endpoint|broken') 'no snippets, URLs, names or pattern values'
    Check-Cache (($cab.Manifest.Files|Where-Object File -eq 'data.db').HeaderHint -eq 'SQLite') 'same signature path for both entry points'
    Check-Cache (($cab.Manifest.Files|Where-Object File -eq ('b'*40)).HeaderHint -eq 'Text-like prefix') 'inspect opaque names only by bounded prefix'
    Check-Cache (-not ($cab.Manifest.Files|Where-Object File -eq 'first/topTraffic_2.exe').HeaderHint) 'skip executable'
}
Check-Cache ([IO.File]::ReadAllText($import.HtmlReport) -notmatch 'secret-value|private-token|private\.endpoint|private-country') 'no cached payload in report'
Copy-Item -LiteralPath $import.HtmlReport -Destination (Join-Path $OutputRoot 'cache-index.html') -Force
Write-Host "[PASS] $($checks.Count) cache links, bounded metadata and private value checks."
