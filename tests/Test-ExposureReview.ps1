#Requires -Version 5.1
# Only synthetic inventories. No network, asset query, or tenant access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Check-Exposure([bool]$Pass,[string]$Test) {
    if (-not $Pass) {throw "Exposure review failed for $Test"}
    $script:checks++
}
function Reject-Exposure([scriptblock]$Action,[string]$Token) {
    $rejected=$false
    try { & $Action | Out-Null } catch { $rejected=$_.Exception.Message -like "*$Token*" }
    Check-Exposure $rejected "reject $Token"
}
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('exposure-'+[guid]::NewGuid().ToString('N')))).FullName
function Save-Snapshot([string]$Name,[string]$Body) {
    $path=Join-Path $dir $Name
    if ($Name.EndsWith('.gz')) {
        $stream=[IO.Compression.GZipStream]::new([IO.File]::Create($path),[IO.Compression.CompressionMode]::Compress)
        $writer=[IO.StreamWriter]::new($stream)
        try { $writer.Write($Body) } finally { $writer.Dispose() }
    } else { [IO.File]::WriteAllText($path,$Body) }
    $path
}
$old=Save-Snapshot 'earlier.csv.gz' @'
DeviceId,DeviceName,CveId,SoftwareVendor,SoftwareName,SoftwareVersion,Severity,RecommendedSecurityUpdate
a,Old Name,CVE-2025-0001,Example,Editor,1.0,High,Suite update
a,Old Name,CVE-2025-0002,Example,Editor,1.0,High,Suite update
b,Away,CVE-2025-0003,Example,Viewer,1.0,Critical,Update viewer
,Same label,CVE-2025-0004,Example,Viewer,1.0,Low,Update viewer
'@
$today=Save-Snapshot 'latest.jsonl.gz' @'
{"DeviceId":"A","deviceName":"Renamed","cveId":"CVE-2025-0001","SoftwareVendor":"example","SoftwareName":"editor","SoftwareVersion":"2.0","VulnerabilitySeverityLevel":"Critical","CvssScore":"9.1","RecommendedSecurityUpdate":"Suite update","RecommendedSecurityUpdateId":"4201","SecurityUpdateAvailable":true,"DiskPaths":["private-file"],"RbacGroupName":"private-group"}
{"DeviceId":"a","deviceName":"Renamed","cveId":"cve-2025-0001","SoftwareVendor":"Example","SoftwareName":"Editor","SoftwareVersion":"2.0","Severity":"Low","RecommendedSecurityUpdate":"Suite update"}
{"DeviceId":"a","DeviceName":"Renamed","CveId":"CVE-2025-0001","SoftwareVendor":"Example","SoftwareName":"Editor","SoftwareVersion":"3.0","Severity":"High","RecommendedSecurityUpdate":"Suite update","RecommendedSecurityUpdateId":"4201"}
{"DeviceId":"a","DeviceName":"Renamed","CveId":"CVE-2025-0005","SoftwareVendor":"Example","SoftwareName":"Viewer","SoftwareVersion":"1.0","Severity":"Low","RecommendedSecurityUpdate":"Suite update","RecommendedSecurityUpdateId":"4201"}
{"DeviceId":"c","DeviceName":"New","CveId":"CVE-2025-0001","SoftwareVendor":"Example","SoftwareName":"Editor","SoftwareVersion":"3.0","Severity":"Critical","RecommendedSecurityUpdate":"Suite update","RecommendedSecurityUpdateId":"4201"}
'@
$more=Save-Snapshot 'more.json' @'
{"value":[{"DeviceId":"Same label","DeviceName":"By identifier","CveId":"CVE-2025-0004","SoftwareVendor":"Example","SoftwareName":"Viewer","SoftwareVersion":"1.0","Severity":"Other","CvssScore":41,"RecommendedSecurityUpdate":"Suite update","RecommendedSecurityUpdateId":"9900"},{"DeviceId":"c","DeviceName":"New","CveId":"CVE-2025-0006","SoftwareName":"Add-in","SecurityUpdateAvailable":false}]}
'@
$kev=Save-Snapshot 'catalog.json' @'
{"catalogVersion":"2026.01.02","dateReleased":"2026-01-02T12:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2025-0001","dateAdded":"2025-10-19","requiredAction":"untrusted-comment","shortDescription":"hide-this"}]}
'@
$epss=Save-Snapshot 'scores.csv.gz' @'
#model_version:v2025.03.14,score_date:2026-01-02T00:00:00+0000
cve,epss,percentile
CVE-2025-0001,0.12,0.97
CVE-2025-0004,0,0
CVE-2025-0005,0.01,3e-05
CVE-2025-0009,0.32,0.68
'@
$first=Import-MsDefenderExposure -Path $old -OutputPath $dir -AsOf '2026-01-01T10:00:00Z'
$prior=(Get-Content -LiteralPath $first.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json).Exposure
Check-Exposure ($prior.Records.Count -eq 4 -and $prior.Summary.NameOnlyDevices -eq 1) 'name-only device marked'
Check-Exposure ($null -eq $prior.Records[0].Kev -and $null -eq $prior.Records[0].Epss -and $null -eq $prior.Comparison) 'missing enrichment stays unknown'
$p=@{Path=@($today,$more);OutputPath=$dir;BaselineReport=$first.JsonReport;AsOf='2026-01-02T11:00:00Z';KevPath=$kev;EpssPath=$epss}
$latest=Import-MsDefenderExposure @p
$body=[IO.File]::ReadAllText($latest.JsonReport)
$data=($body | ConvertFrom-Json).Exposure
Check-Exposure ($data.Files -eq 2 -and $data.Records.Count -eq 6 -and $data.Duplicates -eq 1 -and $data.ConflictingDuplicates -eq 1) 'multiple input formats, duplicate disagreement'
Check-Exposure ($data.Records[0].Score -eq 9.1 -and $data.Records[0].Severity -eq 'Critical' -and $data.Records[0].Available -eq $true -and $data.Records[-1].Available -eq $false) 'first reported facts, including boolean false'
Check-Exposure ($data.Records[4].Severity -eq 'Unknown' -and $data.Records[5].Severity -eq 'Unknown' -and $null -eq $data.Records[4].Score) 'invalid CVSS not coerced'
Check-Exposure ($data.Inputs.Count -eq 5 -and $data.Inputs[0].Sha256 -eq (Get-FileHash -LiteralPath $today).Hash -and $data.Inputs.Sha256 -contains (Get-FileHash -LiteralPath $first.JsonReport).Hash) 'provenance covers both shards, baseline and optional files'
Check-Exposure ($body -notmatch 'untrusted-comment|hide-this|private-group|private-file|catalog\.json|latest\.jsonl|CVE-2025-0009') 'no unrelated feed entries, comments, inventory paths or file names'
Check-Exposure ($data.Summary.Devices -eq 3 -and $data.Summary.Cves -eq 4 -and $data.Summary.CriticalDevices -eq 2) 'distinct devices, findings and severity'
Check-Exposure ($data.Summary.KevDevices -eq 2 -and $data.Summary.KevCves -eq 1 -and $data.Summary.ScoredCves -eq 3) 'unique advisory coverage'
Check-Exposure ($data.Records[0].Kev -eq $true -and $data.Records[0].KevAdded -eq '2025-10-19' -and $data.Records[0].Epss -eq 0.12 -and $data.Records[0].Percentile -eq 0.97) 'matched local reference values'
Check-Exposure ($data.Records[2].Percentile -eq 0.00003) 'daily score files can use scientific notation'
Check-Exposure ($data.Records[4].Kev -eq $false -and $data.Records[4].Epss -eq 0 -and $null -eq $data.Records[5].Epss) 'score zero, no score, catalog absence'
Check-Exposure ($data.Reference.KevVersion -eq '2026.01.02' -and $data.Reference.EpssDate -eq '2026-01-02' -and $data.Reference.EpssModel -eq 'v2025.03.14') 'reference dates and model'
$group=$data.Remediations | Where-Object UpdateId -eq '4201'
Check-Exposure ($data.Remediations.Count -eq 3 -and $group.Devices -eq 2 -and $group.Cves -eq 2 -and $group.CriticalDevices -eq 2 -and $group.KevDevices -eq 2 -and $group.MaxEpss -eq 0.12 -and $group.Records -eq 4) 'patch coverage by unique devices across versions and IDs'
Check-Exposure ($data.Summary.WithoutUpdate -eq 1) 'unassigned updates stay visible'
$cmp=$data.Comparison
Check-Exposure ($body -match '"Before"\s*:\s*"2026-01-01T10:00:00\.0000000Z"') 'UTC baseline instant survives JSON import'
Check-Exposure ($body -match '"KevReleased"\s*:\s*"2026-01-02T12:00:00\.0000000Z"') 'KEV timestamp stays UTC'
$offset=Save-Snapshot 'prior-offset.json' ([IO.File]::ReadAllText($first.JsonReport).Replace('2026-01-01T10:00:00.0000000Z','2026-01-01T11:30:00.1234567+01:30'))
$shifted=Import-MsDefenderExposure -Path $more -OutputPath $dir -BaselineReport $offset -AsOf '2026-01-01T10:00:00.1234568Z'
Check-Exposure ([IO.File]::ReadAllText($shifted.JsonReport) -match '"Before"\s*:\s*"2026-01-01T10:00:00\.1234567Z"') 'positive offset and subsecond order across host time zones'
Reject-Exposure {Import-MsDefenderExposure -Path $more -OutputPath $dir -BaselineReport $offset -AsOf '2026-01-01T10:00:00.1234567Z'} 'earlier'
$ambiguous=Save-Snapshot 'prior-local.json' ([IO.File]::ReadAllText($first.JsonReport).Replace('2026-01-01T10:00:00.0000000Z','2026-01-01T10:00:00'))
Reject-Exposure {Import-MsDefenderExposure -Path $more -OutputPath $dir -BaselineReport $ambiguous} 'earlier'
foreach ($invalidDate in '2026-02-29','2026-01-02T99:30:00Z','2026-01-02T20:10:33') {
    $notKev=Save-Snapshot 'invalid-date.json' ([IO.File]::ReadAllText($kev).Replace('2026-01-02T12:00:00Z',$invalidDate))
    Reject-Exposure { Import-MsDefenderExposure -Path $more -OutputPath $dir -KevPath $notKev } 'catalog'
}
$day=Save-Snapshot 'date-only.json' ([IO.File]::ReadAllText($kev).Replace('2026-01-02T12:00:00Z','2026-01-02'))
$daily=Import-MsDefenderExposure -Path $more -OutputPath $dir -KevPath $day
Check-Exposure ([IO.File]::ReadAllText($daily.JsonReport) -match '"KevReleased"\s*:\s*"2026-01-02"') 'a date-only release remains date-only'
Check-Exposure ($cmp.SharedDevices -eq 1 -and $cmp.NewDevices -eq 2 -and $cmp.MissingDevices -eq 2) 'name fallback never collides with real identifier'
Check-Exposure ($cmp.Changes.Count -eq 8 -and $cmp.Persistent -eq 1 -and $cmp.Added -eq 1 -and $cmp.NoLongerListed -eq 1 -and $cmp.OnMissingDevices -eq 2 -and $cmp.OnNewDevices -eq 3) 'added, retained, absent and coverage changes'
$change=$cmp.Changes | Where-Object State -eq 'Persistent'
Check-Exposure ($change.Device -eq 'Renamed' -and $change.VersionChanged -and $change.BeforeVersions -eq '1.0' -and $change.AfterVersions -eq '2.0, 3.0') 'version change and name change are still the same device and product'
Check-Exposure ($cmp.Changes.State -notcontains 'Fixed' -and $cmp.NoLongerListed -ne $cmp.OnMissingDevices) 'coverage loss is never a confirmed fix'
$book=Export-MsDefenderWorkbook -ReportPath $latest.JsonReport -OutputPath (Join-Path $dir 'changes.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    function Read-Part([string]$Name) {
        $reader=[IO.StreamReader]::new($archive.GetEntry($Name).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    $names=@((Read-Part 'xl/workbook.xml').workbook.sheets.sheet.name)
    $expected=@{Exposure=6;ExposureChanges=8;Remediations=3;ImportSources=5;ExposureSummary=1;References=1}
    foreach ($name in $expected.Keys) {
        $index=[array]::IndexOf($names,$name)+1
        Check-Exposure ($index -gt 0 -and (Read-Part "xl/worksheets/sheet$index.xml").worksheet.sheetData.row.Count -eq $expected[$name]+1) "workbook $name"
    }
} finally { $archive.Dispose() }
Copy-Item -LiteralPath $latest.HtmlReport -Destination (Join-Path $OutputRoot 'exposure-trend.html') -Force
Export-MsDefenderDashboard -ReportPath $first.JsonReport,$latest.JsonReport -OutputPath (Join-Path $OutputRoot 'exposure-history.html') -Force | Out-Null
$invalid=Save-Snapshot 'delta.ndjson' '{"DeviceId":"a","CveId":"CVE-2025-0002","EventTimestamp":"2026-01-02","Status":"Fixed"}'
Reject-Exposure {Import-MsDefenderExposure -Path $invalid -OutputPath $dir} 'delta'
$bad=Save-Snapshot 'bad.json' '{"catalogVersion":"9","dateReleased":"2026-01-02","count":1,"vulnerabilities":[]}'
Reject-Exposure {Import-MsDefenderExposure -Path $more -OutputPath $dir -KevPath $bad} 'catalog'
$bad=Save-Snapshot 'bad.csv' "cve,epss,percentile`nCVE-2025-0004,1.1,0.3"
Reject-Exposure {Import-MsDefenderExposure -Path $more -OutputPath $dir -EpssPath $bad} 'score'
$bad=Save-Snapshot 'bad.csv' "cve,epss,percentile`nCVE-2025-0004,0,0`nCVE-2025-0004,0.1,0.2"
Reject-Exposure {Import-MsDefenderExposure -Path $more -OutputPath $dir -EpssPath $bad} 'duplicate'
$bad=Save-Snapshot 'bad.json' '{"DeviceName":"Test","CveId":["CVE-2025-0001"]}'
Reject-Exposure {Import-MsDefenderExposure -Path $bad -OutputPath $dir} 'scalar'
Reject-Exposure {Import-MsDefenderExposure -Path $today -OutputPath $dir -BaselineReport $latest.JsonReport -AsOf '2025-12-01T00:00:00Z'} 'earlier'
Reject-Exposure {Export-MsDefenderWorkbook -ReportPath $latest.JsonReport -OutputPath (Join-Path $dir 'unsafe.xlsx') -Redact} 'restricted data'
Write-Host "[PASS] $checks exposure, update coverage and reference integrity checks."
