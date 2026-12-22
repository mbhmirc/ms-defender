#Requires -Version 5.1
# Synthetic historical exports only. No live queries or tenant access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('review-test-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Check-Period([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Remediation review failed for $Case"}
    $script:checks++
}
function Reject-Period([scriptblock]$Run,[string]$Token) {
    $expected=$false
    try { & $Run|Out-Null } catch { $expected=$_.Exception.Message -like "*$Token*" }
    Check-Period $expected "reject $Token"
}
function Save-Period([string]$Name,[string]$Body) {
    $dest=Join-Path $dir $Name
    if ($Name.EndsWith('.gz')) {
        $stream=[IO.Compression.GZipStream]::new([IO.File]::Create($dest),[IO.Compression.CompressionMode]::Compress)
        $writer=[IO.StreamWriter]::new($stream)
        try { $writer.Write($Body) } finally { $writer.Dispose() }
    } else { [IO.File]::WriteAllText($dest,$Body) }
    $dest
}
$rows=Save-Period 'current.json.gz' @'
{"DeviceId":"a","DeviceName":"Desk","CveId":"CVE-2099-0011","SoftwareVendor":"V","SoftwareName":"Lab","SoftwareVersion":"1","FirstSeenTimestamp":"2024-02-01 09:14:17.4960010","LastSeenTimestamp":"2024-04-29T11:00:00Z","VulnerabilitySeverityLevel":"High","SecurityUpdateAvailable":true,"RecommendedSecurityUpdateId":"LAB-A","RecommendedSecurityUpdate":"Update Lab","DiskPaths":["sensitive"],"RecommendationReference":"https://ignored.invalid"}
{"deviceId":"b","cveId":"CVE-2099-0012","softwareVendor":"V","softwareName":"Lab","softwareVersion":"1","firstSeenTimestamp":"2024-02-29","lastSeenTimestamp":"2024-03-10","vulnerabilitySeverityLevel":"Low"}
{"DeviceId":"c","CveId":"CVE-2099-0013","SoftwareVendor":"V","SoftwareName":"Lab","FirstSeenTimestamp":"2024-02-29","LastSeenTimestamp":"2024-02-29"}
{"DeviceId":"d","CveId":"CVE-2099-0014","SoftwareVendor":"V","SoftwareName":"Lab","SoftwareVersion":"1","FirstSeenTimestamp":"2024-04-02","LastSeenTimestamp":"2024-04-29","Severity":"Critical","ExploitabilityLevel":"ExploitIsPublic","NvdKevDate":"2024-04-30","RecommendedSecurityUpdate":"=ignore"}
{"DeviceId":"e","CveId":"CVE-2099-0015","SoftwareName":"Lab","FirstSeenTimestamp":"2024-03-30","LastSeenTimestamp":"2024-03-30"}
{"DeviceId":"f","CveId":"CVE-2099-0016","SoftwareName":"Lab","FirstSeenTimestamp":"2024-04-01","LastSeenTimestamp":"2024-04-01"}
{"DeviceId":"g","CveId":"CVE-2099-0017","SoftwareName":"Lab","FirstSeenTimestamp":"2024-04-30","LastSeenTimestamp":"2024-04-30"}
'@
$history=Save-Period 'earlier.csv.gz' @'
DeviceId,DeviceName,CveId,SoftwareVendor,SoftwareName,SoftwareVersion,FirstSeenTimestamp,LastSeenTimestamp,Severity,RecommendedSecurityUpdateId,RecommendedSecurityUpdate,SecurityUpdateAvailable
d,Reads,CVE-2099-0014,V,Lab,1,2023-12-01,2023-12-02,Low,,,
a,Desk,CVE-2099-0011,V,Lab,1,2024-01-30,2024-04-29,High,LAB-A,Update Lab,True
,"c",CVE-2099-0013,V,Lab,,2024-03-01T00:15:00+01:00,2024-04-30T01:00:00+02:00,Medium,T-1,"Update, ""A""",False
'@
$machines=Save-Period 'assets.json' @'
{"value":[
 {"id":"a","computerDnsName":"Alpha","rbacGroupName":"Blue","osPlatform":"Linux","lastSeen":"2024-04-29","machineTags":["Canary","One"],"lastIpAddress":"sensitive"},
 {"id":"b","computerDnsName":"Beta","rbacGroupName":"Red","osPlatform":"Windows11","lastSeen":"2024-03-11T12:00:00Z"},
 {"id":"d","computerDnsName":"Reads","rbacGroupName":"Blue","osPlatform":"Windows11","lastSeen":"2024-04-29"},
 {"id":"f","computerDnsName":"Future","lastSeen":"2024-05-01"},
 {"id":"h","computerDnsName":"Quiet","lastSeen":"2024-04-21","machineTags":["No assessment"]}]}
'@
$apps=Save-Period 'apps.ndjson' @'
{"deviceId":"a","softwareVendor":"V","softwareName":"Lab","softwareVersion":"1","endOfSupportStatus":"EOS Version"}
{"deviceId":"b","softwareVendor":"V","softwareName":"Lab","softwareVersion":"1","endOfSupportStatus":"EOS Software"}
{"deviceId":"d","softwareVendor":"V","softwareName":"Lab","softwareVersion":"1","endOfSupportStatus":"Upcoming EOS Version","endOfSupportDate":"2024-05-17"}
{"deviceId":"h","softwareVendor":"V","softwareName":"Reader","softwareVersion":"7","endOfSupportDate":"2024-04-29"}
'@
$kev=Save-Period 'kev.json' '{"catalogVersion":"2024.04.29","dateReleased":"2024-04-29T12:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2099-0011","dateAdded":"2024-03-31","shortDescription":"sensitive"}]}'
$p=@{Path=@($rows,$history);MachinePath=$machines;SoftwarePath=$apps;Baseline='2024-02-29';AsOf='2024-04-29';OutputPath=$dir;KevPath=$kev}
$out=Import-MsDefenderRemediation @p
$body=[IO.File]::ReadAllText($out.JsonReport)
$r=($body|ConvertFrom-Json).Remediation
$s=$r.Summary
Check-Period ($body -notmatch 'sensitive|ignored.invalid|DiskPaths|lastIpAddress') 'discard unused fields'
Check-Period ($s.Baseline -eq 4 -and $s.Comparison -eq 5) 'endpoint counts'
Check-Period ($s.NewlyObserved -eq 2 -and $s.Continuing -eq 2 -and $s.Reappeared -eq 1) 'opening classes'
Check-Period ($s.LaterActivity -eq 1 -and $s.NoFollowUp -eq 1) 'absence requires follow-up'
Check-Period ($s.BaselineOnlyDevices -eq 2 -and $s.ComparisonOnlyDevices -eq 3) 'asset cohorts'
Check-Period ($s.FutureMachines -eq 1 -and $s.FutureRows -eq 1) 'ignore future evidence'
Check-Period ($s.Devices -eq 8 -and $s.NameOnlyDevices -eq 1) 'name-only and ID keys are distinct'
Check-Period ($s.AssessmentRows -eq 10 -and $s.MachineRows -eq 5 -and $s.SoftwareRows -eq 4) 'row totals'
Check-Period ($s.Tracked -eq 7 -and $s.Omitted -eq 0 -and $s.Carried -eq 2) 'review coverage'
Check-Period ($r.Findings.Count -eq 7 -and $r.Inventory.Count -eq 4) 'detail tables'
Check-Period ($r.Inputs.Count -eq 5 -and @($r.Inputs|Where-Object {$_.Sha256 -notmatch '^[A-F0-9]{64}$'}).Count -eq 0) 'source hashes'
Check-Period ($r.Days.Count -eq 61 -and $r.Days[0].Active -eq 4 -and $r.Days[60].Active -eq 5) 'daily counts include leap day'
$a=$r.Findings[0]
Check-Period ($a.DeviceId -eq 'a' -and $a.First -eq '2024-01-30' -and $a.AgeDays -eq 90 -and $a.Known) 'merged date and KEV priority'
Check-Period ($a.Device -eq 'Alpha' -and $a.Group -eq 'Blue' -and $a.Platform -eq 'Linux' -and $a.Tags -contains 'Canary') 'machine join'
Check-Period ($a.Available -and $a.UpdateId -eq 'LAB-A' -and $a.Support -eq 'Ended') 'support status without date'
$b=$r.Findings|Where-Object DeviceId -eq b
Check-Period ($b.State -eq 'Later activity' -and $b.Activity -eq '2024-03-11' -and $b.Support -eq 'Ended') 'evidence of continued reporting only'
$c=$r.Findings|Where-Object Identity -eq DeviceName
Check-Period ($c.First -eq '2024-02-29' -and $c.Last -eq '2024-04-29' -and $c.Update -ceq 'Update, "A"' -and $c.Available -eq $false) 'offset and quoted CSV'
$d=$r.Findings[1]
Check-Period ($d.State -eq 'Reappeared' -and $d.ExploitReported -and -not $d.Known -and $d.Support -eq 'Upcoming') 'prior period and future KEV'
Check-Period (($r.Findings|Where-Object DeviceId -eq e).DaysSinceSeen -eq 30) 'inclusive grace'
Check-Period (-not ($r.Findings|Where-Object DeviceId -eq f).Activity) 'future evidence cannot close a finding'
Check-Period (($r.Devices|Where-Object DeviceId -eq h).Comparison -eq 0) 'coverage includes device without findings'
Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot 'remediation.html') -Force
Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot 'remediation.json') -Force
$reopenedReview=Join-Path $dir 'reopened-review.html'
$null=Export-MsDefenderDashboard -ReportPath $out.JsonReport -OutputPath $reopenedReview
$release='2024-04-29T12:00:00.0000000Z'
Check-Period ($body.Contains($release) -and [IO.File]::ReadAllText($reopenedReview).Contains($release)) 'preserve release precision after re-opening'
Copy-Item -LiteralPath $reopenedReview -Destination (Join-Path $OutputRoot 'remediation-reopened.html') -Force
$brief=Import-MsDefenderRemediation @p -DetailLimit 2 -FullCsv
$preview=([IO.File]::ReadAllText($brief.JsonReport)|ConvertFrom-Json).Remediation
Check-Period ($preview.Findings.Count -eq 2 -and $preview.Summary.Omitted -eq 5) 'bounded review'
Check-Period ($preview.Devices.Count -eq 2 -and $preview.Summary.OmittedDevices -eq 6) 'bounded coverage'
Check-Period ($preview.Inventory.Count -eq 2 -and $preview.Summary.OmittedInstallations -eq 2) 'bounded software'
Check-Period ($preview.Summary.Comparison -eq $s.Comparison -and $preview.Summary.Tracked -eq 7) 'uncapped calculations'
$csv=@(Import-Csv -LiteralPath $brief.FindingsCsv -Encoding UTF8)
Check-Period ($csv.Count -eq 7 -and $csv[0].DeviceId -eq 'a' -and $csv[0].Known -eq 'True') 'full queue CSV'
Check-Period ($csv[1].Update -ceq "'=ignore" -and ($csv|Where-Object Identity -eq DeviceName).Update -ceq 'Update, "A"') 'CSV formula guard and quoting'
Check-Period ($csv[0].Baseline -eq $p.Baseline -and $csv[0].AsOf -eq $p.AsOf -and $csv[0].Input -eq $a.Input -and $csv[0].Row -eq $a.Row) 'scope and source provenance'
Check-Period ($brief.FindingsDigest -ceq (Get-FileHash -LiteralPath $brief.FindingsCsv -Algorithm SHA256).Hash) 'CSV digest'
Copy-Item -LiteralPath $brief.HtmlReport -Destination (Join-Path $OutputRoot 'remediation-limited.html') -Force

$q=@{Baseline=$p.Baseline;AsOf=$p.AsOf;OutputPath=$dir}
$valid='{"DeviceId":"x","CveId":"CVE-2099-0011","SoftwareName":"Suite","FirstSeenTimestamp":"2024-02-28","LastSeenTimestamp":"2024-04-29","Severity":"Critical"}'
$sample=Save-Period 'single.json' $valid
function Bad-Row([string]$Body,[string]$Reason,[string]$Extension='json') {
    $location=Save-Period ('rejected.'+$Extension) $Body
    Reject-Period {Import-MsDefenderRemediation @q -Path $location} $Reason
}
Bad-Row $valid.Replace('"x"','"x","deviceid":"y"') 'repeated'
Bad-Row $valid.Replace('"x"','"x","EventTimestamp":null') 'delta'
Bad-Row $valid.Replace('"x"','"x","EventType":"Added"') 'delta'
Bad-Row $valid.Replace('"x"','"x","SecurityUpdateAvailable":"unknown"') 'boolean'
Bad-Row $valid.Replace('"x"','"x","SoftwareVersion":[]') 'text field'
Bad-Row $valid.Replace('"x"','"x","Cve":"CVE-2099-0022"') 'aliases'
Bad-Row $valid.Replace('"x"','"x\u001f1"') 'control'
Bad-Row $valid.Replace('"x"','null') 'device ID'
Bad-Row $valid.Replace('CVE-2099-0011','ISSUE-1') 'CVE identifier'
Bad-Row $valid.Replace('"Suite"','""') 'software name'
Bad-Row $valid.Replace('2024-02-28','2024-02-30') 'ISO'
Bad-Row $valid.Replace('2024-02-28','2024-05-01') 'reversed'
Bad-Row $valid.Replace('2024-02-28','2024-04-29T14:00:00Z').Replace('2024-04-29","Severity','2024-04-29T13:00:00Z","Severity') 'reversed'
Bad-Row $valid.Replace('2024-02-28','2024-02-29T03:01:00+16:30') 'ISO'
Bad-Row $valid.Replace('2024-02-28','2024-02-29 03:01:00.12345678') 'ISO'
Bad-Row ($valid+$valid) 'well-formed'
Bad-Row ('['+$valid+',]') 'well-formed'
Bad-Row ('{"value":['+$valid+'],"ID":"ambiguous"}') 'ambiguous'
Bad-Row ('{"value":['+$valid+'],"VALUE":[]}') 'repeated'
Bad-Row ('{"value":['+$valid+'],"@odata.nextLink":"https://ignored.invalid"}') 'pagination'
Bad-Row 'DeviceName,DEVICENAME' 'repeated' 'csv'
Bad-Row ('DeviceId,Severity'+[char]10+'a') 'column count' 'csv'
Bad-Row ('DeviceId,Severity'+[char]10+'a,"quote') 'unterminated' 'csv'
Bad-Row ('DeviceId,Severity'+[char]10+'"b"x,High') 'after CSV' 'csv'
Bad-Row $valid 'NDJSON' 'xml'
Reject-Period { Import-MsDefenderRemediation @q -Path 'https://ignored.invalid/export.json' } 'local'
Reject-Period { Import-MsDefenderRemediation -Path $sample -OutputPath $dir -Baseline '2024-04-29' -AsOf '2024-04-29' } 'precede'
Reject-Period { Import-MsDefenderRemediation -Path $sample -OutputPath $dir -Baseline '2000-01-01' -AsOf '2024-04-29' } 'precede'
Reject-Period { Import-MsDefenderRemediation -Path $sample -OutputPath $dir -Baseline '03/04/24' -AsOf '2024-04-29' } 'ISO'
Reject-Period { Export-MsDefenderWorkbook -ReportPath $out.JsonReport -OutputPath (Join-Path $dir 'unsafe.xlsx') -Redact } 'restricted data'
$one=Save-Period 'conflict.json' ('['+$valid+','+$valid.Replace('Critical','Low')+']')
$ep=Save-Period 'score.csv' ('#model_version:v1,score_date:2025-01-01'+[char]10+'cve,epss,percentile'+[char]10+'CVE-2099-0011,0.75,0.90')
$mutual=Import-MsDefenderRemediation @q -Path $one -EpssPath $ep -KevPath $kev
foreach ($case in @(@('2024-04-29',0),@('2024-04-30',1))) {
    $dated=$p.Clone();$dated.AsOf=$case[0]
    $notes=$null
    $stale=Import-MsDefenderRemediation @dated -WarningVariable notes -WarningAction SilentlyContinue
    Check-Period (@($notes | Where-Object { $_ -match 'KEV catalog was released before' }).Count -eq $case[1]) "stale catalog warning for $($case[0])"
}
Copy-Item -LiteralPath $stale.HtmlReport -Destination (Join-Path $OutputRoot 'remediation-stale-catalog.html') -Force
$c=([IO.File]::ReadAllText($mutual.JsonReport)|ConvertFrom-Json).Remediation
Check-Period ($c.Summary.Conflicts -eq 1 -and $c.Summary.Comparison -eq 1 -and $c.Findings[0].Conflict) 'contradictory duplicates'
Check-Period ($c.Findings[0].Severity -eq 'Unknown' -and $null -eq $c.Findings[0].Update -and $c.Actions.Count -eq 0) 'no invented update or severity'
Check-Period ($c.Findings[0].Known -and $null -eq $c.Findings[0].Epss -and $c.Scores -eq 'Later scores withheld') 'as-of score boundary'
$empty=Save-Period 'empty.json' '{"value":[]}'
$zero=Import-MsDefenderRemediation @q -Path $empty -MachinePath $machines -SoftwarePath $apps
$n=([IO.File]::ReadAllText($zero.JsonReport)|ConvertFrom-Json).Remediation
Check-Period ($n.Summary.Comparison -eq 0 -and $n.Summary.MachinesWithoutAssessments -eq 4 -and $n.Summary.EndedInstallations -eq 3) 'denominator remains visible'
$badTail=Save-Period 'bad-tail.json' $valid
[IO.File]::WriteAllBytes($badTail,([Text.Encoding]::UTF8.GetBytes($valid)+[byte[]](0xf0,0x9f)))
$badEnd=$false
try { Import-MsDefenderRemediation @q -Path $badTail|Out-Null } catch { $badEnd=$true }
Check-Period $badEnd 'truncated multibyte tail'
$badZip=Save-Period 'bad-tail.json.gz' $valid
$content=[IO.File]::ReadAllBytes($badZip)
$content[-8]=$content[-8] -bxor 8
[IO.File]::WriteAllBytes($badZip,$content)
$badEnd=$false
try { Import-MsDefenderRemediation @q -Path $badZip|Out-Null } catch { $badEnd=$true }
Check-Period $badEnd 'reject invalid gzip checksum'
$blank=Save-Period 'blank.json' '{"deviceId":"x","softwareName":"Suite"}'
$ended=Save-Period 'ended.json' $valid.Replace('"Critical"','"Low","EndOfSupportDate":"2024-02-13"')
$open=Import-MsDefenderRemediation @q -Path $ended -SoftwarePath $blank
$f=([IO.File]::ReadAllText($open.JsonReport)|ConvertFrom-Json).Remediation.Findings[0]
Check-Period ($f.Support -eq 'Ended' -and $f.SupportEnd -eq '2024-02-13' -and $f.Priority) 'blank software row preserves assessment evidence'
$known=Save-Period 'known.json' '{"deviceId":"x","softwareName":"Suite","endOfSupportStatus":"EOS Software"}'
foreach ($software in @(@($known,$blank),@($blank,$known))) {
    $open=Import-MsDefenderRemediation @q -Path $ended -SoftwarePath $software
    $u=([IO.File]::ReadAllText($open.JsonReport)|ConvertFrom-Json).Remediation
    Check-Period ($u.Findings[0].Support -eq 'Ended' -and $u.Findings[0].SupportStatus -eq 'EOS Software' -and $u.Findings[0].SupportEnd -eq '2024-02-13') 'complementary support records'
    Check-Period ($u.Inventory[0].Support -eq 'Ended' -and $u.Summary.InventoryConflicts -eq 0) 'merge inventory gaps'
}
$doubt=Save-Period 'doubt.json' '{"deviceId":"x","softwareName":"Suite","endOfSupportDate":"2024-12-01"}'
$open=Import-MsDefenderRemediation @q -Path $ended -SoftwarePath $doubt
$f=([IO.File]::ReadAllText($open.JsonReport)|ConvertFrom-Json).Remediation.Findings[0]
Check-Period ($f.Support -eq 'Conflict' -and -not $f.SupportEnd -and -not $f.Priority) 'incompatible support dates'
$early=$valid.Replace('2024-04-29','2024-02-29')
$late=$valid.Replace('2024-04-29','2024-03-10')
$device=Save-Period 'activity.json' '{"id":"x","lastSeen":"2024-03-01"}'
foreach ($later in $late,$late.Replace('2024-02-28','2024-03-04')) {
    $prior=Save-Period 'both.json' ('['+$early+','+$later+']')
    $absent=Import-MsDefenderRemediation @q -Path $prior -MachinePath $device
    $t=([IO.File]::ReadAllText($absent.JsonReport)|ConvertFrom-Json).Remediation
    Check-Period ($t.Summary.LaterActivity -eq 0 -and $t.Summary.NoFollowUp -eq 1) 'device activity before last observation'
    Check-Period ($t.Findings[0].LatestObservation -eq '2024-03-10') 'last sighting includes intervening episodes'
}
foreach ($invalid in '2024-02-31','2024-02-01T99:99:99Z','2024-03-20T14:30:00+2400') {
    $badScore=Save-Period 'bad-day.csv' ([IO.File]::ReadAllText($ep).Replace('2025-01-01',$invalid))
    Reject-Period {Import-MsDefenderRemediation @q -Path $sample -EpssPath $badScore} 'EPSS'
}
$goodScore=Save-Period 'time-score.csv' ([IO.File]::ReadAllText($ep).Replace('2025-01-01','2024-04-30T00:15:00+0200'))
$dated=Import-MsDefenderRemediation @q -Path $sample -EpssPath $goodScore
$f=([IO.File]::ReadAllText($dated.JsonReport)|ConvertFrom-Json).Remediation
Check-Period ($f.Findings[0].Epss -eq 0.75 -and $f.Reference.EpssDate -ceq '2024-04-29') 'score date in UTC'
foreach ($declared in '1','-1','null','"0"','2.1') {
    $badCount=Save-Period 'declared.json' ('{"@odata.count":'+$declared+',"value":[]}')
    Reject-Period {Import-MsDefenderRemediation @q -Path $badCount -MachinePath $machines} 'count'
}
$goodCount=Save-Period 'counted.json' ('{"value":['+$valid+'],"@odata.count":1}')
$dated=Import-MsDefenderRemediation @q -Path $goodCount
Check-Period (([IO.File]::ReadAllText($dated.JsonReport)|ConvertFrom-Json).Remediation.Summary.Comparison -eq 1) 'matching OData count'
$wrongClock=Save-Period 'earlier-clock.json' '{"id":"x","firstSeen":"2024-03-01T21:00:00Z","lastSeen":"2024-03-01T11:00:00Z"}'
Reject-Period {Import-MsDefenderRemediation @q -Path $sample -MachinePath $wrongClock} 'reversed machine'
$tags=@(1..32|ForEach-Object {('\'*250)+' '+$_})
$big=[pscustomobject]@{id='x';lastSeen='2024-04-29';machineTags=$tags}
$tagFile=Save-Period 'tagged.json' ($big|ConvertTo-Json -Compress)
$many=@(1..128|ForEach-Object {$valid.Replace('"Suite"',('"Suite '+$_+'"'))})
$manyRows=Save-Period 'many.json' ('['+($many -join ',')+']')
$bounded=Import-MsDefenderRemediation @q -Path $manyRows -MachinePath $tagFile -DetailMiB 1 -FullCsv
$review=([IO.File]::ReadAllText($bounded.JsonReport)|ConvertFrom-Json).Remediation
Check-Period ($review.Summary.SizeLimited -and $review.Summary.Omitted -gt 0 -and $review.Summary.Comparison -eq 128) 'bound repeated strings'
Check-Period ((Get-Item -LiteralPath $bounded.JsonReport).Length -lt 1MB -and @(Import-Csv -LiteralPath $bounded.FindingsCsv).Count -eq 128) 'preserve complete CSV under text limit'
$spelled=Save-Period 'spelled.json' '{"deviceId":"x","softwareName":"Suite","endOfSupportStatus":"eos_Software"}'
foreach ($software in @(@($spelled,$known),@($known,$spelled))) {
    $outcome=Import-MsDefenderRemediation @q -Path $ended -SoftwarePath $software
    $u=([IO.File]::ReadAllText($outcome.JsonReport)|ConvertFrom-Json).Remediation
    Check-Period ($u.Summary.InventoryConflicts -eq 0 -and $u.Findings[0].Priority -and $u.Findings[0].Support -eq 'Ended') 'support status spelling'
}
$next=Save-Period 'deadline.json' '{"deviceId":"x","softwareName":"Suite","endOfSupportStatus":"Upcoming EOS Software"}'
$uncertain=Import-MsDefenderRemediation @q -Path $ended -SoftwarePath @($known,$next)
Check-Period (([IO.File]::ReadAllText($uncertain.JsonReport)|ConvertFrom-Json).Remediation.Inventory[0].Support -eq 'Conflict') 'opposing support states'
$book=Export-MsDefenderWorkbook -ReportPath $out.JsonReport -OutputPath (Join-Path $dir 'coverage.xlsx')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try { $tabs=([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name } finally { $reader.Dispose() }
    foreach ($tab in 'ReviewScope','ReviewCounts','FindingQueue','ReviewDays','ReviewDevices','InstalledSoftware','UpdateCoverage','ReviewInputs','ReviewReferences') {
        Check-Period ($tabs -contains $tab) "worksheet $tab"
    }
} finally { $zip.Dispose() }
function Refuse-Report([string]$Altered,[string]$Case) {
    $modified=Save-Period 'tampered.json' $Altered
    $failed=$false
    try {
        Export-MsDefenderWorkbook -ReportPath $modified -OutputPath (Join-Path $dir ('denied-'+[guid]::NewGuid().ToString('N')+'.xlsx'))|Out-Null
    } catch { $failed=$_.Exception.Message -like '*Invalid remediation*' }
    Check-Period $failed $Case
}
Refuse-Report $body.Replace('"LaterActivity":1','"LaterActivity":0') 'summary identity'
Refuse-Report $body.Replace('"AgeDays":90','"AgeDays":89') 'age check'
Refuse-Report $body.Replace('"AgeDays":90','"AgeDays":10,"AgeDays":90') 'duplicate report key'
Refuse-Report $body.Replace('"Row":2','"Row":999') 'source index'
Refuse-Report $body.Replace('"AtComparison":true','"AtComparison":false') 'state conflict'
Refuse-Report $body.Replace('"Support":"Ended"','"Support":"Unknown"') 'support status'
Refuse-Report $body.Replace('"Active":4','"Active":432') 'daily counts'
Refuse-Report $body.Replace('"Comparison":5','"Comparison":6') 'review count'
$episodeA=$valid.Replace('2024-02-28','2024-02-01').Replace('2024-04-29','2024-03-01')
$episodeB=$valid.Replace('2024-02-28','2024-02-29').Replace('2024-04-29','2024-03-10')
$overlap=Save-Period 'merged.json' ('['+$episodeA+','+$episodeB+']')
$together=Import-MsDefenderRemediation @q -Path $overlap
$firstDate=([IO.File]::ReadAllText($together.JsonReport)|ConvertFrom-Json).Remediation.Findings[0]
Check-Period ($firstDate.First -eq '2024-02-01' -and $firstDate.Last -eq '2024-03-10' -and $firstDate.Evidence -eq 'Within interval') 'merged baseline interval'
$opened=Export-MsDefenderWorkbook -ReportPath $together.JsonReport -OutputPath (Join-Path $dir 'overlap.xlsx')
Check-Period ($opened.Length -gt 0) 'open merged review'
Copy-Item -LiteralPath $together.JsonReport -Destination (Join-Path $OutputRoot 'remediation-overlap.json') -Force
function Alter-Assessment([scriptblock]$Edit,[string]$Case) {
    $copy=$body|ConvertFrom-Json
    & $Edit $copy.Remediation
    Refuse-Report (ConvertTo-Json -InputObject $copy -Depth 20 -Compress) $Case
}
Alter-Assessment {param($copy) $copy.Findings[0].Device='Beta'} 'mismatched device metadata'
Alter-Assessment {param($copy) $copy.Actions[0].Known=0} 'action membership totals'
Alter-Assessment {param($copy) $copy.Actions[0].MaxEpss=0.99} 'action score provenance'
Alter-Assessment {param($copy) $copy.Actions[0].High=0} 'action severity'
Alter-Assessment {param($copy) $copy.Actions[0].Carried=1} 'action evidence'
Alter-Assessment {param($copy) ($copy.Findings|Where-Object State -eq 'No follow-up').LatestObservation='2024-04-28'} 'absent within grace'
Alter-Assessment {param($copy) $copy.Findings[1].First='2024-02-29';$copy.Findings[1].AgeDays=60} 'opening at baseline'
$short=[IO.File]::ReadAllText($brief.JsonReport)
Refuse-Report $short.Replace('"MaxEpss":null','"MaxEpss":0.99') 'limited action score provenance'
$zip=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $index=[array]::IndexOf($tabs,'ReviewInputs')+1
    $reader=[IO.StreamReader]::new($zip.GetEntry("xl/worksheets/sheet$index.xml").Open())
    try { $sheet=([xml]$reader.ReadToEnd()).worksheet.sheetData.row } finally { $reader.Dispose() }
    Check-Period ($sheet[0].c[2].InnerText -eq 'SourceInput' -and [int]$sheet[2].c[2].v -eq 2) 'hash joins use per-report source indices'
} finally { $zip.Dispose() }
$softwareOnly=Import-MsDefenderRemediation @q -Path $empty -SoftwarePath $blank
Copy-Item -LiteralPath $softwareOnly.HtmlReport -Destination (Join-Path $OutputRoot 'remediation-inventory.html') -Force
$tooMany=$short|ConvertFrom-Json
$tooMany.Remediation.Actions[0].Findings=4
Refuse-Report (ConvertTo-Json -InputObject $tooMany -Depth 20 -Compress) 'group count exceeds available findings'
$tooMany.Remediation.Actions[0].Findings=2
$tooMany.Remediation.Actions[0].Priorities=2
$tooMany.Remediation.Actions[0].ExploitReported=2
Refuse-Report (ConvertTo-Json -InputObject $tooMany -Depth 20 -Compress) 'signal count exceeds missing findings'
$double=Save-Period 'double.json' ('['+$valid+','+$valid.Replace('"x"','"y"')+']')
$pair=Import-MsDefenderRemediation @q -Path $double -DetailLimit 1
$partial=[IO.File]::ReadAllText($pair.JsonReport)
$changed=$partial|ConvertFrom-Json
$changed.Remediation.Actions[0].Known=1
Refuse-Report (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) 'group signal contradicts total'
$changed=$partial|ConvertFrom-Json
$changed.Remediation.Actions[0].Critical=1
$changed.Remediation.Actions[0].Priorities=1
Refuse-Report (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) 'group undercounts total'
$reopened=Export-MsDefenderWorkbook -ReportPath $pair.JsonReport -OutputPath (Join-Path $dir 'shared-action.xlsx')
Check-Period ($reopened.Length -gt 0) 'shared limited action accepted'
Copy-Item -LiteralPath $pair.JsonReport -Destination (Join-Path $OutputRoot 'remediation-shared.json') -Force
$inline=Save-Period 'embedded.json' $valid.Replace('"x"','"x","NvdKevDate":"2024-01-15"')
$inlineResult=Import-MsDefenderRemediation @q -Path $inline
$reopened=Export-MsDefenderWorkbook -ReportPath $inlineResult.JsonReport -OutputPath (Join-Path $dir 'embedded.xlsx')
$native=([IO.File]::ReadAllText($inlineResult.JsonReport)|ConvertFrom-Json).Remediation
Check-Period ($reopened.Length -gt 0 -and $native.Summary.Known -eq 1 -and -not $native.Reference.KevSupplied) 'assessment supplies its own KEV date'
Copy-Item -LiteralPath $inlineResult.HtmlReport -Destination (Join-Path $OutputRoot 'remediation-embedded.html') -Force
Write-Host "[PASS] $checks remediation history and device coverage checks."
