#Requires -Version 5.1
# Synthetic, local reference documents. No device or network operations.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('nvd-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=0
function Confirm-Reference([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "NVD lookup failed for $Name"}
    $script:checks++
}
function New-Source([string]$Name,[string]$Body,[switch]$Bom) {
    $file=Join-Path $dir $Name
    $writer=[IO.File]::Create($file)
    if ($Name.EndsWith('.gz')) { $writer=[IO.Compression.GZipStream]::new($writer,[IO.Compression.CompressionMode]::Compress) }
    try {
        $encoding=[Text.UTF8Encoding]::new([bool]$Bom)
        $bytes=[byte[]]($encoding.GetPreamble()+$encoding.GetBytes($Body))
        $writer.Write($bytes,0,$bytes.Length)
    } finally { $writer.Dispose() }
    $file
}
$inputFile=New-Source 'inventory.csv' @'
DeviceId,DeviceName,CveId,SoftwareVendor,SoftwareName,SoftwareVersion,Severity,CvssScore,RecommendedSecurityUpdateId
a,Example A,CVE-2099-0011,Vendor,Editor,1,Low,2.1,001
a,Example A,CVE-2099-0011,Vendor,Editor,2,Low,2.1,001
b,Example B,CVE-2099-0011,Vendor,Editor,1,Low,2.1,001
a,Example A,CVE-2099-0012,Vendor,Viewer,1,Medium,6.5,002
b,Example B,CVE-2099-0013,Vendor,Viewer,1,High,8.2,002
a,Example A,CVE-2099-0014,Vendor,Editor,1,Low,2,001
b,Example B,CVE-2099-0015,Vendor,Tools,1,Medium,5.5,003
b,Example B,CVE-2099-0016,Vendor,Tools,1,High,7.1,003
c,Example C,CVE-2099-0017,Vendor,Suite,1,Low,,004
'@
$raw=@'
{"format":"NVD_CVE","version":"2.0","timestamp":"2026-03-10T10:00:00.000","startIndex":0,"totalResults":20,"resultsPerPage":6,"vulnerabilities":[
 {"cve":{"id":"CVE-2099-0011","published":"2026-01-02T03:04:05.001","lastModified":"2026-02-01T04:05:06.000Z","vulnStatus":"Analyzed",
 "descriptions":[{"lang":"fr","value":"Other language"},{"lang":"en","value":"Synthetic </script><img src=x> advisory"}],
 "metrics":{"cvssMetricV40":[{"type":"Secondary","source":"secondary@example.org","cvssData":{"version":"4.0","baseScore":7.1,"baseSeverity":"HIGH"}},
 {"type":"Primary","source":"primary@example.org","cvssData":{"version":"4.0","baseScore":9.2,"baseSeverity":"CRITICAL"}}],
 "cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","baseScore":6.2,"baseSeverity":"MEDIUM"}}]},
 "weaknesses":[{"description":[{"lang":"en","value":"CWE-20"},{"lang":"en","value":"CWE-20"},{"lang":"en","value":"private-token"}]}],
 "references":[{"url":"https://invalid.example/private-token"}],"cisaExploitAdd":"2026-02-01","cisaActionDue":"2026-03-01","cisaRequiredAction":"Review supplied update"}},
 {"cve":{"id":"CVE-2099-0012","published":"2026-01-22T03:04:05.000","lastModified":"2026-01-23T00:00:00Z","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","baseScore":0,"baseSeverity":"NONE"}}]}}},
 {"cve":{"id":"CVE-2099-0013","published":"2026-01-12T03:04:05.000","lastModified":"2026-01-13T04:05:06.000","vulnStatus":"Rejected","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","baseScore":8.2,"baseSeverity":"HIGH"}}]}}},
 {"cve":{"id":"CVE-2099-0014","published":"2026-01-03T03:04:05.000","lastModified":"2026-01-03T04:05:06.000","metrics":{}}},
 {"cve":{"id":"CVE-2099-0015","published":"2026-02-12T03:04:05.000","lastModified":"2026-02-13T04:05:06.000","metrics":{"cvssMetricV2":[{"baseSeverity":"MEDIUM","type":"Primary","cvssData":{"version":"2.0","baseScore":5.5}}]}}},
 {"cve":{"id":"CVE-2099-8888","published":"2026-01-02T03:04:05.000","lastModified":"2026-02-01T04:05:06.000","descriptions":[{"lang":"en","value":"private-token"}]}}
]}
'@
$small=@'
{"version":"nvd-cve-cache-v1","syncedAtUtc":"2026-03-11T00:00:00Z","recordCount":2,"records":[
 {"CveId":"CVE-2099-0016","PublishedDate":"2026-01-12","LastModifiedDate":"2026-02-11","BaseScore":7.1,"BaseSeverity":"HIGH","Weaknesses":["CWE-20"],"VulnerabilityDescription":"Cached advisory"},
 {"CveId":"CVE-2099-0014","PublishedDate":"2026-01-03","LastModifiedDate":"2026-01-04","BaseScore":null,"Weaknesses":null}
]}
'@
$feed=New-Source 'private-feed.json.gz' $raw -Bom
$cache=New-Source 'cache.json' $small
if ($env:OS -eq 'Windows_NT') {
    # Use only local redirects for the negative tests. The guard must run
    # before any attempt to open the source or create the output.
    $link=Join-Path $dir 'redirect'
    $testCopy=Join-Path $dir 'copies'
    $null=[IO.Directory]::CreateDirectory($testCopy)
    [IO.File]::Copy($feed,(Join-Path $testCopy 'feed.json.gz'))
    [IO.File]::Copy($inputFile,(Join-Path $testCopy 'inventory.csv'))
    $null=New-Item -ItemType Junction -Path $link -Target $testCopy -ErrorAction Stop
    try {
        foreach ($attempt in @(
            @{Path=('FileSystem::'+$inputFile);OutputPath=$dir}
            @{Path=(Join-Path $link 'inventory.csv');OutputPath=$dir}
            @{Path=$inputFile;NvdPath=(Join-Path $link 'feed.json.gz');OutputPath=$dir}
            @{Path=$inputFile;OutputPath=(Join-Path $link 'output')}
        )) {
            $failed=$false
            try { Import-MsDefenderExposure @attempt | Out-Null } catch { $failed=$true }
            Confirm-Reference $failed 'refuse redirected paths'
        }
        Confirm-Reference (-not [IO.Directory]::Exists((Join-Path $testCopy 'output'))) 'no writes through a redirected directory'
    } finally {
        if ([IO.File]::GetAttributes($link) -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($link,$false) }
    }
}
$settings=@{Path=$inputFile;AsOf='2026-02-10T00:00:00Z';OutputPath=$dir}
$report=Import-MsDefenderExposure @settings -NvdPath $feed,$cache
$body=[IO.File]::ReadAllText($report.JsonReport)
$e=($body|ConvertFrom-Json).Exposure
$n=$e.Nvd;$rows=$n.Rows;$meta=$n.Summary
Confirm-Reference ($rows.Count -eq 7 -and $meta.Matched -eq 6 -and $meta.Scored -eq 4 -and $meta.Missing -eq 1) 'scope across two sources'
Confirm-Reference ($meta.Rejected -eq 1 -and $meta.Unscored -eq 1 -and $meta.Revisions -eq 1 -and $meta.Conflicts -eq 0) 'coverage states'
Confirm-Reference ($n.Sources.Count -eq 2 -and $n.Sources[0].Records -eq 6 -and $n.Sources[0].MatchedRows -eq 5 -and $n.Sources[0].SourceInput -eq 2) 'input references and filtered count'
Confirm-Reference ($e.Inputs.Count -eq 3 -and $e.Inputs[1].Sha256 -eq (Get-FileHash -LiteralPath $feed).Hash) 'compressed digest'
Confirm-Reference ($body -notmatch 'private-token|CVE-2099-8888|Other language|Cached advisory|Review supplied|Synthetic|private-feed|cache.json|primary@example.org') 'omit unrelated material, contact details and free text'
Confirm-Reference ($n.Sources[0].SelectedIds -eq 4 -and $n.Sources[1].SelectedIds -eq 2) 'input attribution and superseded records'
$one=$rows|Where-Object CVE -eq 'CVE-2099-0011'
Confirm-Reference ($one.Version -eq '4.0' -and $one.Score -eq 9.2 -and $one.Severity -eq 'Critical' -and $one.Origin -eq 'Primary') 'prefer primary within the highest version'
Confirm-Reference ($one.Weaknesses -eq 'CWE-20' -and $one.CisaAdded -eq '2026-02-01' -and $one.CisaDue -eq '2026-03-01') 'bounded codes and calendar dates'
Confirm-Reference ($one.Devices -eq 2 -and $one.Findings -eq 3 -and $one.ScoreDifferences -eq 3) 'unique devices across versions and reported differences'
Confirm-Reference ($e.Records[0].Score -eq 2.1 -and $e.Records[0].Severity -eq 'Low' -and $e.Records[0].NvdScore -eq 9.2 -and $null -eq $e.Records[0].Kev) 'preserve source and KEV independence'
Confirm-Reference ($rows[1].Score -eq 0 -and $rows[1].State -eq 'Scored' -and $rows[2].State -eq 'Rejected' -and $null -eq $rows[2].Score) 'zero and rejected scores'
Confirm-Reference ($rows[3].State -eq 'Unscored' -and $rows[3].Modified -eq '2026-01-04' -and $rows[3].SourceInput -eq 3) 'newer cache revision replaces missing metrics'
Confirm-Reference ($rows[4].Version -eq '2.0' -and $rows[4].Severity -eq 'Medium' -and $rows[4].AfterSnapshot -and $meta.AfterSnapshot -eq 2) 'v2 severity and later reference dates'
Confirm-Reference ($rows[5].Score -eq 7.1 -and $rows[6].State -eq 'No match' -and $null -eq $rows[6].Score) 'compact cache score and missing reference'
$original=[IO.File]::OpenRead($feed)
$decoded=[IO.Compression.GZipStream]::new($original,[IO.Compression.CompressionMode]::Decompress)
$bytes=[IO.MemoryStream]::new()
try { $decoded.CopyTo($bytes) } finally { $decoded.Dispose() }
$bytes.Position=0
$sha=(Get-FileHash -InputStream $bytes -Algorithm SHA256).Hash
$length=$bytes.Length
$bytes.Dispose()
$metaBody=@"
lastModifiedDate:2026-03-10T10:00:00-05:00
size:$length
gzSize:$((Get-Item -LiteralPath $feed).Length)
zipSize:1234
sha256:$sha
"@
$manifest=New-Source 'private-feed.meta' $metaBody
$verified=Import-MsDefenderExposure @settings -NvdPath $feed -VerifyNvdMeta
$v=([IO.File]::ReadAllText($verified.JsonReport)|ConvertFrom-Json).Exposure
Confirm-Reference ($v.Inputs[2].Kind -eq 'NVD META' -and $v.Inputs[2].Sha256 -eq (Get-FileHash -LiteralPath $manifest).Hash) 'metadata provenance'
$vs=$v.Nvd.Sources[0]
Confirm-Reference ($vs.DecodedSha256 -eq $sha -and $vs.DecodedBytes -eq $length -and $vs.VerifiedMetaInput -eq 3) 'verify hash including UTF-8 BOM'
Confirm-Reference ($vs.SourceInput -eq 2 -and $v.Nvd.Rows[0].SourceInput -eq 2) 'metadata does not change source identity'
Confirm-Reference ($null -eq $n.Sources[0].VerifiedMetaInput -and $n.Sources[0].DecodedSha256 -eq $sha) 'no implicit verification'
$plain=New-Source 'private-feed.json' $raw -Bom
$multi=Import-MsDefenderExposure @settings -NvdPath $feed,$plain -VerifyNvdMeta
$vt=([IO.File]::ReadAllText($multi.JsonReport)|ConvertFrom-Json).Exposure.Nvd.Sources
Confirm-Reference ($vt[1].SourceInput -eq 4 -and $vt[1].VerifiedMetaInput -eq 5 -and $vt[1].DecodedSha256 -eq $sha) 'one sidecar per file'
foreach ($broken in @(
    $metaBody.Replace($sha,('A'*64))
    $metaBody.Replace("size:$length","size:123")
    $metaBody.Replace("gzSize:","gzSize:99")
    $metaBody.Replace('sha256:','ignored:')
    $metaBody.Replace("size:$length","size:$length"+[char]10+"size:$length")
    $metaBody.Replace("size:$length","size:1.00")
    'bad metadata'
    ('x'*8200)
)) {
    $null=New-Source 'private-feed.meta' $broken
    $failed=$false
    try { Import-MsDefenderExposure @settings -NvdPath $feed -VerifyNvdMeta | Out-Null }
    catch { $failed=$_.Exception.Message -like '*NVD*' }
    Confirm-Reference $failed 'fail closed on a malformed or mismatched metadata file'
}
$null=New-Source 'private-feed.meta' $metaBody
$failed=$false
try { Import-MsDefenderExposure @settings -NvdPath $cache -VerifyNvdMeta | Out-Null } catch { $failed=$true }
Confirm-Reference $failed 'metadata required for each verified input'
$failed=$false
try { Import-MsDefenderExposure @settings -VerifyNvdMeta | Out-Null } catch { $failed=$true }
Confirm-Reference $failed 'verification needs a feed'
$reversed=Import-MsDefenderExposure @settings -NvdPath $cache,$feed -IncludeAdvisoryText
$reordered=([IO.File]::ReadAllText($reversed.JsonReport)|ConvertFrom-Json).Exposure.Nvd
Confirm-Reference ($reordered.Rows[3].Modified -eq '2026-01-04' -and $reordered.Rows[3].SourceInput -eq 2) 'input order cannot change revision'
Confirm-Reference ($reordered.Rows[0].Description -like 'Synthetic *advisory' -and $reordered.Rows[0].Action -eq 'Review supplied update') 'opt-in advisory context'
Confirm-Reference ([IO.File]::ReadAllText($reversed.HtmlReport) -notmatch '</script><img|private-token') 'no unsafe markup'
$second=New-Source 'other.json' ($small.Replace('7.1','7.7'))
$conflicting=Import-MsDefenderExposure @settings -NvdPath $feed,$cache,$second
$co=([IO.File]::ReadAllText($conflicting.JsonReport)|ConvertFrom-Json).Exposure.Nvd
Confirm-Reference ($co.Summary.Conflicts -eq 1 -and $co.Rows[5].State -eq 'Conflict' -and $null -eq $co.Rows[5].Score) 'quarantine equally recent disagreements'
# An earlier exact revision disagrees with a date-only cache, but the
# newest precise entry agrees with it. File order must not decide the score.
$older=New-Source 'early.json' ($raw.Replace('04:05:06.000','03:05:06.000').Replace('5.5','2.3'))
$daily=New-Source 'same-day.json' @'
{"version":"nvd-cve-cache-v1","syncedAtUtc":"2026-03-11T00:00:00Z","recordCount":1,"records":[
 {"CveId":"CVE-2099-0015","PublishedDate":"2026-02-12","LastModifiedDate":"2026-02-13","BaseScore":5.5,"BaseSeverity":null}
]}
'@
foreach ($order in @(@($older,$daily,$feed),@($feed,$older,$daily),@($daily,$feed,$older),
        @($feed,$daily,$older),@($daily,$older,$feed),@($older,$feed,$daily))) {
    $outcome=Import-MsDefenderExposure @settings -NvdPath $order
    $resolved=([IO.File]::ReadAllText($outcome.JsonReport)|ConvertFrom-Json).Exposure.Nvd
    $winner=$resolved.Rows[4]
    Confirm-Reference ($winner.Score -eq 5.5 -and $winner.Severity -eq 'Medium' -and $winner.Origin -eq 'Primary' -and
        $order[$winner.SourceInput-2] -eq $feed) 'prefer the latest precise source when a daily cache omits v2 severity'
    Confirm-Reference ($resolved.Summary.Conflicts -eq 0 -and $resolved.Summary.Revisions -eq 4 -and
        $resolved.Summary.Duplicates -eq 2) 'order-independent revision and duplicate counts'
}
$unequal=Import-MsDefenderExposure @settings -NvdPath $older,$daily
$dissent=([IO.File]::ReadAllText($unequal.JsonReport)|ConvertFrom-Json).Exposure.Nvd.Rows[4]
Confirm-Reference ($dissent.State -eq 'Conflict' -and $null -eq $dissent.Score) 'differing clock precision cannot break a tie'
$newer=New-Source 'late.json' ($raw.Replace('2026-02-13T04','2026-02-13T12').Replace('5.5','3.2'))
$revised=Import-MsDefenderExposure @settings -NvdPath $feed,$daily,$newer
$late=([IO.File]::ReadAllText($revised.JsonReport)|ConvertFrom-Json).Exposure.Nvd.Rows[4]
Confirm-Reference ($late.State -eq 'Conflict' -and $null -eq $late.Score) 'a matching precise source cannot erase a contradictory daily entry'
# Reordering a set of weakness codes or equally ranked sources cannot
# change a result. Multiple contradictory ratings need no second file.
$codesOne=New-Source 'one-order.json' ($small.Replace('["CWE-20"]','["CWE-20","CWE-79"]'))
$codesTwo=New-Source 'other-order.json' ($small.Replace('["CWE-20"]','["CWE-79","CWE-20","CWE-79"]'))
foreach ($order in @(@($codesOne,$codesTwo),@($codesTwo,$codesOne))) {
    $outcome=Import-MsDefenderExposure @settings -NvdPath $order
    $resolved=([IO.File]::ReadAllText($outcome.JsonReport)|ConvertFrom-Json).Exposure.Nvd
    Confirm-Reference ($resolved.Summary.Conflicts -eq 0 -and $resolved.Rows[5].Score -eq 7.1 -and
        $resolved.Rows[5].Weaknesses -eq 'CWE-20, CWE-79') 'weakness-list set equivalence'
}
foreach ($priority in @('Primary','Secondary')) {
    $duo=$raw.Replace('"Secondary"',('"'+$priority+'"')).Replace('"Primary"',('"'+$priority+'"'))
    $inverted=$duo.Replace('7.1','TEMP').Replace('9.2','7.1').Replace('TEMP','9.2')
    foreach ($candidate in $duo,$inverted) {
        $tie=New-Source 'rating-tie.json' $candidate
        $outcome=Import-MsDefenderExposure @settings -NvdPath $tie
        $detail=([IO.File]::ReadAllText($outcome.JsonReport)|ConvertFrom-Json).Exposure.Nvd
        $rating=$detail.Rows[0]
        Confirm-Reference ($detail.Summary.Conflicts -eq 1 -and $detail.Summary.MetricConflicts -eq 1 -and
            $rating.State -eq 'Conflict' -and $rating.SourceInput -eq 2 -and $rating.Version -eq '4.0' -and
            $null -eq $rating.Score -and $null -eq $rating.Severity -and $null -eq $rating.Vector) 'same-tier rating conflicts'
    }
}
$united=New-Source 'consensus.json' ($duo.Replace('7.1','9.2').Replace('"HIGH"','"CRITICAL"'))
$agreement=Import-MsDefenderExposure @settings -NvdPath $united
$agree=([IO.File]::ReadAllText($agreement.JsonReport)|ConvertFrom-Json).Exposure.Nvd
Confirm-Reference ($agree.Summary.Conflicts -eq 0 -and $agree.Rows[0].Score -eq 9.2) 'matching co-primary ratings'
$alternative=New-Source 'alternate-text.json' ($small.Replace('Cached advisory','Other text'))
foreach ($order in @(@($cache,$alternative),@($alternative,$cache))) {
    $outcomeText=Import-MsDefenderExposure @settings -NvdPath $order -IncludeAdvisoryText
    $shown=([IO.File]::ReadAllText($outcomeText.JsonReport)|ConvertFrom-Json).Exposure.Nvd
    $outcomeHidden=Import-MsDefenderExposure @settings -NvdPath $order
    $hidden=([IO.File]::ReadAllText($outcomeHidden.JsonReport)|ConvertFrom-Json).Exposure.Nvd
    Confirm-Reference ($shown.Rows[5].Score -eq 7.1 -and $hidden.Rows[5].Score -eq 7.1 -and
        $shown.Summary.Conflicts -eq 0 -and $hidden.Summary.Conflicts -eq 0) 'text preference must not change ratings'
    Confirm-Reference ($shown.Rows[5].TextConflict -and $null -eq $shown.Rows[5].Description -and
        $shown.Summary.TextConflicts -eq 1 -and -not $hidden.Rows[5].TextConflict) 'flag and withhold contradictory optional text'
}
$escapes=$small.Replace('Cached advisory','Cached \u00e9 \" \/ \uD834\uDD1E \tX\nY').Replace('7.1','71e-1').Replace('"Weaknesses":null','"Weaknesses":null,"other":[false,true,null,{},[],0.1,-3.45e+2]')
$escaped=New-Source 'unicode.json' ((' '*32765)+$escapes+"`n  ")
$unicodeReport=Import-MsDefenderExposure @settings -NvdPath $escaped -IncludeAdvisoryText
$decodedString=([IO.File]::ReadAllText($unicodeReport.JsonReport)|ConvertFrom-Json).Exposure.Nvd.Rows[5]
$expectedText='Cached '+[char]233+' " / '+[char]::ConvertFromUtf32(119070)+' '+[char]9+'X'+[char]10+'Y'
Confirm-Reference ($decodedString.Description -ceq $expectedText -and $decodedString.Score -eq 7.1) 'valid escapes, exponents, whitespace and split buffer'
Confirm-Reference ($co.Summary.DisputedRows -eq 2 -and $co.Summary.Revisions -eq 1 -and $co.Summary.Duplicates -eq 1) 'complete conflicting input count'
$default=Import-MsDefenderExposure @settings
Confirm-Reference ([IO.File]::ReadAllText($default.JsonReport) -notmatch '"NvdScore"|"Nvd"\s*:') 'preserve unenhanced report'
foreach ($invalid in @(
    $small.Replace('"recordCount":2','"recordCount":1')
    $small.Replace('"recordCount":2','"recordCount":2,"recordCount":2')
    $small.Replace('7.1','-1e-400')
    $small.Replace('7.1','10.0000000000000001')
    $small.Replace('7.1','7.11')
    $small.Replace('"recordCount":2','"recordCount":2.0000000000000001')
    $small.Replace('7.1','-0.1')
    $small.Replace('7.1','"10"')
    $small.Replace('2026-02-11','2026-02-29')
    $small.Replace('2026-02-11','2025-02-11')
    $small.Replace('"HIGH"','"NOTE"')
    $small.Replace('CVE-2099-0016','unknown_value')
    $raw.Replace('"resultsPerPage":6','"resultsPerPage":5')
    $raw.Replace('"baseScore":9.2','"baseScore":20')
    $raw.Replace('"baseScore":9.2','"baseScore":9.2,"BaseScore":4')
    $raw.Replace('"version":"4.0"','"version":"3.1"')
    $raw.Substring(0,$raw.Length-1)
    ($raw+'}')
    $raw.Replace(',"vulnerabilities":','}{"vulnerabilities":')
    $small.Replace('7.1','07.1')
    $small.Replace('7.1','7.')
    $small.Replace('7.1','+7.1')
    $small.Replace('7.1','7e')
    $small.Replace('7.1','NaN')
    $small.Replace('7.1','7e9999')
    $small.Replace('7.1','7/*a*/')
    $small.Replace('7.1','7.1,')
    $small.Replace('7.1','7.1,"Base\u0053core":8.4')
    $small.Replace('7.1','7.1,"a":"\uD844"')
    $small.Replace('7.1','7.1,"a":"\uD844\u0021"')
    $small.Replace('7.1','7.1,"a":"\uDC01"')
    $small.Replace('7.1','7.1,"a":"\o"')
    $small.Replace('7.1','7.1,"a":"\uXYZ0"')
    $small.Replace('7.1',('7.1,"a":"'+[char]10+'"'))
    $small.Replace('7.1',('7.1,"a":'+('['*51)+'0'+(']'*51)))
    $small.Replace('7.1',('7.1,"a":['+('0,'*65536)+'1]'))
    $small.Replace('7.1',('7.1,"a":"'+('x'*(2MB+1))+'"'))
    $small.Replace('7.1',('7.1,"'+('k'*257)+'":true'))
    $small.Replace('7.1','7.1,"a":True')
    $small.Replace('7.1','7.1,"a":nUll')
    $small.Replace('7.1','7.1,"a":[1,]')
    $small.Replace('7.1','7.1,"a":{"foo":true,}')
    $small.Replace('7.1','7.1,"a":{}{}')
    ($small+'[]')
    $raw.Substring(0,$raw.Length-2)
    '{"ref":[]}'
)) {
    $rejected=$false
    try { Import-MsDefenderExposure @settings -NvdPath (New-Source 'invalid.json' $invalid)|Out-Null }
    catch { $rejected=$_.Exception.Message -like '*NVD*' }
    Confirm-Reference $rejected 'invalid data rejected without a partial report'
}
$spaced=New-Source 'space.json' ($raw.Replace('"Rejected"','" Rejected "'))
$withdrawn=Import-MsDefenderExposure @settings -NvdPath $spaced
$status=([IO.File]::ReadAllText($withdrawn.JsonReport)|ConvertFrom-Json).Exposure.Nvd.Rows[2]
Confirm-Reference ($status.State -eq 'Rejected' -and $null -eq $status.Score) 'padded withdrawn status'
# Windows PowerShell may discard an incomplete final multibyte character.
foreach ($suffix in @([byte[]]@(0xc2),[byte[]]@(0xe2,0x82),[byte[]]@(0xf0,0x90,0x80))) {
    foreach ($extension in '.json','.json.gz') {
        $incomplete=Join-Path $dir ('incomplete'+$extension)
        $sink=[IO.File]::Create($incomplete)
        if ($extension -eq '.json.gz') { $sink=[IO.Compression.GZipStream]::new($sink,[IO.Compression.CompressionMode]::Compress) }
        try {
            $content=[byte[]]([Text.Encoding]::UTF8.GetBytes($raw.PadRight(32768))+$suffix)
            $sink.Write($content,0,$content.Length)
        } finally { $sink.Dispose() }
        $failed=$false
        try { Import-MsDefenderExposure @settings -NvdPath $incomplete | Out-Null }
        catch { $failed=$_.Exception.Message -like '*NVD*' }
        Confirm-Reference $failed 'incomplete UTF-8 suffix'
    }
}
# A valid JSON body is insufficient if gzip integrity could not be established.
$checkedFeed=[IO.File]::ReadAllBytes($feed)
$truncated=[byte[]]$checkedFeed.Clone()
$truncated[$truncated.Length-8]=$truncated[$truncated.Length-8] -bxor 1
$changedLength=[byte[]]$checkedFeed.Clone()
$changedLength[$changedLength.Length-4]=$changedLength[$changedLength.Length-4] -bxor 1
$other=New-Source 'other-data.json.gz' ($raw.Replace('9.2','6.7'))
$shortPart=New-Source 'short.json.gz' ($raw.Substring(0,50))
$longPart=New-Source 'long.json.gz' ($raw.Substring(50))
foreach ($invalidBytes in @(
    ([byte[]]$checkedFeed[0..($checkedFeed.Length-9)]),
    ([byte[]]($checkedFeed+$checkedFeed)),
    ([byte[]]($checkedFeed+[IO.File]::ReadAllBytes($other))),
    ([byte[]]([IO.File]::ReadAllBytes($shortPart)+[IO.File]::ReadAllBytes($longPart))),
    ([byte[]]($checkedFeed+@(0,0))),
    $truncated,$changedLength
)) {
    $damaged=Join-Path $dir 'invalid-data.json.gz'
    [IO.File]::WriteAllBytes($damaged,$invalidBytes)
    $failed=$false
    try { Import-MsDefenderExposure @settings -NvdPath $damaged | Out-Null }
    catch { $failed=$_.Exception.Message -like '*NVD*' }
    Confirm-Reference $failed 'single complete gzip member with valid trailer required'
}
$book=Export-MsDefenderWorkbook -ReportPath $reversed.JsonReport -OutputPath (Join-Path $dir 'enriched.xlsx')
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try { $tabs=([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name } finally { $reader.Dispose() }
    foreach ($tab in 'NvdSummary','NvdSources','NvdAdvisories') {
        Confirm-Reference ($tabs -contains $tab) "worksheet $tab"
    }
} finally { $zip.Dispose() }
foreach ($pair in @(@($outcomeText,'nvd-prose'),@($outcome,'nvd-ratings'),@($verified,'nvd-verified'),@($report,'nvd'),@($reversed,'nvd-text'),@($conflicting,'nvd-conflict'))) {
    [IO.File]::Copy($pair[0].HtmlReport,(Join-Path $OutputRoot ($pair[1]+'.html')),$true)
    [IO.File]::Copy($pair[0].JsonReport,(Join-Path $OutputRoot ($pair[1]+'.json')),$true)
}
Write-Host "[PASS] $checks NVD feed, cache, conflict and coverage checks."
