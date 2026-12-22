#Requires -Version 5.1
# Fabricated saved rows only. No account, endpoint or remote service is used.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('saved-rows-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Check-SavedRows([bool]$Pass,[string]$Case) {
    if (!$Pass) {throw "Saved row check failed for $Case"}
    $script:checks++
}
function New-LocalRows([string]$Name,[string]$Text) {
    $target=Join-Path $dir $Name
    if ($Name.EndsWith('.gz') -and !$Text.Length) {
        # .NET Framework's GZipStream can emit zero bytes when nothing is
        # written. Exercise a complete empty gzip member on every host.
        [IO.File]::WriteAllBytes($target,[byte[]]@(31,139,8,0,0,0,0,0,0,255,3,0,0,0,0,0,0,0,0,0))
    } elseif ($Name.EndsWith('.gz')) {
        $stream=[IO.Compression.GZipStream]::new([IO.File]::Create($target),[IO.Compression.CompressionMode]::Compress)
        $writer=[IO.StreamWriter]::new($stream)
        try { $writer.Write($Text) } finally { $writer.Dispose() }
    } else { [IO.File]::WriteAllText($target,$Text) }
    $target
}
Check-SavedRows ((Get-Command Import-MsDefenderRemediation).Parameters.ContainsKey('HuntingPath')) 'optional saved hunting input'
$a=New-LocalRows 'facts.jsonl' @'
{"DeviceId":"d1","DeviceName":"Lab","SoftwareVendor":"V","SoftwareName":"Suite","SoftwareVersion":"1","CveId":"CVE-2099-0011","FirstSeenTimestamp":"2026-02-01","LastSeenTimestamp":"2026-03-01","Severity":"Low"}
{"DeviceId":"d2","SoftwareVendor":"V","SoftwareName":"App","SoftwareVersion":"2","CveId":"CVE-2099-0012","FirstSeenTimestamp":"2026-03-01","LastSeenTimestamp":"2026-03-01"}
'@
$options=@{Path=$a;Baseline='2026-02-01';AsOf='2026-03-01';OutputPath=$dir}
$batch=@'
{"RecordType":"Cve","CveId":"CVE-2099-0011","EpssScore":0.99,"IsExploitAvailable":true,"PublishedDate":"2025-01-01","LastModifiedTime":"2026-02-01","VulnerabilityDescription":"PRIVATE-FREE-TEXT"}
{"CveId":"CVE-2099-0112","PublishedDate":"2026-03-01"}
{"CveId":"CVE-2099-0012","LastModifiedTime":"2026-03-01T22:59:59-02:00"}
{"RecordType":"DeviceUsers","DeviceId":"d1","LoggedOnUsers":"PRIVATE-FIRST-NAME","LastModifiedTime":"2026-03-01T02:00:00Z"}
{"DeviceId":"d2","LoggedOnUsers":[{"AccountName":"PRIVATE-SECOND-NAME"}],"LastModifiedTime":"2026-03-02"}
{"DeviceId":"PRIVATE-UNKNOWN-ID","LoggedOnUsers":[]}
{"RecordType":"Inventory","DeviceId":"D1","SoftwareVendor":"v","SoftwareName":"suite","SoftwareVersion":"1","EndOfSupportStatus":"EOS","EndOfSupportDate":"2026-01-01"}
{"DeviceId":"d2","SoftwareVendor":"V","SoftwareName":"App","SoftwareVersion":"2","EndOfSupportDate":"2027-01-01","SoftwareFirstSeenTimestamp":"2026-02-12"}
{"RecordType":"Inventory","DeviceId":"d1","SoftwareName":"Suite","SoftwareVendor":"V","SoftwareVersion":"OTHER","EndOfSupportDate":"2025-05-01"}
{"DeviceId":"PRIVATE-UNMATCHED","SoftwareName":"PRIVATE-SOFTWARE","EndOfSupportStatus":"EOS"}
{"RecordType":"Inventory","DeviceId":"d1","SoftwareName":"Suite","SoftwareVendor":"V","SoftwareVersion":"1","EndOfSupportDate":"2027-01-01","LastModifiedTime":"2026-03-02"}
{"RecordType":"Inventory","DeviceId":"d2","SoftwareName":"App","SoftwareVersion":"2","SoftwareVendor":"V","EndOfSupportStatus":""}
'@
$inputFile=New-LocalRows 'AdvancedHunting_Current.json.gz' $batch
$envelope='{"@odata.context":"PRIVATE-CONTEXT","schema":[{"name":"DeviceId","type":"String"},{"name":"LoggedOnUsers","type":"Dynamic"}],"results":[{"DeviceId":"d1","LoggedOnUsers":["PRIVATE-GRAPH"]}]}'
$graph=New-LocalRows 'graph.json' $envelope
$blank=New-LocalRows 'empty.json.gz' ''
$plain=New-LocalRows 'empty.json' '[]'
$counted=New-LocalRows 'value.json' '{"@odata.count":1,"value":[{"CveId":"CVE-2099-0012"}]}'
$result=Import-MsDefenderRemediation @options -HuntingPath $inputFile,$graph,$blank,$plain,$counted -FullCsv
$json=[IO.File]::ReadAllText($result.JsonReport)
$report=(ConvertFrom-Json -InputObject $json).Remediation
$source=$report.Inputs[1]
Check-SavedRows ($report.Inputs.Count -eq 6 -and $source.Kind -ceq 'Hunting' -and $source.Layout -ceq 'Rows' -and
    $source.Sha256 -ceq (Get-FileHash -LiteralPath $inputFile).Hash -and $source.Rows -eq 12) 'separate bundle identity'
Check-SavedRows ($source.InventoryRows -eq 6 -and $source.SoftwareRows -eq 2 -and $source.UndatedInventory -eq 1 -and
    $source.UnmatchedInventory -eq 2 -and $source.LaterInventory -eq 1 -and $source.EmptyInventory -eq 1) 'exact software tuple and time scope'
Check-SavedRows ($source.AdvisoryRows -eq 3 -and $source.MatchedAdvisories -eq 1 -and $source.LaterAdvisories -eq 1) 'catalog coverage and UTC dates'
Check-SavedRows ($source.DeviceUserRows -eq 3 -and $source.MatchedDeviceRows -eq 1 -and $source.LaterDeviceRows -eq 1) 'device coverage only'
Check-SavedRows ($report.Inputs[2].Layout -ceq 'Results' -and $report.Inputs[2].MatchedDeviceRows -eq 1 -and
    !$report.Inputs[3].Rows -and $report.Inputs[4].Layout -ceq 'Array' -and $report.Inputs[5].Layout -ceq 'Value') 'saved response containers'
Check-SavedRows ($report.Summary.Devices -eq 2 -and $report.Summary.AssessmentRows -eq 2 -and $report.Summary.SoftwareRows -eq 2 -and
    $report.Summary.Installations -eq 2 -and $report.Summary.EndedInstallations -eq 1) 'only assessed installations enter the review'
Check-SavedRows ($null -eq $report.Findings[0].Epss -and !$report.Summary.ExploitReported -and $report.Scores -ceq 'Not supplied') 'independent references only'
foreach ($file in $result.JsonReport,$result.HtmlReport,$result.FindingsCsv) {
    Check-SavedRows (![IO.File]::ReadAllText($file).Contains('PRIVATE-')) 'no accounts, raw metadata or unassessed devices'
}
$null=Export-MsDefenderDashboard -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'again.html')
$book=Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'evidence.xlsx')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $matched=$false
    foreach($part in $archive.Entries) {
        $reader=[IO.StreamReader]::new($part.Open())
        try {$xml=$reader.ReadToEnd()} finally {$reader.Dispose()}
        if ($xml.Contains('PRIVATE-')) {throw 'Private fields in workbook'}
        if ($xml.Contains('MatchedAdvisories') -and $xml.Contains('UndatedInventory') -and $xml.Contains($source.Sha256)) {$matched=$true}
    }
    Check-SavedRows $matched 'workbook input accounting'
} finally {$archive.Dispose()}
function Reject-HuntingRows([string]$Text,[string]$Token,[string]$Label) {
    $why=$false
    try {
        $path=New-LocalRows 'broken.json' $Text
        Import-MsDefenderRemediation @options -HuntingPath $path|Out-Null
    } catch { $why=$_.Exception.Message -like "*$Token*" }
    Check-SavedRows $why "refuse $Label"
}
Reject-HuntingRows ($envelope.Replace('{"@odata.context"', '{"@odata.nextLink":"private","@odata.context"')) 'pagination' 'next page'
Reject-HuntingRows ($envelope.Replace('{"@odata.context"', '{"@odata.count":2,"@odata.context"')) 'OData' 'incomplete rows'
Reject-HuntingRows ($envelope.Replace('"name":"LoggedOnUsers"','"name":"Other"')) 'declared schema' 'wrong projection'
Reject-HuntingRows ($envelope.Replace('"name":"LoggedOnUsers"','"name":"deviceid"')) 'unique typed' 'duplicate schema'
Reject-HuntingRows ($envelope.Replace('"results":','"value":[],"results":')) 'ambiguous' 'multiple collections'
Reject-HuntingRows ($envelope.Replace('"results":','"error":{"message":"unavailable"},"results":')) 'complete saved' 'response error'
Reject-HuntingRows '{"DeviceId":"d1","LoggedOnUsers":[],"SoftwareName":"Suite"}' 'ambiguous' 'multiple record classes'
Reject-HuntingRows '{"RecordType":"Unrecognized","CveId":"CVE-2099-0011"}' 'ambiguous' 'unknown class'
Reject-HuntingRows '{"CveId":"CVE-2099-0011","cveid":"CVE-2099-0012"}' 'repeated' 'key casing'
Reject-HuntingRows '{"RecordType":"DeviceUsers","CveId":"CVE-2099-0011"}' 'ambiguous' 'conflicting explicit record'
Reject-HuntingRows '{"CveId":"CVE-2099-0011","LastModifiedTime":"2026-02-29"}' 'date' 'invalid day'
Reject-HuntingRows '{"CveId":"CVE-2099-0011","EventType":"change"}' 'complete saved' 'delta observation'
foreach ($name in 'MatchedAdvisories','Layout','UndatedInventory','Rows','SoftwareRows','HiddenText') {
    $received=ConvertFrom-Json -InputObject $json
    $row=$received.Remediation.Inputs[1]
    if ($name -eq 'HiddenText') { $row|Add-Member NoteProperty HiddenText 'PRIVATE-HIDDEN' }
    elseif ($name -eq 'Layout') { $row.Layout='Other' }
    else { $row.$name+=10 }
    $altered=New-LocalRows 'edited.json' (ConvertTo-Json -InputObject $received -Compress -Depth 20)
    $why=$false
    try { Export-MsDefenderWorkbook -ReportPath $altered -OutputPath (Join-Path $dir ('denied-'+$name+'.xlsx'))|Out-Null }
    catch { $why=$_.Exception.Message -like '*Invalid remediation*' }
    Check-SavedRows $why "refuse inconsistent saved $name"
}
$countsOnly=Import-MsDefenderRemediation @options -HuntingPath $graph
$coverageOnly=[IO.File]::ReadAllText($countsOnly.JsonReport)
$null=Export-MsDefenderDashboard -ReportPath $countsOnly.JsonReport -OutputPath (Join-Path $dir 'counts.html')
foreach ($variant in 'Kind','Assessments','Reference','FakeModel','NoInstallation','FutureSoftware') {
    $text=if ($variant -eq 'NoInstallation') { $coverageOnly } else { $json }
    $item=ConvertFrom-Json -InputObject $text
    $review=$item.Remediation
    $file=$review.Inputs[1]
    switch ($variant) {
        'Kind' {
            $file.Kind='Software'
            $file.Rows=$file.SoftwareRows
            $file.Layout='PRIVATE-TEXT'
            $file|Add-Member NoteProperty LoggedOnUsers 'PRIVATE-NAME'
        }
        'Assessments' { $review.Inputs[0]|Add-Member NoteProperty Layout 'PRIVATE-TEXT' }
        'Reference' { $review.Reference|Add-Member NoteProperty LoggedOnUsers 'PRIVATE-NAME' }
        'FakeModel' { $review.Reference.EpssModel='fake' }
        'NoInstallation' {
            $file.MatchedDeviceRows=0
            $file.DeviceUserRows=0
            $file.SoftwareRows=1
            $file.InventoryRows=1
            $review.Summary.SoftwareRows=1
        }
        'FutureSoftware' {
            $file.Rows++
            $file.InventoryRows++
            $file.SoftwareRows++
            $review.Summary.SoftwareRows++
            $review.Summary.FutureSoftware++
        }
    }
    $modified=New-LocalRows 'relabelled.json' (ConvertTo-Json -InputObject $item -Compress -Depth 20)
    foreach ($format in 'xlsx','html') {
        $target=Join-Path $dir "denied-$variant.$format"
        $rejected=$false
        try {
            if ($format -eq 'xlsx') { Export-MsDefenderWorkbook -ReportPath $modified -OutputPath $target|Out-Null }
            else { Export-MsDefenderDashboard -ReportPath $modified -OutputPath $target|Out-Null }
        } catch { $rejected=$_.Exception.Message -like '*Invalid remediation*' }
        Check-SavedRows ($rejected -and !(Test-Path -LiteralPath $target)) "reject $variant before writing $format"
    }
}
Copy-Item -LiteralPath $countsOnly.JsonReport -Destination (Join-Path $OutputRoot 'saved-counts.json') -Force
$padded=New-LocalRows 'saved-union.json' @'
{"schema":[{"name":"RecordType","type":"String"},{"name":"CveId","type":"String"},{"name":"DeviceId","type":"String"},{"name":"SoftwareName","type":"String"},{"name":"SoftwareVendor","type":"String"},{"name":"SoftwareVersion","type":"String"},{"name":"ProductCodeCpe","type":"String"},{"name":"EndOfSupportDate","type":"DateTime"},{"name":"LoggedOnUsers","type":"Dynamic"},{"name":"Timestamp","type":"DateTime"},{"name":"LastModifiedTime","type":"DateTime"}],"results":[
{"RecordType":"Cve","CveId":"CVE-2099-0011","DeviceId":null,"SoftwareName":null,"LoggedOnUsers":null,"Timestamp":"2026-03-02"},
{"RecordType":"DeviceUsers","CveId":null,"DeviceId":"d1","SoftwareName":null,"LoggedOnUsers":null,"Timestamp":"2026-03-01T22:30:00-03:00"},
{"RecordType":"Inventory","CveId":null,"DeviceId":"d2","SoftwareName":"App","SoftwareVendor":"V","SoftwareVersion":"2","LoggedOnUsers":null,"EndOfSupportDate":"2024-02-01","Timestamp":"2026-03-02","LastModifiedTime":"2026-02-01"},
{"CveId":null,"DeviceId":"d2","SoftwareName":"App","SoftwareVendor":"V","SoftwareVersion":"2","LoggedOnUsers":null,"ProductCodeCpe":"PRIVATE-ID","EndOfSupportDate":null},
{"RecordType":"Inventory","CveId":null,"DeviceId":"d1","SoftwareName":"Suite","SoftwareVendor":"V","SoftwareVersion":"1","LoggedOnUsers":null,"EndOfSupportDate":"2026-02-01","Timestamp":"2026-03-02T00:01:00+01:00"}]}
'@
$paddedFiles=Import-MsDefenderRemediation @options -HuntingPath $padded
$combined=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($paddedFiles.JsonReport))).Remediation
$coverage=$combined.Inputs[-1]
Check-SavedRows ($coverage.Rows -eq 5 -and $coverage.LaterInventory -eq 1 -and $coverage.LaterAdvisories -eq 1 -and
    $coverage.LaterDeviceRows -eq 1 -and !$coverage.MatchedDeviceRows -and !$coverage.MatchedAdvisories) 'null-padded results use the latest observed UTC day'
Check-SavedRows ($coverage.EmptyInventory -eq 1 -and $coverage.SoftwareRows -eq 1 -and !$coverage.UndatedInventory -and
    $combined.Summary.Installations -eq 1 -and $combined.Summary.EndedInstallations -eq 1) 'an identifier alone cannot add an installation'
$null=Export-MsDefenderDashboard -ReportPath $paddedFiles.JsonReport -OutputPath (Join-Path $dir 'padded.html')
$alias=New-LocalRows 'aliases.jsonl' @'
{"DeviceId":"d1","SoftwareVendor":"V","SoftwareName":"Suite","SoftwareVersion":"1","CveId":"CVE-2099-0011","FirstSeenTimestamp":"2026-02-01","LastSeenTimestamp":"2026-03-01"}
{"DeviceId":"d1","SoftwareVendor":"V","SoftwareName":"SUITE","SoftwareVersion":"1","CveId":"CVE-2099-0011","FirstSeenTimestamp":"2026-02-01","LastSeenTimestamp":"2026-03-01"}
{"DeviceId":"d1","SoftwareVendor":"V|2","SoftwareName":"Suite","SoftwareVersion":"1","CveId":"CVE-2099-0011","FirstSeenTimestamp":"2026-02-01","LastSeenTimestamp":"2026-03-01"}
'@
$join=New-LocalRows 'join.json' @'
{"DeviceId":"d1","SoftwareVendor":"v","SoftwareName":"suite","SoftwareVersion":"1","EndOfSupportDate":"2025-01-02"}
{"DeviceId":"d1","SoftwareVendor":"V","SoftwareName":"2|Suite","SoftwareVersion":"1","EndOfSupportDate":"2025-01-02"}
'@
$alternative=@{}+$options
$alternative.Path=$alias
$collision=Import-MsDefenderRemediation @alternative -HuntingPath $join
$ambiguous=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($collision.JsonReport))).Remediation
Check-SavedRows (!$ambiguous.Summary.SoftwareRows -and $ambiguous.Inputs[1].AmbiguousInventory -eq 1 -and
    $ambiguous.Inputs[1].UnmatchedInventory -eq 1) 'case-folded ambiguity and delimiter collisions do not join'
$incomplete=New-LocalRows 'incomplete.jsonl' @'
{"DeviceId":"d1","SoftwareVendor":"V","SoftwareName":"Suite","CveId":"CVE-2099-0011","FirstSeenTimestamp":"2026-02-01","LastSeenTimestamp":"2026-03-01"}
{"DeviceId":"d2","SoftwareName":"App","SoftwareVersion":"2","CveId":"CVE-2099-0012","FirstSeenTimestamp":"2026-03-01","LastSeenTimestamp":"2026-03-01"}
'@
$incompleteInventory=New-LocalRows 'incomplete-products.jsonl' @'
{"DeviceId":"d1","SoftwareVendor":"V","SoftwareName":"Suite","SoftwareVersion":" ","EndOfSupportDate":"2025-01-02"}
{"DeviceId":"d2","SoftwareVendor":null,"SoftwareName":"App","SoftwareVersion":"2","EndOfSupportDate":"2025-01-02"}
'@
$alternative.Path=$incomplete
$missing=Import-MsDefenderRemediation @alternative -HuntingPath $incompleteInventory
$excluded=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($missing.JsonReport))).Remediation
Check-SavedRows (!$excluded.Summary.SoftwareRows -and $excluded.Inputs[1].UnmatchedInventory -eq 2) 'partial identities stay unmatched'
Reject-HuntingRows '{"DeviceId":"d1","SoftwareName":"Suite","@odata.deltaLink":"PRIVATE"}' 'complete saved' 'single delta row'
Reject-HuntingRows '[{"DeviceId":"d1","LoggedOnUsers":[],"@odata.deltaLink":"PRIVATE"}]' 'complete saved' 'array delta row'
Reject-HuntingRows '{"RecordType":"Cve","CveId":"CVE-2099-0011","Timestamp":"invalid"}' 'date' 'invalid observation date'
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'saved-hunting.html') -Force
Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot 'saved-hunting.json') -Force
Write-Host "[PASS] $checks saved hunting checks."
