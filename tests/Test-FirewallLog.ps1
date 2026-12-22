#Requires -Version 5.1
# Synthetic W3C-style Windows Firewall records. Never touch a live policy or log.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Confirm-Firewall([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Saved firewall evidence failed for $Case"}
    $checks.Add($Case)
}
function Save-Log([string]$Name,[string]$Content) {
    $file=Join-Path $dir $Name
    [IO.File]::WriteAllText($file,$Content)
    $file
}
$fields='date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info'
$header='#Fields: '+$fields+' path pid'
$datagram='2025-03-16 20:05:20 DROP UDP 192.0.2.4 198.51.100.70 51012 53 73 - - - - - - - RECEIVE 521'
$packet='2025-03-16 20:05:21 ALLOW TCP 192.0.2.4 203.0.113.8 0 65535 0 S 4294967295 0 1024 - - - SEND 0'
$control='2025-03-16 20:05:22 DROP ICMPV6 fe80::1%12 2001:db8:0:1::1 - - 110 - - - - 128 0 - RECEIVE 42'
$loss='2025-03-16 20:05:23 INFO-EVENTS-LOST - - - - - - - - - - - - 35 -'
$lines=@(
    '#Version: 1.5','#Software: private-header','#Time Format: Local',$header,'',
    $datagram,$packet,$control,$loss,($datagram -replace ' ','   '),
    '#Time Format: UTC',('#Fields: protocol action time date '+$fields.Substring('date time action protocol '.Length)+' path'),
    'TCP DROP 10:11:12 2025-03-17 203.0.113.2 192.0.2.2 8080 91 100 A 1 4 800 - - note SEND',
    '#Version: 1.0',('#Fields: '+$fields), '2025-03-18 00:01:03 ALLOW UDP 198.51.100.7 192.0.2.11 8080 7000 150 - - - - - - -'
)
$plain=$lines -join [environment]::NewLine
$src=Save-Log 'sample-private.log' $plain
$again=Save-Log 'earlier.log.old' $plain
$invalid=@(
    $packet,($header+' pid'),$packet,$header,
    $datagram.Replace('51012','65536'),$datagram.Replace('192.0.2.4','192.0.2.444'),
    $datagram.Replace('2025-03-16','2025-02-29'),$datagram.Replace(' DROP ','  '),
    $packet.Replace('4294967295','4294967296'),$datagram.Replace('RECEIVE','OUTER'),
    $control.Replace('fe80::1%12','30001::00'),$loss.Replace('35','unknown'),
    'untrusted incomplete source line',($header+' unsupported-column'),$datagram,
    '#Time Format: GMT',$header,$packet
) -join [environment]::NewLine
$broken=Save-Log 'partial.log' $invalid
$empty=Save-Log 'empty.log' '#Version: 1.5'
$report=Import-MsDefenderFirewallLog -Path $src,$again,$broken,$empty -OutputPath $dir -SourceHost 'firewall-example'
Copy-Item -LiteralPath $report.JsonReport -Destination (Join-Path $OutputRoot 'firewall.json') -Force
Copy-Item -LiteralPath $report.HtmlReport -Destination (Join-Path $OutputRoot 'firewall.html') -Force
$raw=[IO.File]::ReadAllText($report.JsonReport)
$record=$raw|ConvertFrom-Json
$log=$record.FirewallLog
Confirm-Firewall ($record.ReportMetadata.Kind -ceq 'Firewall' -and $log.Sources.Count -eq 4) 'ordered inputs'
# Saved text escapes backslashes, so look for the unique folder name.
Confirm-Firewall ($raw -notmatch 'private-header|untrusted incomplete|unsupported-column' -and
    $raw.IndexOf([IO.Path]::GetFileName($dir),[StringComparison]::OrdinalIgnoreCase) -lt 0) 'no raw header, path or malformed payload'
Confirm-Firewall ($log.Sources[0].Sha256 -ceq (Get-FileHash -LiteralPath $src).Hash -and $log.Sources[0].Bytes -eq (Get-Item -LiteralPath $src).Length) 'source digest'
Confirm-Firewall ($log.Sources[1].DuplicateOf -eq 1 -and $log.Sources[1].Status -ceq 'Duplicate') 'duplicate bytes do not multiply counters'
Confirm-Firewall ($log.Sources[0].Lines -eq 16 -and $log.Sources[0].Records -eq 6 -and $log.Sources[0].LossMarkers -eq 1) 'source record accounting'
Confirm-Firewall ($log.Sources[2].Records -eq 1 -and $log.Sources[3].Status -ceq 'Empty') 'unsupported evidence and empty source'
Confirm-Firewall ($log.Rows.Count -eq 7 -and $log.Rows[0].Line -eq 6 -and $log.Rows[0].Clock -ceq 'Local') 'physical line and local time'
Confirm-Firewall ($log.Rows[0].SourcePort -eq 51012 -and $log.Rows[0].DestinationPort -eq 53 -and $log.Rows[0].Pid -eq 521) 'ports and pid'
Confirm-Firewall ($log.Rows[1].SourcePort -eq 0 -and $log.Rows[1].PacketBytes -eq 0 -and $log.Rows[1].Pid -eq 0 -and $log.Rows[1].TcpSyn -eq 4294967295L) 'zero and upper bound'
Confirm-Firewall ($log.Rows[2].SourceIp -ceq 'fe80::1%12' -and $null -eq $log.Rows[2].SourcePort -and $log.Rows[2].IcmpType -eq 128) 'scoped IPv6 and ICMP'
Confirm-Firewall ($log.Rows[3].SourceIp -ceq '192.0.2.4' -and $log.Rows[3].Clock -ceq 'Local') 'whitespace'
Confirm-Firewall ($log.Rows[4].Timestamp -ceq '2025-03-17 10:11:12' -and $log.Rows[4].Clock -ceq 'UTC' -and $log.Rows[4].Info -ceq 'note') 'column reordering'
Confirm-Firewall ($log.Rows[4].Direction -ceq 'SEND' -and $null -eq $log.Rows[4].Pid -and $log.Rows[4].LayoutLine -eq 12) '17 columns'
Confirm-Firewall ($null -eq $log.Rows[5].Direction -and $null -eq $log.Rows[5].Pid -and $log.Rows[5].Clock -ceq 'Unspecified') '16 columns and header reset'
Confirm-Firewall ($log.Rows[6].SourceId -eq 3 -and $log.Rows[6].Clock -ceq 'GMT') 'rotate and recover from invalid header'
$lost=@($log.Issues | Where-Object Kind -eq 'INFO-EVENTS-LOST')
Confirm-Firewall ($lost.Count -eq 1 -and $lost[0].Line -eq 9 -and $lost[0].Reported -eq 35) 'lost-event marker separated'
Confirm-Firewall ($log.Issues.Count -eq 13 -and $log.Sources[2].Rejected -eq 12) 'account for all skipped data'
Confirm-Firewall (($log.Groups | Measure-Object -Property Records -Sum).Sum -eq 7) 'group denominator'
$cases=@(
    @(@{},7),@(@{Protocol='TCP'},3),@(@{Action='DROP';Direction='RECEIVE'},3),
    @(@{Protocol='UDP';Address='198.51.100.70'},2),@(@{Port=0},2),@(@{Port=8080},2),
    @(@{Address='FE80::1%12'},1),@(@{Address='*'},0),@(@{ProcessId=0},2),@(@{SourceId=3},1),
    @(@{Action='ALLOW';Direction='SEND';Port=65535;Protocol='tcp';Address='203.0.113.8'},2)
)
foreach ($case in $cases) {
    $p=$case[0]
    $rows=@(Get-MsDefenderFirewallEvent -ReportPath $report.JsonReport @p)
    Confirm-Firewall ($rows.Count -eq $case[1]) "filter $($checks.Count)"
}
foreach ($case in @('Rows','SourceIp','2001:::1'),@('Rows','DestinationPort',65536),@('Rows','SourcePort','2'),
    @('Rows','SourceIp','01.1.1.1'),@('Rows','Pid',4294967296L),@('Rows','PacketBytes',-1),
    @('Rows','Direction','UNKNOWN-DIR'),@('Rows','Line',8),@('Rows','LayoutLine',3),@('Rows','SourceId',2),
    @('Rows','Action','ALLOW'),@('Rows','Timestamp','2025-02-29 12:00:00'),@('Rows','Clock','UTC'),
    @('Issues','Reported',0),@('Issues','Line',6),@('Issues','Kind','Unknown'),@('Issues','SourceId',4),
    @('Sources','Records',4),@('Sources','Sha256','changed'),@('Sources','Comments',0),@('Sources','Lines',15),
    @('Sources','LossMarkers',0),@('Sources','File','../private.log'),@('Sources','Profiles','Private'),
    @('Headers','Kind','Unsupported'),@('Headers','Line',6),@('Groups','Records',20),@('Groups','Action','ALLOW')) {
    $changed=$raw|ConvertFrom-Json
    $changed.FirewallLog.($case[0])[0].($case[1])=$case[2]
    $blocked=$false
    $json=$changed|ConvertTo-Json -Depth 12 -Compress
    try { & (Get-Module MSDefender) {param($src) ConvertFrom-DefenderReportJson $src 'saved'} $json|Out-Null }
    catch { if ($_.Exception.Message -like '*Invalid firewall*') {$blocked=$true} else { throw } }
    Confirm-Firewall $blocked "corrupt $($case[0])/$($case[1])"
}
foreach ($kind in 'duplicate','identity','type','headers','counts','format','layers','suffix','origin') {
    $changed=$raw|ConvertFrom-Json
    $data=$changed.FirewallLog
    switch ($kind) {
        'duplicate' {$data.Sources[1].DuplicateOf=3}
        'identity' {$data.Rows[2].SourceIp='0300.0.2.1'}
        'type' {$data.Rows[4].Pid=88}
        'headers' {$data.Headers[2].Value=$data.Headers[2].Value+' action'}
        'counts' {$data.Sources[0].Records=@(6)}
        'format' {$data.Headers[2].Value=$null}
        'layers' {$data.Groups=@($data.Groups[0])}
        'suffix' {$data.Rows[5].Direction='SEND'}
        'origin' {$changed.ReportMetadata.FirewallOrigin='Active profiles'}
    }
    $blocked=$false
    $json=$changed|ConvertTo-Json -Depth 12 -Compress
    try { & (Get-Module MSDefender) {param($src) ConvertFrom-DefenderReportJson $src 'saved'} $json|Out-Null }
    catch { if ($_.Exception.Message -like '*Invalid firewall*') {$blocked=$true} else { throw } }
    Confirm-Firewall $blocked "reject $kind"
}
$failureDirectory=Join-Path $dir 'no-write'
$bad=Join-Path $dir 'invalid.log'
[IO.File]::WriteAllBytes($bad,[byte[]]@(239,187,191,255))
foreach ($invalid in @(@{Path=$bad},@{Path=$dir},@{Path='https://invalid.invalid/no.log'},@{FromActiveProfiles=$false})) {
    $blocked=$false
    try {Import-MsDefenderFirewallLog @invalid -OutputPath $failureDirectory|Out-Null} catch {$blocked=$true}
    Confirm-Firewall ($blocked -and -not [IO.Directory]::Exists($failureDirectory)) 'guard local evidence and explicit opt-in'
}
if ($env:OS -eq 'Windows_NT') {
    $saved=$env:OneDrive
    try {
        $env:OneDrive=$failureDirectory
        $blocked=$false
        $plan=@{Ticket='EXAMPLE-001';Decision='Investigate';Owner='Local fixture';Reason='Review private evidence';ReviewBy=[datetimeoffset]::UtcNow.AddDays(1)}
        try { New-MsDefenderReview @plan -ReportPath $report.JsonReport -OutputPath $failureDirectory |Out-Null }
        catch { if ($_.Exception.Message -like '*cloud sync folders*') { $blocked=$true } else {throw} }
        Confirm-Firewall ($blocked -and -not [IO.Directory]::Exists($failureDirectory)) 'refuse synced reviews before writing private JSON'
        $blocked=$false
        try {Import-MsDefenderFirewallLog -Path $src -OutputPath $failureDirectory|Out-Null} catch {$blocked=$true}
        Confirm-Firewall ($blocked -and -not [IO.Directory]::Exists($failureDirectory)) 'reject simulated synced destination'
    } finally { $env:OneDrive=$saved }
}
foreach ($key in 'Coverage','coverage') {
    $changed=$raw|ConvertFrom-Json
    $changed.FirewallLog|Add-Member NoteProperty $key ([pscustomobject]@{Records=0;Files=4;Gaps=0;Unavailable=0;LossMarkers=0;Reported=0;Rejected=0;Duplicates=0})
    $file=Save-Log 'falsified.json' ($changed|ConvertTo-Json -Depth 14 -Compress)
    $blocked=$false
    try { Export-MsDefenderWorkbook -ReportPath $file -OutputPath (Join-Path $dir 'forged.xlsx')|Out-Null }
    catch { if ($_.Exception.Message -like '*Invalid firewall*') {$blocked=$true} else { throw } }
    Confirm-Firewall $blocked "reject forged $key on full report"
}
$unknownFields=$header.Replace('#Fields:','#Fields').Replace('src-ip dst-ip','dst-ip src-ip')
$boundary=Save-Log 'broken-directives.log' (@(
    '#Time Format: Local',$header,$datagram,$unknownFields,$packet,
    $header,'#Time   Format UTC',$packet,'#Time Format: UTC',$packet,
    '#Version 1.5',$packet,$header,$control,'#Fields=bad',$control
) -join [environment]::NewLine)
$guarded=Import-MsDefenderFirewallLog -Path $boundary -OutputPath $dir
$sampleLog=& (Get-Module MSDefender) {param($Path) (Read-DefenderReport $Path).FirewallLog} $guarded.JsonReport
Confirm-Firewall (($sampleLog.Rows.Line -join ',') -ceq '3,8,10,14') 'no stale layout for malformed fields or version directive'
Confirm-Firewall (($sampleLog.Rows.Clock -join ',') -ceq 'Local,Unspecified,UTC,Unspecified') 'no stale clock after malformed time or version'
Confirm-Firewall (($sampleLog.Issues.Line -join ',') -ceq '5,12,16' -and $sampleLog.Sources[0].Status -ceq 'Gaps') 'account for three malformed layout lines'
$truncated=$header+[environment]::NewLine+$datagram.Substring(0,$datagram.Length-2)
$tail=[DefenderEvidence.FirewallLog]::new()
$tail.Add('live.log','Domain,Private,Public',('2'*64),$truncated.Length,$truncated)
Confirm-Firewall ($tail.Rows.Count -eq 0 -and $tail.Issues.Count -eq 1 -and $tail.Issues[0].Kind -ceq 'Incomplete live line') 'incomplete live PID'
$tail.Add('live2.log','Domain',('3'*64),($truncated.Length+4),($truncated+'21'+[environment]::NewLine))
Confirm-Firewall ($tail.Rows.Count -eq 1 -and $tail.Rows[0].Pid -eq 521) 'terminated live PID'
$tail.Add('saved.log',$null,('4'*64),$truncated.Length,$truncated)
Confirm-Firewall ($tail.Rows.Count -eq 2 -and $tail.Rows[1].Pid -eq 5) 'allow saved file without final newline'
foreach ($case in @('loss',$datagram,$loss,1,$false,$true,2),
    @('invalid',$datagram.Replace('192.0.2.4','192.0.2.770'),$packet,1,$false,$true,3),
    @('info',$datagram,$packet.Replace(' - SEND 0',' INFO-EVENTS-LOST SEND 0'),1,$true,$false,3)) {
    $streamFile=Save-Log 'sample-tail.log' (($header,$case[1],$case[2],'' ) -join [environment]::NewLine)
    $preview=& (Get-Module MSDefender) {param($Path) Get-DefenderFirewallPreview -Path $Path -Limit 1} $streamFile
    Confirm-Firewall ($preview.Rows.Count -eq $case[3] -and $preview.Rows[0].Line -eq $case[6]) "keep last accepted traffic for $($case[0])"
    Confirm-Firewall ($preview.Truncated -eq $case[4] -and $preview.Gaps -eq $case[5]) "independent preview flags for $($case[0])"
}
$largeHeader=('#Time Format: Local'+[environment]::NewLine+$header+[environment]::NewLine)
$largeText=$largeHeader+(($datagram+[environment]::NewLine)*100001)+$packet+[environment]::NewLine+$datagram.Substring(0,$datagram.Length-2)
$large=Save-Log 'large.log' $largeText
$preview=& (Get-Module MSDefender) {param($Path) Get-DefenderFirewallPreview -Path $Path -Limit 2} $large
Confirm-Firewall ($preview.Rows.Count -eq 2 -and $preview.Truncated -and $preview.Gaps) 'streaming log preview with incomplete tail'
Confirm-Firewall ($preview.Rows[1].Line -eq 100004 -and $preview.Rows[1].Pid -eq 0 -and $preview.Rows[1].Action -ceq 'ALLOW') 'last complete record of a long log'
Confirm-Firewall ($preview.Rows[0].Source -ceq '192.0.2.4' -and $preview.Rows[0].Line -eq 100003 -and $preview.Rows[0].Clock -ceq 'Local') 'line positions and fields beyond full report cap'
$limitTrial=[DefenderEvidence.FirewallLog]::new()
$limitTrial.AddActive('first.log','Domain',('1'*64),$largeHeader.Length,$largeHeader)
$limitTrial.AddActive('large.log','Private',('2'*64),$largeText.Length,$largeText)
$lastSource=$largeHeader+$packet+[environment]::NewLine
$limitTrial.AddActive('last.log','Public',('3'*64),$lastSource.Length,$lastSource)
Confirm-Firewall (($limitTrial.Sources.Status -join ',') -ceq 'Empty,Limit reached,Parsed') 'one oversized active source cannot hide other sources'
Confirm-Firewall ($limitTrial.Rows.Count -eq 1 -and $limitTrial.Rows[0].SourceId -eq 3 -and $limitTrial.Groups[0].Records -eq 1 -and $limitTrial.Headers.Count -eq 4) 'no partial rows or totals on limit'
$limitedReport=[pscustomobject]@{
    ReportMetadata=[pscustomobject]@{Kind='Firewall';FirewallOrigin='Active profiles'}
    PerformanceImpactTable=@()
    FirewallLog=$limitTrial
}
$limitedJson=$limitedReport|ConvertTo-Json -Depth 20 -Compress
$limitRead=& (Get-Module MSDefender) {param($Text) ConvertFrom-DefenderReportJson $Text 'saved'} $limitedJson
Confirm-Firewall ($limitRead.FirewallLog.Rows[0].SourceId -eq 3) 'round-trip coverage after a limited live source'
$largeText=$null
foreach ($encoding in [Text.Encoding]::Unicode,[Text.Encoding]::UTF8,[Text.Encoding]::BigEndianUnicode,[Text.Encoding]::UTF32) {
    $streamFile=Join-Path $dir 'encoded.log'
    [IO.File]::WriteAllText($streamFile,($plain+[environment]::NewLine),$encoding)
    $preview=& (Get-Module MSDefender) {param($Path) Get-DefenderFirewallPreview -Path $Path -Limit 2} $streamFile
    Confirm-Firewall ($preview.Rows.Count -eq 2 -and $preview.Truncated -and $preview.Gaps) 'preview across rotated field declarations'
    Confirm-Firewall (($preview.Rows.Clock -join ',') -ceq 'UTC,Unspecified' -and ($preview.Rows.Line -join ',') -ceq '13,16') 'preview preserves clock and header resets'
}
$reopened=Export-MsDefenderDashboard -ReportPath $report.JsonReport -OutputPath (Join-Path $dir 'reopen.html')
$hidden=Export-MsDefenderDashboard -ReportPath $report.JsonReport -OutputPath (Join-Path $OutputRoot 'firewall-hidden.html') -Redact -Force
$privatePattern='sample-private|firewall-example|2025-03-16|fe80::1|192\.0\.2\.4|51012|earlier\.log|'+$log.Sources[0].Sha256
Confirm-Firewall ([IO.File]::ReadAllText($hidden.FullName) -notmatch $privatePattern) 'no addresses, time, host, high port or digest in hidden HTML'
$other=Save-Log 'free-form.log' ($header+[environment]::NewLine+$datagram.Replace(' UDP ',' PRIVATELEV ')+[environment]::NewLine+$datagram.Replace(' UDP ',' TESTNET '))
$sample=Import-MsDefenderFirewallLog -Path $other -OutputPath $dir
$sanitized=& (Get-Module MSDefender) {
    param($Path)
    ConvertTo-RedactedReport (Read-DefenderReport $Path) @{} 1
} $sample.JsonReport
$view=$sanitized.FirewallLog
Confirm-Firewall ($view.Groups.Count -eq 1 -and $view.Groups[0].Protocol -ceq 'Other' -and $view.Groups[0].Records -eq 2) 'group untrusted protocol names into one label'
Confirm-Firewall (($sanitized|ConvertTo-Json -Depth 10) -notmatch 'PRIVATELEV|TESTNET|SourceIp|DestinationIp|Pid|Timestamp|Flow|SourcePort|SourceId|Rows|Sha256') 'strict group-only redaction'
Add-Type -AssemblyName System.IO.Compression.FileSystem
foreach ($redact in $true,$false) {
    $book=Export-MsDefenderWorkbook -ReportPath $report.JsonReport -OutputPath (Join-Path $dir "firewall-$redact.xlsx") -Redact:$redact
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    function Read-FirewallPart([string]$Part) {
        $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    try {
        $tabs=@((Read-FirewallPart 'xl/workbook.xml').workbook.sheets.sheet.name)
        $sheets=@{FirewallGroups=$log.Groups.Count}
        if ($redact) {
            Confirm-Firewall (@($tabs|Where-Object {$_ -like 'Firewall*' -and $_ -notin 'FirewallGroups','FirewallCoverage'}).Count -eq 0) 'no raw sheets'
            $sheets.FirewallCoverage=1
        } else {
            $sheets.FirewallSources=4;$sheets.FirewallHeaders=$log.Headers.Count
            $sheets.FirewallRecords=7;$sheets.FirewallIssues=13
        }
        foreach ($name in $sheets.Keys) {
            $idx=[array]::IndexOf($tabs,$name)+1
            Confirm-Firewall ($idx -gt 0) "include $name"
            $part=Read-FirewallPart "xl/worksheets/sheet$idx.xml"
            Confirm-Firewall ($part.worksheet.sheetData.row.Count -eq $sheets[$name]+1) "record count in $name"
            if ($redact) { Confirm-Firewall ($part.DocumentElement.InnerText.Length -gt 0 -and $part.DocumentElement.InnerText -notmatch $privatePattern) "redact $name" }
        }
    } finally { $archive.Dispose() }
}
if ($env:OS -eq 'Windows_NT') {
    # Use the pure module functions and local fixtures only. No firewall
    # provider or Defender cmdlet runs in this test.
    $activeFile=Save-Log 'active.log' ($plain+[environment]::NewLine+$datagram.Substring(0,$datagram.Length-2))
    $snapshots=& (Get-Module MSDefender) {
        param($Output,$Sample)
        $oldRoot=$script:RepositoryRoot
        try {
            $script:RepositoryRoot=Join-Path $Output 'restricted'
            function Get-NetFirewallProfile {
                [CmdletBinding()]param([string]$PolicyStore)
                if ($PolicyStore -cne 'ActiveStore') {throw 'Expected active policy only'}
                [pscustomobject]@{Name='Domain';LogFileName=$Sample}
                [pscustomobject]@{Name='Public';LogFileName='\\invalid.invalid\no.log'}
                [pscustomobject]@{Name='Private';LogFileName=$Sample}
            }
            function Get-MpComputerStatus { @{RealTimeProtectionEnabled=$true} }
            function Get-MpPreference { @{} }
            function Get-DefenderEndpointEvidence {
                param($Status,$Preferences,[switch]$Detailed,$Limit,$FirewallEvidence)
                $preview=Get-DefenderFirewallPreview -FirewallEvidence $FirewallEvidence -Limit 4
                [pscustomobject]@{ASR=@();Detailed=$true;FirewallLog=$preview.Rows.ToArray()
                    FirewallLogTruncated=$preview.Truncated;FirewallLogGaps=$preview.Gaps}
            }
            foreach ($mode in 'Logs','Diagnostics') {
                $blocked=$false
                try {
                    if ($mode -eq 'Logs') {Import-MsDefenderFirewallLog -FromActiveProfiles -OutputPath $script:RepositoryRoot|Out-Null}
                    else {Export-MsDefenderDiagnostics -IncludeFirewallLog -OutputPath $script:RepositoryRoot|Out-Null}
                } catch { $blocked=$true }
                if (-not $blocked -or [IO.Directory]::Exists($script:RepositoryRoot)) { throw 'Expected to block the protected destination' }
            }
            Import-MsDefenderFirewallLog -FromActiveProfiles -OutputPath $Output
            Export-MsDefenderDiagnostics -IncludeFirewallLog -OutputPath $Output
        } finally { $script:RepositoryRoot=$oldRoot }
    } $dir $activeFile
    Confirm-Firewall ($snapshots.Count -eq 2) 'standalone and combined mock'
    foreach ($item in $snapshots) {
        $checked=& (Get-Module MSDefender) {param($Path) Read-DefenderReport $Path} $item.JsonReport
        $data=$checked.FirewallLog
        Confirm-Firewall ($checked.ReportMetadata.FirewallOrigin -ceq 'Active profiles' -and $data.Sources.Count -eq 2) 'shared source counted once'
        Confirm-Firewall ($data.Sources[0].Profiles -ceq 'Domain,Private' -and $data.Rows.Count -eq 6) 'preserve both profile names'
        Confirm-Firewall ($data.Issues[-1].Kind -ceq 'Incomplete live line' -and $data.Issues[-1].Line -eq 17) 'exclude partial trailing line'
        Confirm-Firewall ($data.Sources[1].Status -ceq 'Unavailable' -and $data.Sources[1].Profiles -ceq 'Public' -and $null -eq $data.Sources[1].File) 'redirect unavailable'
        Confirm-Firewall (@(Get-MsDefenderFirewallEvent -ReportPath $item.JsonReport -Port 53).Count -eq 2) 'query based on live fixture'
        if ($checked.ReportMetadata.Kind -eq 'Diagnostics') {
            # Avoid including even the test runner's device name in a shared fixture.
            $checked.ReportMetadata.ComputerName='test-example'
            $dest=Join-Path $OutputRoot 'firewall-combined.json'
            $checked|ConvertTo-Json -Depth 20|Out-File -LiteralPath $dest -Encoding utf8 -Force
            Export-MsDefenderDashboard -ReportPath $dest -OutputPath (Join-Path $OutputRoot 'firewall-combined.html') -Force|Out-Null
            $blocked=$false
            try {Export-MsDefenderDashboard -ReportPath $dest -OutputPath (Join-Path $dir 'private.html') -Redact|Out-Null} catch {$blocked=$true}
            Confirm-Firewall $blocked 'preserve redaction boundary for diagnostics'
            foreach ($fault in 'address','identity','clock','missing','gaps','trace','drop','earlier') {
                $forged=Get-Content -LiteralPath $dest -Raw -Encoding UTF8|ConvertFrom-Json
                $ep=$forged.Endpoint
                switch ($fault) {
                    'address' {$ep.FirewallLog[0].Source='192.0.2.188'}
                    'identity' {$ep.FirewallLog[0].SourceId=2}
                    'clock' {$ep.FirewallLog[-1].Clock='Local'}
                    'missing' {$ep.PSObject.Properties.Remove('FirewallLogGaps')}
                    'gaps' {$ep.FirewallLogGaps=$false}
                    'trace' {$ep.FirewallLogTruncated=$false}
                    'drop' {$ep.FirewallLog=@()}
                    'earlier' {$ep.FirewallLog=@($ep.FirewallLog[0..2])}
                }
                $rejected=$false
                try { & (Get-Module MSDefender) {param($Text) ConvertFrom-DefenderReportJson $Text 'saved'} ($forged|ConvertTo-Json -Depth 20 -Compress)|Out-Null }
                catch { if ($_.Exception.Message -like '*Invalid firewall*') {$rejected=$true} else { throw } }
                Confirm-Firewall $rejected "reject combined preview $fault"
            }
        }
    }
}
Write-Output "Firewall evidence validation passed ($($checks.Count) checks)."
