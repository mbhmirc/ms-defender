#Requires -Version 5.1
# Synthetic records only. The reader is mocked before any native call.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('provider-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Provider([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Provider test failed for $Case"}
    $script:checks++
}
function Reject-Provider([scriptblock]$Run,[string]$Token,[string]$Case) {
    $why=$false
    try {& $Run|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Provider $why "refuse $Case"
}
$command=Get-Command Import-MsDefenderScanBreakdown -ErrorAction Stop
Confirm-Provider ($command.Parameters.ContainsKey('ProviderDetails')) 'optional platform reader'
$path=Join-Path $dir 'example.etl'
[IO.File]::WriteAllText($path,'Mocked input')
$raw=Join-Path $dir 'example.json'
[IO.File]::WriteAllText($raw,'{"TopScans":[]}')
Reject-Provider {Import-MsDefenderScanBreakdown -Path $raw -OutputPath $dir -ProviderDetails} 'ETL only' 'mixed readers'
$disabled=Import-MsDefenderScanBreakdown -Path $raw -OutputPath $dir -ProviderDetails:$false
Confirm-Provider ([IO.File]::Exists($disabled.JsonReport)) 'false switch forwards to JSON'
$scan='{ScanType:"FileScan",Reason:"File open",SkipReason:"Not skipped",Path:"C:\\source\\file.cs",ProcessPath:"C:\\build.exe",ProcessId:100,ThreadId:4294967295,StartTime:133828416000000001,EndTime:133828416000003001,Duration:3000,Type:"Type A",Flags:"0x00000000",ResourceType:"File",Extra:[{ScanType:"ProcessScan",ProcessPath:"C:\\helper.exe",StartTime:133828416000000011,EndTime:133828416000000101,Duration:90},{Message:"Read",Name:"C:\\source\\file.cs",StartTime:133828416000000031,EndTime:133828416000000071,Duration:40,Debug:["Keep this, even } here","Keep this, even } here","=sample"]}]}'
$process='{ScanType:"ProcessScan",SkipReason:"Optimization",ScannedProcessId:556,ScannedProcessIdPath:"C:\\tool.exe",Image:"tool.exe",ThreadId:400,StartTime:133828416000003001,EndTime:133828416000004000,Duration:999,Extra:[]}'
$header='Overview:{StartTime:133828416000000001,EndTime:133828416000100001,FileScans:1,FileScansDuration:3000,ProcessScans:1,ProcessScansDuration:999,RealTimeScans:0,RealTimeScansDuration:0,SkipScanCount:1,MaxScanDuration:3000,MedianScanDuration:1999,PerfHints:["Review repeats"]},TopScans:['+$scan+','+$process+']'
$one='Count:1,TotalDuration:3000,AverageDuration:3000,MinDuration:3000,MaxDuration:3000,MedianDuration:3000,Scans:['+$scan+']'
$ext='{Extension:".cs",'+$one+'}'
$format='{TopFiles:[{Path:"C:\\source\\file.cs",'+$one+'}],'+$header+'}|{TopProcesses:[{Process:"C:\\build.exe",'+$one+'}],'+$header+'}|{TopExtensions:['+$ext+'],'+$header+'}|{TopPaths:[{Path:"c:",Extensions:['+$ext+'],'+$one+'}],'+$header+'}'
function Invoke-ProviderFixture([string]$Data,[string]$Target=$dir,[string]$Version='4.18.10000.100',[int[]]$Warnings=@(1,2,2,3)) {
    & $module {
        param($Name,$Folder,$Data,$Version,$Warnings)
        function Read-ScanPlatformParts($Stream,$Scope) {
            if ($Stream.Position -ne 0 -or -not $Stream.CanRead -or $Stream.CanWrite -or $Scope.TopN -ne 12 -or
                $Scope.PathDepth -ne 4 -or $Scope.ScansPerGroup -ne 2 -or $Scope.Nested -ne 7) { throw 'Incorrect parameters' }
            [pscustomobject]@{Version=$Version;Hash=('A'*64);Warnings=$Warnings;Documents=[string[]]$Data.Split('|')}
        }
        Import-MsDefenderScanBreakdown -Path $Name -OutputPath $Folder -TopN 12 -Nested 7 -ScansPerGroup 2 -PathDepth 4 -ProviderDetails
    } $path $Target $Data $Version $Warnings
}
$good=Invoke-ProviderFixture $format
$text=[IO.File]::ReadAllText($good.JsonReport)
$b=($text|ConvertFrom-Json).ScanBreakdown
$p=$b.Provider
Confirm-Provider ($b.Scope.Format -ceq 'Platform' -and $b.Scope.Sha256 -ceq (Get-FileHash -LiteralPath $path).Hash) 'native trace identity'
Confirm-Provider ($b.Groups.Count -eq 5 -and $b.Groups[4].ParentId -eq 4 -and $b.Groups[4].Dimension -ceq 'Extension') 'extension inside folder'
Confirm-Provider ($b.Groups[1].Label -ceq 'C:\build.exe') 'native process label'
Confirm-Provider (($b.Queries.DuplicateStartWarnings -join ',') -ceq '1,2,2,3') 'separate provider warnings'
Confirm-Provider ($b.Overview.RealTimeScans -eq 0 -and $null -eq $b.Overview.OnDemandScans) 'explicit zeros'
Confirm-Provider ($p.ReaderVersion -ceq '4.18.10000.100' -and $p.ReaderSha256 -ceq ('A'*64)) 'reader fingerprint'
Confirm-Provider ($p.Rows.Count -eq 7 -and $p.Rows[0].ThreadId -eq 4294967295L -and $p.Rows[0].ScanId -eq 1) 'threads by appearance'
Confirm-Provider ($p.Rows[0].Type -ceq 'Type A' -and $p.Rows[0].ResourceType -ceq 'File' -and $p.Rows[0].Flags -ceq '0x00000000') 'operation fields'
Confirm-Provider ($p.Rows[1].ScannedProcessId -eq 556 -and $p.Rows[1].ScannedProcessIdPath -ceq 'C:\tool.exe' -and $null -eq $b.Scans[1].ProcessId -and $null -eq $b.Scans[1].ProcessPath) 'target independent of initiator'
Confirm-Provider ($p.Activities.Count -eq 12 -and $p.Messages.Count -eq 18) 'secondary records for each appearance'
Confirm-Provider ($p.Activities[0].ScanType -ceq 'ProcessScan' -and $p.Activities[0].ProcessPath -ceq 'C:\helper.exe' -and $p.Activities[0].StartFileTime -ceq '133828416000000011') 'secondary scan'
Confirm-Provider ($p.Activities[1].Kind -ceq 'Operation' -and $p.Activities[1].Message -ceq 'Read' -and $p.Activities[1].Ticks -ceq '40') 'nested operation'
Confirm-Provider ($p.Messages[0].ActivityId -eq 2 -and $p.Messages[1].Position -eq 2 -and $p.Messages[0].Text -ceq $p.Messages[1].Text) 'repeated details'
Confirm-Provider ($b.Notes.Count -eq 1 -and $b.Notes[0].ScanId -eq 0) 'provider hint only'
# Saved text escapes backslashes, so look for the unique folder name.
Confirm-Provider ($text.IndexOf([IO.Path]::GetFileName($dir),[StringComparison]::OrdinalIgnoreCase) -lt 0) 'no private source parent path'
Copy-Item -LiteralPath $good.JsonReport -Destination (Join-Path $OutputRoot 'provider.json') -Force
Copy-Item -LiteralPath $good.HtmlReport -Destination (Join-Path $OutputRoot 'provider.html') -Force
$unavailable=Invoke-ProviderFixture $format.Replace('ProcessId:100','ProcessId:-1')
Copy-Item -LiteralPath $unavailable.JsonReport -Destination (Join-Path $OutputRoot 'provider-unavailable.json') -Force
$masked=([IO.File]::ReadAllText($unavailable.JsonReport)|ConvertFrom-Json).ScanBreakdown
Confirm-Provider ($masked.Provider.Rows[0].CallerIdToken -ceq '-1' -and $null -eq $masked.Scans[0].ProcessId -and
    $masked.Scans[0].ProcessPath -ceq 'C:\build.exe') 'unavailable caller ID retains reported path and token'
Confirm-Provider ($p.Rows[0].CallerIdToken -ceq '100' -and $null -eq $p.Rows[1].CallerIdToken) 'caller ID known or absent'
function Reject-ProviderPart([string]$Old,[string]$New) {
    $body=$format.Replace($Old,$New)
    if ($body -ceq $format){throw "test mutation failed for $Old"}
    $where=Join-Path $dir 'rejected'
    Reject-Provider {Invoke-ProviderFixture $body $where} 'native breakdown' $Old
    Confirm-Provider (-not (Test-Path -LiteralPath $where)) 'no partial export'
}
Reject-ProviderPart 'ProcessId:100' 'ProcessId:-2'
Reject-ProviderPart 'ThreadId:400' 'ThreadId:4294967296'
Reject-ProviderPart 'ThreadId:400' 'threadId:400'
Reject-ProviderPart 'ThreadId:400' 'ThreadId:400,ThreadId:400'
Reject-ProviderPart 'ScannedProcessId:556' 'ScannedProcessId:-1'
Reject-ProviderPart 'Duration:90' 'Duration:89'
Reject-ProviderPart '133828416000000011' '133828416000000000'
Reject-ProviderPart 'Name:"C:\\source\\file.cs"' 'Name:true'
Reject-ProviderPart 'Type:"Type A"' 'Type:"Type A",Other:"unsupported"'
Reject-ProviderPart 'Debug:[' 'Debug:[123,'
Reject-ProviderPart 'Extra:[]' 'Extra:[],'
Reject-ProviderPart 'Extra:[]' 'Extra:[{}]'
Reject-ProviderPart 'TopScans:' 'TopScans:wrong,'
Reject-ProviderPart 'Process:"C:\\build.exe"' 'Process:"C:\\other.exe"'
Reject-ProviderPart 'Process:"C:\\build.exe"' 'ProcessPath:"C:\\build.exe"'
Reject-ProviderPart 'Extension:".cs"' 'Extension:".cpp"'
Reject-ProviderPart 'ResourceType:"File"' 'Comments:[]'
Reject-Provider {Invoke-ProviderFixture $format $dir 'not a version'} 'native breakdown' 'platform version'
Reject-Provider {Invoke-ProviderFixture $format $dir '4.18.10000.100' @(1,2,-1,3)} 'native breakdown' 'negative warnings'
[IO.File]::WriteAllText($raw,'{TopScans:[]}')
Reject-Provider {Import-MsDefenderScanBreakdown -Path $raw -OutputPath $dir} 'native breakdown' 'no bare keys in JSON'
function Reject-ProviderDocument([string]$Old,[string]$New) {
    $body=$text.Replace($Old,$New)
    if ($body -ceq $text){throw "saved mutation failed for $Old"}
    $bad=Join-Path $dir 'bad.json'
    [IO.File]::WriteAllText($bad,$body)
    $target=Join-Path $dir 'rejected.xlsx'
    Reject-Provider {Export-MsDefenderWorkbook -ReportPath $bad -OutputPath $target} 'Invalid scan breakdown' $Old
    Confirm-Provider (-not (Test-Path -LiteralPath $target)) 'no invalid workbook'
}
Reject-ProviderDocument '"ScanId":1,' '"ScanId":0,'
Reject-ProviderDocument '"Format":"Platform"' '"Format":"ETL"'
Reject-ProviderDocument '"CallerIdToken":"100"' '"CallerIdToken":"101"'
Reject-ProviderDocument '"ActivityId":2' '"ActivityId":30'
Reject-ProviderDocument '"ThreadId":400' '"ThreadId":-1'
Reject-ProviderDocument '"Kind":"Operation"' '"Kind":"Scan"'
Reject-ProviderDocument '"Ticks":"40"' '"Ticks":"39"'
Reject-ProviderDocument '"ReaderVersion":"4.18.10000.100"' '"ReaderVersion":"4.x"'
Reject-ProviderDocument '"ReaderSha256":"' '"ReaderSha256":"1'
Reject-ProviderDocument '"Provider":' '"Provider":null,"Provider":'
Reject-Provider {Export-MsDefenderWorkbook -ReportPath $good.JsonReport -OutputPath (Join-Path $dir 'redacted.xlsx') -Redact} 'restricted data' 'private details'
$book=Export-MsDefenderWorkbook -ReportPath $good.JsonReport -OutputPath (Join-Path $dir 'report.xlsx')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'BreakdownProvider','BreakdownThreads','BreakdownActivities','BreakdownMessages') {
        Confirm-Provider ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $checks provider detail checks."
