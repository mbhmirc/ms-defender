#Requires -Version 5.1
# Exercise saved Analyzer output only. No live connectivity or certificate checks.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('connectivity-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Confirm-Connectivity([bool]$Pass,[string]$Label) {
    if (-not $Pass) {throw "Saved connectivity check failed for $Label"}
    $checks.Add($Label)
}
$main=@'
1 - Default proxy: Succeeded (200)
### Windows Security Center checks ###
Firewall: WSC_SECURITY_PROVIDER_HEALTH_GOOD
Anti-Virus: WSC_SECURITY_PROVIDER_HEALTH_POOR
Anti-Spyware: WSC_SECURITY_PROVIDER_HEALTH_NOTMONITORED
User Account Control: WSC_SECURITY_PROVIDER_HEALTH_SNOOZE
Other: WSC_SECURITY_PROVIDER_HEALTH_UNKNOWN
WSC Service: WSC_SECURITY_PROVIDER_HEALTH_UNKNOWN
Connectivity output, running as System:
Testing URL : https://secret-test.example/sensor?a=private-token
1 - Default proxy: Failed (407)
2 - Proxy auto discovery (WPAD): Succeeded (200)
3 - Proxy disabled: Failed (0x80072ee2)
4 - Named proxy: Doesn't exist
5 - Command line proxy: Doesn't exist
Testing URL : https://private-test.example/blob
1 - Default proxy: Succeeded (400)
2 - Proxy disabled: Failed (404)
3 - Unknown private-host: Succeeded (200)
4 - Named proxy: Failed (12007)
5 - Command line proxy: unknown private-error (200)
Testing URL : https://private-test.example/empty
Testing URL : https://bad@failed.example/?id=0x8abc1234
Testing URL : file:///C:/secret-test
1 - Default proxy: Succeeded (200)
### MDE certificate chain validation ###
The cert issuer for https://secret-test.example/sensor?a=private-token is :
CN=secret-authority
The root issuer for https://secret-test.example/sensor?a=private-token is :
hidden-root
Failed to fetch root CA chain for https://private-test.example/blob the CA issuer that was detected is:
private-issuer
The issuer for https://private-test.example/blob was fetched but was not expected :
private-issuer
Failed to check certificate issuer for https://private-test.example/empty
The root issuer for https://private-test.example/empty was not detected
### MDE CommandLine usage information ###
-o
C:\private-folder
-g
private-geo
### END ###
Firewall: WSC_SECURITY_PROVIDER_HEALTH_POOR
'@
$user=@'
Testing URL : https://secret-test.example/sensor?a=private-token
1 - Default proxy: Failed (403)
2 - Proxy disabled: Failed (12029)
Testing URL : https://secret-test.example/Sensor?a=private-token
1 - Default proxy: Succeeded (200)
'@
$members=[IO.Directory]::CreateDirectory((Join-Path $dir 'input'))
$file=Join-Path $members.FullName 'MDEClientAnalyzer.txt'
[IO.File]::WriteAllText($file,$main,[Text.UnicodeEncoding]::new($false,$false))
[IO.File]::WriteAllText((Join-Path $members.FullName 'MDEClientAnalyzer_User.txt'),$user)
[IO.File]::WriteAllText((Join-Path $members.FullName 'FakeMDEClientAnalyzer.txt'),$user)
[IO.File]::WriteAllText((Join-Path $members.FullName 'URLCheckLog.txt'),'Testing URL : https://user:pass@private-test.example/private-token')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$path=Join-Path $dir 'sample.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($members.FullName,$path)
$saved=Import-MsDefenderSupportBundle -Path $path -OutputPath (Join-Path $dir 'review')
$body=Get-Content -LiteralPath $saved.JsonReport -Raw -Encoding UTF8
$report=$body|ConvertFrom-Json
$s=$report.SupportBundle
$data=$s.Connectivity
Confirm-Connectivity ($data.Tests.Count -eq 5) 'only recognised filenames, headers and web URIs'
Confirm-Connectivity ($data.Targets -eq 4 -and $data.Rejected -eq 3) 'case-sensitive addresses, no credentials or file URIs'
Confirm-Connectivity ($data.Attempts.Count -eq 13 -and $data.Certificates.Count -eq 6) 'per-method and certificate rows'
Confirm-Connectivity ($data.SecurityCenter.Count -eq 5 -and $data.SecurityCenter[0].Health -eq 'Good' -and $data.SecurityCenter[1].Health -eq 'Poor') 'named Security Center results within the section only'
Confirm-Connectivity ($data.SecurityCenter[2].Health -eq 'Not monitored' -and $data.SecurityCenter[3].Health -eq 'Snooze' -and $data.SecurityCenter[4].Health -eq 'Unknown') 'separate unknown and snoozed'
$system=@($data.Tests|Where-Object Context -eq 'System')
$profile=@($data.Tests|Where-Object Context -eq 'User log')
Confirm-Connectivity ($system.Count -eq 3 -and $profile.Count -eq 2) 'output context is separate from target alias'
Confirm-Connectivity ($system[0].Target -eq $profile[0].Target -and $profile[1].Target -ne $profile[0].Target) 'shared alias for identical input only'
Confirm-Connectivity ($system[0].Methods -eq 5 -and $system[0].Succeeded200 -eq 1 -and $system[0].Failed -eq 2 -and $system[0].Absent -eq 2) 'mixed results, individual method responses'
Confirm-Connectivity ($system[1].Succeeded200 -eq 0 -and $system[1].Other -eq 3 -and $system[1].Failed -eq 2) 'special HTTP replies and unsupported methods are not counted as 200'
Confirm-Connectivity ($system[2].Methods -eq 0 -and $system[2].Status -eq 'No methods') 'no success inherited across tests'
Confirm-Connectivity ($profile[0].Failed -eq 2 -and $profile[0].Status -eq 'Failures only' -and $profile[1].Succeeded200 -eq 1) 'user failures kept separate from system success'
Confirm-Connectivity ($data.Certificates[0].Target -eq $system[0].Target -and $data.Certificates[1].Observation -eq 'Root reported' -and $data.Certificates[3].Observation -eq 'Unexpected issuer') 'certificate markers without trust conclusion'
$first=@($data.Attempts|Where-Object Test -eq $system[0].Test)
Confirm-Connectivity ($first[0].Code -eq '407' -and $first[1].Method -eq 'WPAD' -and $first[2].Code -eq '0x80072ee2') 'method records retain numeric and hex codes'
Confirm-Connectivity ($first[0].Line -eq 11 -and $first[0].SourceFile -eq 'MDEClientAnalyzer.txt' -and $first[0].SourceHash -eq (Get-FileHash -LiteralPath $file).Hash) 'exact line and member hash'
Confirm-Connectivity (-not $data.Limited -and $data.With200 -eq 2 -and $data.Tests.Count -eq @($data.Tests.Test | Select-Object -Unique).Count) 'record counts and unique references'
foreach ($option in $s.Options) {
    Confirm-Connectivity ($option.Coverage -eq 'Processed' -and $option.RelatedCount -eq 2 -and 'URLCheckLog.txt' -notin $option.Members) 'connectivity options linked to actual result files'
}
Confirm-Connectivity ($s.Options.Count -eq 2) 'command options still parsed'
$signals=$s.Diagnostics|Where-Object File -eq 'MDEClientAnalyzer.txt'
Confirm-Connectivity ($signals.ErrorLines -eq 6 -and $signals.WarningLines -eq 2) 'free text and URLs do not affect failure counts'
Confirm-Connectivity ($signals.Codes -notmatch '0x8abc1234' -and $signals.Codes -match '0x80072ee2') 'method codes only, ignore query values'
$pattern='private-|secret-test|secret-authority|hidden-root|user:pass|CN=|0x8abc1234'
Confirm-Connectivity ($body -notmatch $pattern -and (Get-Content -LiteralPath $saved.HtmlReport -Raw) -notmatch $pattern) 'omit URLs, issuers, private methods, command arguments and unknown responses'
Copy-Item -LiteralPath $saved.HtmlReport -Destination (Join-Path $OutputRoot 'analyzer-connectivity.html') -Force
$reimport=Import-MsDefenderSupportBundle -Path $members.FullName -OutputPath (Join-Path $dir 'directory')
$other=(Get-Content -LiteralPath $reimport.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json).SupportBundle.Connectivity
Confirm-Connectivity ($other.Tests.Count -eq 5 -and $other.Attempts.Count -eq 13 -and $other.Certificates.Count -eq 6) 'directory and ZIP behaviour'
$trailing=Join-Path $dir 'MDEClientAnalyzer.txt'
[IO.File]::WriteAllText($trailing,"Testing URL : https://one.example.test/a`n1 - Default proxy: Succeeded (200)`nTesting URL : https://two.example.test/b`n`nTesting URL : file:///unusable`n### END ###`n`n")
& (Get-Module MSDefender) {
    param($InputFile)
    $state=New-AnalyzerConnectivity -RowLimit 2
    $complete=Read-AnalyzerConnectivity $state $InputFile 'MDEClientAnalyzerResult.txt' 'A100'
    if ($complete) { throw 'Row-limited input cannot be complete.' }
    $result=Complete-AnalyzerConnectivity $state
    if(-not $result.Limited -or $result.Tests.Count+$result.Attempts.Count+$result.Certificates.Count+$result.SecurityCenter.Count -gt 2) {throw 'Expected bounded input.'}
} $file
# Later headings, blank lines and unusable addresses are not dropped rows.
$exact=& (Get-Module MSDefender) {
    param($InputFile)
    $all=New-AnalyzerConnectivity
    $null=Read-AnalyzerConnectivity $all $InputFile 'MDEClientAnalyzer.txt' 'A100'
    $rows=$all.RowLimit-$all.Remaining
    foreach ($limit in $rows,($rows-1)) {
        $state=New-AnalyzerConnectivity -RowLimit $limit
        $complete=Read-AnalyzerConnectivity $state $InputFile 'MDEClientAnalyzer.txt' 'A100'
        [pscustomobject]@{Complete=$complete;Limited=$state.Limited;Remaining=$state.Remaining;Lost=$all.Aliases.Count-$state.Aliases.Count}
    }
} $trailing
Confirm-Connectivity ($exact[0].Complete -and -not $exact[0].Limited -and $exact[0].Remaining -eq 0) 'a run that uses exactly the row budget is complete'
Confirm-Connectivity (-not $exact[1].Complete -and $exact[1].Limited -and $exact[1].Remaining -eq 0 -and $exact[1].Lost -eq 1) 'one row over the budget is limited and leaves no orphan target'
$limits=Join-Path $dir 'limited'
[void][IO.Directory]::CreateDirectory($limits)
$notes=@'
### MDE CommandLine usage information ###
-o
private-token
### END ###
'@
[IO.File]::WriteAllText((Join-Path $limits 'MDEClientAnalyzer.txt'),$notes)
[IO.File]::WriteAllText((Join-Path $limits 'MDEClientAnalyzerResult.xml'),'<MDEResults/>')
$only=Import-MsDefenderSupportBundle -Path $limits -OutputPath (Join-Path $dir 'optionsOnly')
$tmp=(Get-Content -LiteralPath $only.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json).SupportBundle
Confirm-Connectivity ($tmp.Options[0].Coverage -eq 'Missing' -and -not $tmp.Connectivity) 'the request alone is not a recorded check'
$book=Export-MsDefenderWorkbook -ReportPath $saved.JsonReport -OutputPath (Join-Path $dir 'saved.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    function Read-ConnectivitySheet([string]$Path) {
        $reader=[IO.StreamReader]::new($archive.GetEntry($Path).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    $names=@((Read-ConnectivitySheet 'xl/workbook.xml').workbook.sheets.sheet.name)
    $expected=@{ConnectivityTests=5;ProxyMethods=13;CertificateChecks=6;SecurityCenter=5}
    foreach ($name in $expected.Keys) {
        $sheetNo=[array]::IndexOf($names,$name)+1
        Confirm-Connectivity ($sheetNo -gt 0) "include $name"
        $sheet=Read-ConnectivitySheet "xl/worksheets/sheet$sheetNo.xml"
        Confirm-Connectivity ($sheet.worksheet.sheetData.row.Count -eq 1+$expected[$name] -and $sheet.InnerText -notmatch $pattern) "all $name rows"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $($checks.Count) offline Analyzer proxy, certificate and Security Center checks."
