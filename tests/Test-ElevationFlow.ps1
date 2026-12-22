#Requires -Version 5.1
# Runs private copies of the wrappers with fake elevation, a fake audit and a
# fake harness. Nothing is elevated, recorded or changed in Defender.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$script:checks=0
function Check-Flow([bool]$Pass,[string]$Label) {
    if (-not $Pass) { throw "Elevation flow check failed: $Label" }
    $script:checks++
}
. (Join-Path $repo 'Resolve-ScheduledStart.ps1')
. (Join-Path $repo 'ElevationHelpers.ps1')

# Folder permissions, from descriptors in memory. No ACL is changed.
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($case in @(
    @{Label='administrator-only folder';Sddl='O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)';Expected=@()},
    @{Label='Authenticated Users modify';Sddl='O:BAD:(A;OICI;FA;;;BA)(A;;0x1301bf;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;0x1200a9;;;BU)';Expected=@('S-1-5-11')},
    @{Label='inherited write to files only';Sddl='O:BAD:(A;OICI;FA;;;BA)(A;OICIIO;GW;;;BU)';Expected=@('S-1-5-32-545')},
    @{Label='ownership or permission rights';Sddl='O:BAD:(A;OICI;WD;;;WD)(A;OICI;WO;;;BU)';Expected=@('S-1-1-0','S-1-5-32-545')},
    @{Label='another owner';Sddl='O:S-1-5-21-1-2-3-1234D:(A;OICI;FA;;;BA)';Expected=@('S-1-5-21-1-2-3-1234')},
    @{Label='current user and domain administrators';Sddl="O:${me}D:(A;OICI;FA;;;$me)(A;OICI;FA;;;S-1-5-21-1-2-3-512)";Expected=@()}
)) {
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($case.Sddl)
    $found=@(Get-NonAdministratorWriter -Security $acl)
    Check-Flow ((@($found|Sort-Object) -join ',') -ceq (@($case.Expected|Sort-Object) -join ',')) "$($case.Label), got [$($found -join ',')]"
}
function New-Object {
    param([string]$TypeName,[object[]]$ArgumentList)
    if ($TypeName -eq 'Security.AccessControl.FileSecurity') {
        $acl=[Security.AccessControl.FileSecurity]::new()
        $sddl=if ((Split-Path -Leaf $ArgumentList[0]) -eq 'DiagnosticLog.cs') { $script:fileSddl } else { 'O:BAD:(A;;FA;;;BA)' }
    }
    elseif ($TypeName -eq 'Security.AccessControl.DirectorySecurity') {
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $sddl=$script:folderSddl
    }
    else { throw "Unexpected type $TypeName" }
    $acl.SetSecurityDescriptorSddlForm($sddl)
    return $acl
}
try {
    $script:fileSddl='O:BAD:(A;;FA;;;BA)'
    $script:folderSddl='O:BAD:(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)'
    $text=@(Get-ScriptFolderWarning -Path $repo)
    $name=([Security.Principal.SecurityIdentifier]'S-1-5-11').Translate([Security.Principal.NTAccount]).Value
    Check-Flow ($text.Count -eq 1 -and $text[0].Contains($name) -and $text[0].Contains($repo) -and $text[0].Contains('Program Files')) "one warning names the group, folder and a safer place, got [$text]"
    $script:folderSddl='O:BAD:(A;OICI;FA;;;BA)'
    Check-Flow (-not (Get-ScriptFolderWarning -Path $repo)) 'no warning for an administrator-only folder'
    # A file moved within a drive keeps its old permissions in a protected folder.
    $script:fileSddl='O:BAD:(A;;FA;;;BA)(A;ID;0x1301bf;;;AU)'
    $text=@(Get-ScriptFolderWarning -Path $repo)
    Check-Flow ($text.Count -eq 1 -and $text[0].Contains($name)) "warn about a writable file in an administrator-only folder, got [$text]"
}
finally { Remove-Item -LiteralPath function:New-Object }
Check-Flow (-not (Get-ScriptFolderWarning -Path (Join-Path $repo ([guid]::NewGuid().ToString('N'))))) 'an unreadable folder never stops the run'
foreach ($name in 'defender.ps1','defender-monitor.ps1') {
    Check-Flow ([IO.File]::ReadAllText((Join-Path $repo $name)) -match 'Get-ScriptFolderWarning -Path \$PSScriptRoot') "$name warns about its folder"
}

# A UTC start is the same instant in local time. Offset-free input stays local.
$utc=[datetime]::UtcNow.AddDays(2)
$request=Resolve-ScheduledStart -ExplicitStart $utc -ExplicitStartSpecified $true
Check-Flow ($request.StartAt.Kind -eq [DateTimeKind]::Local -and $request.StartAt.ToUniversalTime().Ticks -eq $utc.Ticks) 'convert a UTC start to local time'
$local=[datetime]'2099-01-02T23:30:00'
Check-Flow ((Resolve-ScheduledStart -ExplicitStart $local -ExplicitStartSpecified $true).StartAt.Ticks -eq $local.Ticks) 'keep an offset-free start as local time'

# An elevated run hands the report to Explorer, which opens it in the desktop session.
$script:started=$null
function Start-Process { param([string]$FilePath,[string]$ArgumentList) $script:started="$FilePath|$ArgumentList" }
try {
    $page='C:\Synthetic reports\report, one.html'
    Open-ReportFile -Path $page -Administrator $true
    $explorer=[IO.Path]::Combine($env:SystemRoot,'explorer.exe')
    Check-Flow ($script:started -ieq "$explorer|`"$page`"") "elevated report opens through Explorer, got [$script:started]"
    Open-ReportFile -Path $page -Administrator $false
    Check-Flow ($script:started -ceq "$page|") "normal report opens directly, got [$script:started]"
}
finally { Remove-Item -LiteralPath function:Start-Process }
foreach ($name in 'defender.ps1','defender-monitor.ps1') {
    $source=[IO.File]::ReadAllText((Join-Path $repo $name))
    Check-Flow ($source -match 'Open-ReportFile -Path' -and $source -notmatch 'Invoke-Item|Start-Process \$htmlFile') "$name opens reports through the helper"
}

$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd([IO.Path]::DirectorySeparatorChar)
$leaf='elevation-flow-'+[guid]::NewGuid().ToString('N')
$dir=[IO.Directory]::CreateDirectory((Join-Path $parent $leaf)).FullName
$oldAdmin=$env:MSDEFENDER_FLOW_ADMIN
$oldLine=$env:MSDEFENDER_FLOW_LINE
$oldExit=Get-Variable -Name LASTEXITCODE -Scope Global -ValueOnly -ErrorAction SilentlyContinue
try {
    $app=[IO.Directory]::CreateDirectory((Join-Path $dir 'app')).FullName
    Copy-Item -LiteralPath (Join-Path $repo 'analysis') -Destination $app -Recurse
    foreach ($name in 'defender-single-run.ps1','defender-validation-loop.ps1','Resolve-ScheduledStart.ps1','defender-report-lib.ps1') {
        Copy-Item -LiteralPath (Join-Path $repo $name) -Destination (Join-Path $app $name)
    }
    # The fakes replace the real relaunch, so no UAC prompt is possible.
    [IO.File]::WriteAllText((Join-Path $app 'ElevationHelpers.ps1'),([IO.File]::ReadAllText((Join-Path $repo 'ElevationHelpers.ps1'))+@'

function Test-IsAdministrator { return $env:MSDEFENDER_FLOW_ADMIN -eq '1' }
function Start-PowerShellRelaunch {
    param($FilePath,$Arguments,$WorkingDirectory)
    [IO.File]::WriteAllText($env:MSDEFENDER_FLOW_LINE,$Arguments)
    return [pscustomobject]@{ ExitCode=0 }
}
'@))
    [IO.File]::WriteAllText((Join-Path $app 'defender.ps1'),'throw "The audit must not run here."')
    [IO.File]::WriteAllText((Join-Path $app 'defender-test.ps1'),@'
param($RecordingSeconds,$TopN,$MinDurationMs,$OutputRoot,$SyntheticWorkloadMode,[switch]$NoAutoClose,[switch]$NoOpenReport,[switch]$StrictCAB,[switch]$AIMode)
$data=[ordered]@{Verdict='PASS';Passed=1;Warned=0;Failed=0;LogFile='';ReportDir='';PSEdition=[string]$PSVersionTable.PSEdition;PSVersion=$PSVersionTable.PSVersion.ToString()}
[IO.File]::WriteAllText([IO.Path]::Combine($OutputRoot,'test_result_1.json'),(ConvertTo-Json $data))
exit 0
'@)
    $env:MSDEFENDER_FLOW_LINE=Join-Path $dir 'line.txt'
    $env:MSDEFENDER_FLOW_ADMIN='0'
    foreach ($name in 'defender-single-run.ps1','defender-validation-loop.ps1') {
        $target=Join-Path $app $name
        & $target -OutputRoot (Join-Path $dir 'unused') -StartAtTime '23:30' *> $null
        $line=[IO.File]::ReadAllText($env:MSDEFENDER_FLOW_LINE)
        Check-Flow ($line -match '-StartAtTime 23:30(\s|$)' -and $line -notmatch '-StartAt\s') "$name lets the elevated run resolve -StartAtTime, got [$line]"
        & $target -OutputRoot (Join-Path $dir 'unused') -StartAt '2099-01-02T23:30:00' *> $null
        $line=[IO.File]::ReadAllText($env:MSDEFENDER_FLOW_LINE)
        Check-Flow ($line -match '-StartAt 2099-01-02T23:30:00' -and $line -notmatch '-StartAtTime') "$name passes an exact -StartAt, got [$line]"
    }

    # Brackets in the output folder are literal, for the loop and the harness.
    $env:MSDEFENDER_FLOW_ADMIN='1'
    $loopRoot=Join-Path $dir 'Loop[1]'
    & (Join-Path $app 'defender-validation-loop.ps1') -OutputRoot $loopRoot -Iterations 1 -WaitMinutes 0 *> $null
    $code=$global:LASTEXITCODE
    $summaryFile=Join-Path $loopRoot 'loop_summary.json'
    Check-Flow (Test-Path -LiteralPath $summaryFile) 'write the loop summary to a folder with brackets'
    $summary=Get-Content -LiteralPath $summaryFile -Raw -Encoding UTF8|ConvertFrom-Json
    $cycle=@($summary.Cycles)[0]
    Check-Flow ($code -eq 0 -and $cycle.Verdict -eq 'PASS' -and $cycle.ResultFile) "read the cycle result from a folder with brackets, got [$($cycle.Exception)]"
    $edition=[string]$PSVersionTable.PSEdition
    $version=$PSVersionTable.PSVersion.ToString()
    Check-Flow ($cycle.PSEdition -eq $edition -and $cycle.PSVersion -eq $version) "run each cycle in $edition $version, got [$($cycle.PSEdition) $($cycle.PSVersion)]"
    Check-Flow ($summary.Settings.PSEdition -eq $edition -and $summary.Settings.PSVersion -eq $version) 'record the loop edition and version'

    $harness=Join-Path $app 'harness.ps1'
    [IO.File]::WriteAllText($harness,([IO.File]::ReadAllText((Join-Path $repo 'defender-test.ps1')) -replace '#Requires -RunAsAdministrator',''),(New-Object Text.UTF8Encoding $true))
    [IO.File]::WriteAllText((Join-Path $app 'defender.ps1'),@'
param($ReportPath,[Parameter(ValueFromRemainingArguments=$true)]$Rest)
[IO.File]::WriteAllText([IO.Path]::Combine($ReportPath,'DefenderPerf_1.json'),'{"Synthetic":true}')
[IO.File]::WriteAllText([IO.Path]::Combine($ReportPath,'DefenderPerf_1.html'),'<html></html>')
[IO.File]::WriteAllText([IO.Path]::Combine($ReportPath,'DefenderPerf_1.ai-export.json'),'{}')
[IO.File]::WriteAllText([IO.Path]::Combine($ReportPath,'DefenderPerf_1.ai-prompt.md'),'synthetic')
'Synthetic audit output. '*10
exit 0
'@)
    $testRoot=Join-Path $dir 'Test[1]'
    & { Set-StrictMode -Off; & $harness -OutputRoot $testRoot -AIMode -NoAutoClose -NoOpenReport } *> $null
    $results=@(Get-ChildItem -LiteralPath $testRoot -Filter 'test_result_*.json' -File)
    Check-Flow ($results.Count -eq 1) 'write the harness result to a folder with brackets'
    $result=Get-Content -LiteralPath $results[0].FullName -Raw -Encoding UTF8|ConvertFrom-Json
    foreach ($name in 'Script execution','Log file created','Log encoding is UTF-8','JSON report valid','HTML report created','AI export created','AI prompt created') {
        $row=@($result.Tests|Where-Object Name -eq $name)
        Check-Flow ($row.Count -eq 1 -and $row[0].Result -eq 'PASS') "harness check [$name] works with brackets, got [$($row|ConvertTo-Json -Compress)]"
    }
    Check-Flow ($result.PSEdition -eq $edition -and $result.PSVersion -eq $version) 'record the harness edition and version'

    # The single-run wrapper logs, finds its reports and saves a summary in the same kind of folder.
    $runRoot=Join-Path $dir 'Run[1]'
    & (Join-Path $app 'defender-single-run.ps1') -OutputRoot $runRoot -NoOpenReport *> $null
    $summaryFile=Join-Path $runRoot 'run_summary.json'
    Check-Flow (Test-Path -LiteralPath $summaryFile) 'write the single-run summary to a folder with brackets'
    $run=Get-Content -LiteralPath $summaryFile -Raw -Encoding UTF8|ConvertFrom-Json
    Check-Flow ($run.ExitCode -eq 0 -and $run.JsonReport -and $run.HtmlReport -and (Get-Item -LiteralPath $run.LogFile).Length -gt 100) "single run works with brackets, got [$($run.Error)]"
}
finally {
    $env:MSDEFENDER_FLOW_ADMIN=$oldAdmin
    $env:MSDEFENDER_FLOW_LINE=$oldLine
    $global:LASTEXITCODE=$oldExit
    $made=Get-Item -LiteralPath $dir -Force
    if ($made.Parent.FullName -ne $parent -or $made.Name -ne $leaf -or ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected elevation flow fixture directory.'
    }
    Remove-Item -LiteralPath $made.FullName -Recurse -Force
}
Write-Host "[PASS] $script:checks scheduling, elevation flow and validation loop checks."
