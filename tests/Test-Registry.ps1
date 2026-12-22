#Requires -Version 5.1
# Synthetic MPRegistry exports only. No live registry access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('registry-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Registry([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Saved registry evidence failed for $Name"}
    $checks.Add($Name)
}
function Read-RegistryTest($result) {
    & $module { param($text) ConvertFrom-DefenderReportJson $text 'saved registry' } ([IO.File]::ReadAllText($result.JsonReport))
}
$main=Join-Path $src 'MPRegistry.txt'
$config=Join-Path $src 'MPSupportEffectiveConfig.json'
$lines=@(
    '    Unscoped   [REG_DWORD] : 42'
    'Current configuration options for location "effective policy"'
    '[.]'
    '    CloudBlockLevel     [REG_DWORD] : 2 (0X2)'
    '    Availability [REG_SZ] : (null)'
    '    Network [REG_SZ] : C:\Private\credential.pem'
    '    Unknown [REG_DWORD] : 3 (0X1)'
    '    Empty [REG_SZ] : '
    '    Omitted [REG_DWORD] : <NO VALUE>'
    '    Large [REG_QWORD] : 18446744073709551615 (0xFFFFFFFFFFFFFFFF)'
    '    Range [REG_DWORD] : 4294967296'
    '    Signed [REG_DWORD] : -1'
    '    8465 [REG_DWORD] : 0xffffffff'
    '    Data [REG_LINK] : Secret'
    '    Password [REG_DWORD] : 956705'
    ('    ScanData [REG_BINARY] : '+('F'*10000))
    '    Scan [REG_DWORD] : 5'
    '[Scan]'
    '    ScanAvgCPULoadFactor [REG_DWORD] : 30 (0X1e)'
    '    Interval [REG_DWORD] : 002 (0X0002)'
    '    Setting [REG_DWORD] : 1'
    '    Setting [REG_DWORD] : 2'
    '[Scan\Nested]'
    '    Interval [REG_DWORD] : 55'
    '[Exclusions\Processes]'
    '    private.exe [REG_DWORD] : 0'
    '    C:\Private\demo.exe [REG_DWORD] : 0'
    'Current configuration options for location "mdm policy"'
    ('[Scan]'+[char]9+'    ScanAvgCPULoadFactor [REG_DWORD] : 40 (0X28)')
    'Current configuration options for location "preferences"'
    '[Scan]'
    '    Interval [REG_DWORD] : 2 (0x2)'
    'Current configuration options for location "system policy"'
    '[.]'
    '    CloudBlockLevel [REG_DWORD] : 2'
    'Current configuration options for location "SCC"'
    '[.]'
    '    CloudBlockLevel [REG_DWORD] : 2'
    'Current configuration options for location "private location"'
    '[.]'
    '    PrivateRow [REG_DWORD] : 2'
    'Windows Setup keys from "SYSTEM\Setup"'
    '[HKEY_LOCAL_MACHINE\SYSTEM\Setup]'
    '    Phase [REG_DWORD] : 4'
    '[HKEY_LOCAL_MACHINE\Software\Private\{8eabc811}]'
    '    private [REG_DWORD] : 4'
)
[IO.File]::WriteAllLines($main,$lines,[Text.Encoding]::Unicode)
[IO.File]::WriteAllText($config,@'
{"settings":[
 {"key":".","settingName":"CloudBlockLevel","val":2,"configuredBy":"Origin_MDM"},
 {"key":"Scan","settingName":"ScanAvgCPULoadFactor","val":40,"configuredBy":"Origin_Policy"},
 {"key":"Scan","settingName":"Interval","val":2},
 {"key":"Scan\\Nested","settingName":"Interval","val":55},
 {"key":"Scan","settingName":"Setting","val":1},
 {"key":".","settingName":"Scan","val":5},
 {"key":".","settingName":"Scan","val":5},
 {"key":".","settingName":"Availability","val":"abc"}
]}
'@)
$one=Import-MsDefenderSupportBundle -Path $main -OutputPath (Join-Path $dir 'single')
$first=Read-RegistryTest $one
$index=$first.SupportBundle.Registry
$rows=$index.Values
$s=$index.Sources[0]
Check-Registry ($index.Format -eq 'RegistryIndex/1' -and $rows.Count -eq 27 -and $s.Attempts -eq $rows.Count) 'every typed value, including withheld labels'
Check-Registry ($s.LongLines -eq 1 -and $s.Verified -and $s.Lines -eq $lines.Count -and $s.Status -eq 'Parsed' -and $s.Sha256 -eq (Get-FileHash -LiteralPath $main).Hash) 'source digest and line bounds'
Check-Registry ($rows[0].Comparison -eq 'No match' -and $null -eq $rows[0].SettingIndex -and $rows[0].Line -eq 4 -and $rows[0].StoreLine -eq 2 -and $rows[0].KeyLine -eq 3) 'saved positions and single log'
Check-Registry (($rows[0..13].State -join ',') -ceq 'Read,Unset,Withheld,Conflict,Empty,Unset,Read,Invalid,Invalid,Read,Unsupported,Withheld,Clipped,Read') 'types and evidence states'
Check-Registry ($rows[6].Value -ceq '18446744073709551615' -and $rows[9].Value -ceq '4294967295' -and $rows[9].Name -eq '8465') 'full width unsigned values'
Check-Registry ($rows[15].Value -ceq '2' -and $rows[21].Line -eq $rows[21].KeyLine -and $rows[21].Value -ceq '40') 'leading zeros and inline key'
Check-Registry (($index|ConvertTo-Json -Depth 10) -notmatch 'Private|956705|Secret|Password|Credential|Unscoped') 'no path, free text, secret or missing context'
Check-Registry (@($rows|Where-Object {$_.State -ne 'Read' -and $null -ne $_.Value}).Count -eq 0) 'only numeric results retained'
Check-Registry ($rows[-2].Comparison -eq 'Outside policy' -and $null -eq $rows[-1].Name) 'non-Defender stores isolated'
$asr=Join-Path ([IO.Directory]::CreateDirectory((Join-Path $dir 'asr')).FullName) 'MPRegistry.txt'
$guard='Windows Defender Exploit Guard\ASR'
[IO.File]::WriteAllLines($asr,[string[]]@(
    'Current configuration options for location "system policy"'
    "[$guard\ASROnlyExclusions]"
    '    tool.exe [REG_DWORD] : 0'
    "[$guard\ASROnlyPerRuleExclusions]"
    '    build.exe [REG_DWORD] : 0'
    "[$guard\AttackSurfaceReductionOnlyPerRuleExclusions]"
    '    link.exe [REG_DWORD] : 0'
    "[$guard]"
    '    ExploitGuard_ASR_ASROnlyExclusions [REG_DWORD] : 1'
    '[Features]'
    '    TPExclusions [REG_DWORD] : 1'
    '[Policy Manager]'
    '    ASROnlyExclusions [REG_SZ] : C:\Sample\tool.exe'
),[Text.Encoding]::Unicode)
$asrImport=Import-MsDefenderSupportBundle -Path $asr -OutputPath (Join-Path $dir 'asr-only')
$asrRows=(Read-RegistryTest $asrImport).SupportBundle.Registry.Values
Check-Registry ((@($asrRows.State) -join ',') -ceq 'Withheld,Withheld,Withheld,Read,Read,Withheld' -and ($asrRows|ConvertTo-Json) -notmatch 'tool|build|link') 'ASR-only exclusion entries withheld'
Check-Registry ($asrRows[3].Name -ceq 'ExploitGuard_ASR_ASROnlyExclusions' -and $asrRows[4].Name -ceq 'TPExclusions') 'exclusion policy switches remain'
Check-Registry ($asrRows[5].Name -ceq 'ASROnlyExclusions') 'the setting that holds the list stays visible'
# Reports saved before these entries were withheld must still open.
$earlier=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($asrImport.JsonReport))
$first=$earlier.SupportBundle.Registry.Values[0]
$first.Key="$guard\ASROnlyExclusions";$first.Name='tool.exe';$first.State='Read';$first.Value='0';$first.Comparison='No match'
$reopened=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved registry' } ($earlier|ConvertTo-Json -Depth 24)
Check-Registry ($reopened.SupportBundle.Registry.Values.Count -eq 6) 'earlier saved report still opens'
$basic=Read-RegistryTest (Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'light'))
Check-Registry (-not $basic.SupportBundle.PSObject.Properties['Registry']) 'small profile'
$deep=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'deep') -DeepArchive
$direct=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'direct') -IncludeRegistryIndex
foreach ($saved in $deep,$direct) {
    $packet=Read-RegistryTest $saved
    $v=$packet.SupportBundle.Registry.Values
    Check-Registry ($v[0].Comparison -eq 'Agrees' -and $v[0].SettingIndex -eq 1 -and $v[0].Effective -ceq '2') 'exact root joining'
    Check-Registry ($v[1].Comparison -eq 'Label only' -and $v[1].SettingIndex -eq 8 -and $null -eq $v[1].Effective) 'no text comparison'
    Check-Registry ($v[13].Comparison -eq 'Ambiguous' -and $null -eq $v[13].SettingIndex) 'repeated configuration'
    Check-Registry ($v[14].Comparison -eq 'Differs' -and $v[14].Effective -ceq '40' -and $v[14].SettingIndex -eq 2) 'observed difference'
    Check-Registry ($v[15].Comparison -eq 'Agrees' -and $v[15].SettingIndex -eq 3 -and $v[18].SettingIndex -eq 4 -and $v[18].Effective -ceq '55') 'join by exact key even with multiple scopes'
    Check-Registry ($v[16].Comparison -eq 'Ambiguous' -and $v[17].Comparison -eq 'Ambiguous' -and $null -eq $v[17].Effective) 'repeated registry labels'
    Check-Registry ($v[19].Comparison -eq 'Hidden' -and $v[20].Comparison -eq 'Hidden') 'sensitive labels suppressed'
    Check-Registry (($v[21..24].Comparison -join ',') -eq 'Agrees,Agrees,Agrees,Agrees') 'all five stores remain distinct'
}
$null=Export-MsDefenderWorkbook -ReportPath $one.JsonReport,$deep.JsonReport -OutputPath (Join-Path $dir 'registry.xlsx')
$raw=[IO.File]::ReadAllText($deep.JsonReport)
foreach ($bad in 'type','hash','match','wrongKey','effective','extra','file','order','negative','forged','state','count','hidden','overlong','index','source','fold','keyLine','context','coverage','origin','malformed','occupied','limited','budget','long') {
    $old=ConvertFrom-Json -InputObject $raw
    $model=$old.SupportBundle.Registry
    $v=$model.Values
    switch ($bad) {
        type { $v[0].Value=2 }
        hash { $model.Sources[0].Sha256='F'*64 }
        match { $v[14].Comparison='Agrees' }
        wrongKey { $v[14].Key='Other' }
        effective { $v[14].Effective='30' }
        extra { $v[2].Value='SECRET' }
        file { $old.CABIntelligence.Settings[0].File='other/MPSupportEffectiveConfig.json' }
        order { $v[1].Line=$v[0].Line }
        negative { $v[6].Value='-1' }
        forged { $v[6].Value='18446744073709551616' }
        state { $v[4].State='Read' }
        count { $model.Sources[0].Attempts++ }
        hidden { $v[19].Name='Sensitive' }
        overlong { $model.Sources[0].LongLines=0 }
        index { $v[0].SettingIndex=0 }
        source { $v[0].SourceId=0 }
        fold { $v[6].Value='01' }
        keyLine { $v[15].KeyLine=$v[14].Line }
        context { $v[10].Key='Absent' }
        coverage { $model.Values=$v[0..5] }
        origin { $old.CABIntelligence.Settings[1].SourceHash='F'*64 }
        long { $model.Sources[0].LongLines=$model.Sources[0].Lines }
        malformed { $model.Sources[0].Malformed=$model.Sources[0].Lines-$model.Sources[0].LongLines }
        occupied { $model.Sources[0].Ignored=$model.Sources[0].Lines-$model.Sources[0].Attempts }
        limited { $model.Sources[0].Limit='Index size limit' }
        budget { $model.Sources[0].Status='Sampled';$model.Sources[0].Limit='Combined line limit';foreach($x in $v){if ($x.Comparison -notin 'Hidden','Outside policy'){$x.Comparison='Multiple logs';$x.SettingIndex=$null;$x.Effective=$null}} }
    }
    $rejected=$false
    try { $null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved registry' } ($old|ConvertTo-Json -Depth 24) }
    catch { $rejected=$_.Exception.Message -like 'Invalid registry index*' }
    Check-Registry $rejected "reject altered $bad"
}
$damaged=[IO.Directory]::CreateDirectory((Join-Path $dir 'damaged')).FullName
$testlog=Join-Path $damaged 'MPRegistry.txt'
foreach ($case in 'inline','hive','indented','bracket','newstore') {
    $text=switch($case) {
        inline { $lines[1]; '[Scan] truncated';$lines[19] }
        hive { '[HKEY_CURRENT_USER\Software\Test] truncated';'[HKEY_CURRENT_USER\Software\Demo]';$lines[19] }
        indented { $lines[1];$lines[2];'    [Exclusions\Processes]';'    Payroll.exe [REG_DWORD] : 0' }
        bracket { $lines[1];$lines[2];'    [Exclusions\Processes';'    Payroll.exe [REG_DWORD] : 0' }
        newstore { $lines[1];$lines[2];'    Current configuration options for location "OTHER"';'    Payroll.exe [REG_DWORD] : 0' }
    }
    [IO.File]::WriteAllLines($testlog,[string[]]$text)
    $edge=Read-RegistryTest (Import-MsDefenderSupportBundle $testlog (Join-Path $dir "bad-$case"))
    $rows=$edge.SupportBundle.Registry.Values
    $expected=if($case -eq 'hive') {1} else {0}
    Check-Registry ($rows.Count -eq $expected) "no context carried across $case"
}
$absolute=[IO.Directory]::CreateDirectory((Join-Path $dir 'absolute')).FullName
[IO.File]::WriteAllLines((Join-Path $absolute 'MPRegistry.txt'),@(
    $lines[1],$lines[2],$lines[3],
    '[HKEY_USERS\Default\Software\Demo]',$lines[3],
    $lines[1],'[HKEY_CURRENT_CONFIG\Software\Demo]',$lines[3],
    $lines[1],'[HKLM\Demo]',$lines[3],
    $lines[1],'[HKEY_CLASSES_ROOT\Demo]',$lines[3]
))
$abs=Read-RegistryTest (Import-MsDefenderSupportBundle $absolute (Join-Path $dir 'hives') -IncludeRegistryIndex)
Check-Registry ($abs.SupportBundle.Registry.Values.Count -eq 5 -and @($abs.SupportBundle.Registry.Values|Where-Object Comparison -eq 'Outside policy').Count -eq 4) 'absolute registry hives never become relative policy keys'
Add-Type -AssemblyName System.IO.Compression.FileSystem
foreach($version in 'archive','current','backup') {
    $package=Join-Path $dir "$version.zip"
    $zip=[IO.Compression.ZipFile]::Open($package,[IO.Compression.ZipArchiveMode]::Create)
    try {
        $inputs=if($version -eq 'archive') {'MPRegistry.txt.bak','MPRegistry.txt'} elseif($version -eq 'current') {'MPRegistry.txt','MPRegistry.txt.bak'} else {'MPRegistry.txt.bak'}
        foreach($f in $inputs){$null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$main,$f)}
        $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$config,'MPSupportEffectiveConfig.json')
    } finally { $zip.Dispose() }
    $test=Import-MsDefenderSupportBundle $package (Join-Path $dir "zipped-$version") -IncludeRegistryIndex
    $data=(Read-RegistryTest $test).SupportBundle.Registry
    $expect=if($version -eq 'backup') {'Multiple logs'} else {'Agrees'}
    Check-Registry ($data.Values.Count -eq 27 -and $data.Values[0].Comparison -eq $expect) "copy order $version"
    Copy-Item -LiteralPath $test.JsonReport -Destination (Join-Path $OutputRoot "registry-$version.json") -Force
}
$bracketRoot=[IO.Directory]::CreateDirectory((Join-Path $dir 'brackets')).FullName
$bracketFile=Join-Path $bracketRoot 'MPRegistry.txt'
[IO.File]::WriteAllLines($bracketFile,@(
    $lines[1],$lines[24],
    '    [QA] PrivateApp.exe [REG_DWORD] : 0',
    '    Payroll.exe [REG_DWORD] : 0',
    '    [.] CloudBlockLevel [REG_DWORD] : 2',
    '    CloudBlockLevel [REG_DWORD] : 2',
    '    Current configuration options for location "mdm policy"',
    '    [Scan] ScanAvgCPULoadFactor [REG_DWORD] : 2',
    '    Windows Setup keys from "SYSTEM\Setup"',
    '    [HKEY_CURRENT_USER\Software\Test] Private.exe [REG_DWORD] : 0'
))
[IO.File]::Copy($config,(Join-Path $bracketRoot 'MPSupportEffectiveConfig.json'))
$brackets=Read-RegistryTest (Import-MsDefenderSupportBundle $bracketRoot (Join-Path $dir 'bracket-report') -IncludeRegistryIndex)
$guard=$brackets.SupportBundle.Registry.Values
Check-Registry ($guard.Count -eq 4 -and @($guard|Where-Object {$_.KeyLine -ne 2 -or $_.Comparison -ne 'Hidden' -or $_.Name -or $_.SettingIndex}).Count -eq 0) 'indented brackets do not replace the active key or store'
$otherSource=[IO.Directory]::CreateDirectory((Join-Path $dir 'scopes')).FullName
[IO.File]::WriteAllLines((Join-Path $otherSource 'MPRegistry.txt'),@(
    $lines[1],$lines[2],
    '    DisableTokenRecovery [REG_DWORD] : 1 (0x1)',
    '    OtherToken [REG_DWORD] : 123 (0x7B)',
    '[Exclusions]',
    '    DisableAutoExclusions [REG_DWORD] : 0',
    '    ExclusionsDisruptionMode [REG_DWORD] : 1',
    '    PrivateProcess [REG_DWORD] : 312',
    '[HKEY_CURRENT_USER\Software\Test\{GUID}]',
    '    SecretData [REG_BINARY] : 32 11',
    '[HKEY_CURRENT_USER\Software\Settings]',
    '    Mode [REG_DWORD] : 4'
))
$scopes=Read-RegistryTest (Import-MsDefenderSupportBundle $otherSource (Join-Path $dir 'wide') -IncludeRegistryIndex)
$obs=$scopes.SupportBundle.Registry.Values
Check-Registry ($obs.Count -eq 7 -and ($obs.State -join ',') -ceq 'Read,Withheld,Read,Read,Withheld,Withheld,Read') 'saved current user cells and known policy controls'
Check-Registry (($obs|ConvertTo-Json -Depth 10) -notmatch 'Private|OtherToken|Secret|GUID|123|312') 'narrow exceptions retain label protection'
$other=[IO.Directory]::CreateDirectory((Join-Path $src 'older')).FullName
$copy=Join-Path $other 'MPRegistry.txt'
[IO.File]::Copy($main,$copy)
$twice=Read-RegistryTest (Import-MsDefenderSupportBundle $src (Join-Path $dir 'twice') -IncludeRegistryIndex)
Check-Registry ($twice.SupportBundle.Registry.Sources[1].DuplicateOf -eq 1 -and $twice.SupportBundle.Registry.Values.Count -eq 27 -and $twice.SupportBundle.Registry.Values[0].Comparison -eq 'Agrees') 'identical exports'
[IO.File]::WriteAllLines($copy,@($lines[1],$lines[2],$lines[3],('[Damaged'+[char]0+']'),$lines[3],'[InvalidKey',$lines[3]))
$both=Read-RegistryTest (Import-MsDefenderSupportBundle $src (Join-Path $dir 'both') -IncludeRegistryIndex)
Check-Registry ($both.SupportBundle.Registry.Values.Count -eq 28 -and @($both.SupportBundle.Registry.Values|Where-Object SettingIndex).Count -eq 0) 'different exports and damaged key boundaries'
[IO.File]::Copy($main,$copy,$true)
[IO.File]::WriteAllText((Join-Path $other 'MPSupportEffectiveConfig.json'),'{"settings":[]}')
$conflict=Read-RegistryTest (Import-MsDefenderSupportBundle $src (Join-Path $dir 'conflict') -IncludeRegistryIndex)
Check-Registry (@($conflict.SupportBundle.Registry.Values|Where-Object SettingIndex).Count -eq 0 -and $conflict.SupportBundle.Registry.Values[0].Comparison -eq 'Multiple logs') 'different effective snapshots'
Copy-Item -LiteralPath $deep.HtmlReport -Destination (Join-Path $OutputRoot 'registry.html') -Force
Copy-Item -LiteralPath $one.HtmlReport -Destination (Join-Path $OutputRoot 'registry-single.html') -Force
Copy-Item -LiteralPath $deep.JsonReport -Destination (Join-Path $OutputRoot 'registry.json') -Force
Copy-Item -LiteralPath $main -Destination (Join-Path $OutputRoot 'registry-example.txt') -Force
Write-Host "[PASS] $($checks.Count) registry evidence, comparison and validation checks."
