#Requires -Version 5.1
# Synthetic data only. No live Defender, registry or event provider calls.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
# Keep the synthetic inputs and public-command outputs outside the checkout.
# Otherwise a path rejection could mask a malformed-source test.
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('pref-test-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Confirm-History([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Preference check failed for $Case"}
    $checks.Add($Case)
}
function Get-TestDigest([string]$Value) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([text.encoding]::UTF8.GetBytes('value:'+$Value))).Replace('-','') }
    finally { $sha.Dispose() }
}
function Read-Fixture([string]$File) { ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($File)) }
function Write-Fixture($Model,[string]$File) {
    [IO.File]::WriteAllText($File,(ConvertTo-Json -InputObject $Model -Depth 20 -Compress))
}
function Confirm-Rejected([scriptblock]$Run,[string]$Case) {
    $blocked=$false
    try { & $Run|Out-Null } catch { $blocked=$true }
    Confirm-History $blocked $Case
}
$sample=& $module {
    param($Output)
    $oldRoot=$script:RepositoryRoot
    try {
        $script:RepositoryRoot=Join-Path $Output 'restricted'
        $calls=[Collections.Generic.List[string]]::new()
        function Read-DefenderPreferenceSources {
            $calls.Add('capture')
            $first=$calls.Count -eq 1
            $values=@(
                [pscustomobject]@{Name='DisableRealtimeMonitoring';CimType='Boolean';Value=$false}
                [pscustomobject]@{Name='EnableFileHashComputation';CimType='Boolean';Value=$false}
                [pscustomobject]@{Name='PromptEvidenceCollection';CimType='Boolean';Value=(-not $first)}
                [pscustomobject]@{Name='FileList';CimType='StringArray';Value=[string[]]@('D:\private\first','custom"tag','D:\private\first')}
                [pscustomobject]@{Name='Secret';CimType='String';Value='private </script><script>window.injected=true</script>'}
                [pscustomobject]@{Name='Clock';CimType='DateTime';Value=[TimeSpan]::FromTicks(30000123567L)}
                [pscustomobject]@{Name='Empty';CimType='StringArray';Value=[string[]]@()}
                [pscustomobject]@{Name='Hidden';CimType='UInt8Array';Value=$null}
                [pscustomobject]@{Name='Zero';CimType='UInt32';Value=[uint32]0}
                [pscustomobject]@{Name='EmptyText';CimType='String';Value=''}
                [pscustomobject]@{Name='Bytes';CimType='UInt8Array';Value=[byte[]]@(1)}
                [pscustomobject]@{Name='Unreadable';CimType='Instance';Value=[pscustomobject]@{Secret='private-object'}}
                [pscustomobject]@{Name='ModeNumber';CimType='UInt8';Value=[byte]1}
            )
            if ($first) { $values+=[pscustomobject]@{Name='Removed';CimType='UInt8';Value=[byte]0} }
            else {
                $values+=[pscustomobject]@{Name='NewOption';CimType='UInt8';Value=[byte]0}
                $values[3].Value=[string[]]@('custom"tag','D:\private\first','D:\private\first')
                $values[12].CimType='UInt32';$values[12].Value=[uint32]1
            }
            $status=[pscustomobject]@{
                AMRunningMode='Normal';AMProductVersion='4.18.100.1';AMEngineVersion='1.1.1.1';AntivirusSignatureVersion='1.400.1.0'
                AntivirusEnabled=$true;AMServiceEnabled=$true;RealTimeProtectionEnabled=$true;OnAccessProtectionEnabled=$true
                BehaviorMonitorEnabled=$true;IoavProtectionEnabled=$true;IsTamperProtected=$null
            }
            [pscustomobject]@{
                ComputerName='Test-Device';Status=$status;Properties=$values;MarkerId=[string](10+$calls.Count)
                MarkerTicks=[string](639000000000000000L+$calls.Count)
                HashPolicy='Disabled';HashProduct=if ($first) {'Enabled'} else {'Absent'}
            }
        }
        $forbidden=$false
        try { Export-MsDefenderPreferenceSnapshot -OutputPath $script:RepositoryRoot | Out-Null }
        catch { $forbidden=$true }
        if (-not $forbidden -or $calls.Count -ne 0) {throw 'Expected blocked destination before collection.'}
        $a=Export-MsDefenderPreferenceSnapshot -OutputPath $Output
        $b=Export-MsDefenderPreferenceSnapshot -OutputPath $Output
        $c=Compare-MsDefenderPreference -Path $a.JsonReport,$b.JsonReport -OutputPath $Output
        [pscustomobject]@{A=$a;B=$b;Pair=$c;Calls=$calls.Count}
    } finally { $script:RepositoryRoot=$oldRoot }
} $dir
Confirm-History ($sample.Calls -eq 2) 'reading saved files does not recapture'
$one=Read-Fixture $sample.A.JsonReport
$report=Read-Fixture $sample.Pair.JsonReport
$history=$report.PreferenceHistory
Confirm-History ($one.ReportMetadata.Kind -ceq 'Preferences' -and $one.PreferenceHistory.Samples.Count -eq 1) 'standalone sample'
Confirm-History ($history.Format -ceq 'Snapshot' -and $history.Identity -ceq 'Recorded' -and $history.Samples.Count -eq 2) 'two linked samples'
Confirm-History ($history.Samples[0].SourceSha256 -ceq (Get-FileHash -LiteralPath $sample.A.JsonReport).Hash) 'digest includes original bytes'
Confirm-History ($history.Samples[1].SourceSha256 -ceq (Get-FileHash -LiteralPath $sample.B.JsonReport).Hash) 'second source binding'
foreach ($file in $sample.A.JsonReport,$sample.B.JsonReport,$sample.Pair.JsonReport,$sample.Pair.HtmlReport) {
    Confirm-History ([IO.File]::ReadAllText($file) -notmatch 'private-object|private.*?first.{0,3}["'']|custom\\?"tag|window\.injected') 'no raw values'
}
$fields=@{}
foreach ($f in $one.PreferenceHistory.Samples[0].Fields) { $fields[$f.Name]=$f }
$expected=@{
    Empty='[]';EmptyText='""';Hidden='null';Zero='0';Bytes='[1]';Clock='ticks=30000123567'
    FileList='["D:\\private\\first","custom\"tag","D:\\private\\first"]';PromptEvidenceCollection='false'
}
foreach ($key in $expected.Keys) {
    Confirm-History ($fields[$key].Digest -ceq (Get-TestDigest $expected[$key])) "canonical $key"
}
Confirm-History ($fields.Unreadable.Shape -ceq 'Unsupported' -and $null -eq $fields.Unreadable.Digest) 'unavailable type'
Confirm-History ($fields.Hidden.Shape -ceq 'Null' -and $fields.Empty.Count -eq 0 -and $fields.FileList.Count -eq 3) 'null, empty list, repeated entries'
$all=@(Get-MsDefenderPreferenceChange -ReportPath $sample.Pair.JsonReport -IncludeUnchanged)
$delta=@(Get-MsDefenderPreferenceChange -ReportPath $sample.Pair.JsonReport)
Confirm-History ($all.Count -eq 15 -and $delta.Count -eq 6) 'union and explicit unknown state'
foreach ($pair in @(
    @('PromptEvidenceCollection','Changed'),@('Removed','Removed'),@('NewOption','Added'),@('ModeNumber','Type changed'),
    @('FileList','Order changed'),@('Unreadable','Unobserved'),@('Bytes','Unchanged')
)) {
    $row=@(Get-MsDefenderPreferenceChange -ReportPath $sample.Pair.JsonReport -Name $pair[0] -IncludeUnchanged)
    Confirm-History ($row.Count -eq 1 -and $row[0].Change -ceq $pair[1]) "classification $($pair[0])"
}
$flag=$delta|Where-Object Name -eq PromptEvidenceCollection
Confirm-History ($flag.BeforeValue -is [bool] -and -not $flag.BeforeValue -and $flag.AfterValue) 'bool false survives export'
$summary=& $module { param($r) [DefenderEvidence.Preferences]::Read($r) } $report
Confirm-History ($summary.Samples.Count -eq 2 -and $summary.Fields.Count -eq 28) 'source overview'
Confirm-History ($summary.Samples[0].HashPolicy -ceq 'Disabled' -and $summary.Samples[0].HashProduct -ceq 'Enabled' -and
    $summary.Samples[0].HashObserved -ceq 'Disabled' -and $summary.Samples[0].HashComparison -ceq 'Registry conflict') 'zero, one and preference stay separate'
Confirm-History ($summary.Samples[1].HashComparison -ceq 'Matches preference' -and $null -eq $summary.Samples[1].Tamper) 'observed zero and unavailable control'
foreach ($bad in @(
    @($sample.B.JsonReport,$sample.A.JsonReport),@($sample.A.JsonReport,$sample.A.JsonReport),@($sample.A.JsonReport,$sample.Pair.JsonReport)
)) {
    Confirm-Rejected { Compare-MsDefenderPreference -Path $bad -OutputPath $dir } 'reject out of order, duplicate or derived history'
}
Confirm-Rejected { Export-MsDefenderDashboard -ReportPath $sample.Pair.JsonReport -Redact -OutputPath (Join-Path $dir 'shared.html') } 'private report cannot be redacted'
Confirm-Rejected { Export-MsDefenderWorkbook -ReportPath $sample.Pair.JsonReport -Redact -OutputPath (Join-Path $dir 'shared.xlsx') } 'private workbook cannot be redacted'
foreach ($fault in 'start','end','arrayNull','contentNull','machine','mixed','flag','policy','type','count','nullable','digest','array','lone','empty','source','marker','syntax','extra','shape','name','case','reserved','list','emptyhash','unsupported','mixedVersion','unknown','kind','scope') {
    $mutant=Read-Fixture $sample.Pair.JsonReport
    $s=$mutant.PreferenceHistory.Samples[1]
    $f=@{};foreach ($field in $s.Fields){ $f[$field.Name]=$field }
    switch ($fault) {
        arrayNull { $f.Bytes.Digest=$f.Hidden.Digest;$f.Bytes.ContentDigest=$f.Hidden.Digest }
        contentNull { $f.FileList.ContentDigest=$f.Hidden.Digest }
        start { $s.StartedMs=$mutant.PreferenceHistory.Samples[0].StartedMs }
        end { $s.FinishedMs=$s.StartedMs-1 }
        machine { $s.ComputerName='Other-device' }
        mixed { $mutant.PreferenceHistory.Identity='Supplied' }
        flag { $f.PromptEvidenceCollection.Value=$false }
        policy { $s.HashPolicy='GPO' }
        type { $f.Zero.Type='String' }
        count { $f.FileList.Count=0 }
        nullable { $s.Tamper=0 }
        digest { $f.Zero.Digest='0' }
        array { $f.FileList.ContentDigest=$null }
        lone { $f.Bytes.ContentDigest='1'*64 }
        empty { $s.Fields=@() }
        source { $s.SourceSha256=$mutant.PreferenceHistory.Samples[0].SourceSha256 }
        marker { $s.MarkerTicks=$null }
        syntax { $s.MarkerId='1e7' }
        extra { $s | Add-Member NoteProperty Changes @() }
        shape { $f.Clock.Shape='Text' }
        name { $f.Hidden.Name='Name - invalid' }
        case { $f.Clock.Name='filELisT' }
        reserved { $f.PromptEvidenceCollection.Name='promptevidencecollection' }
        list { $s.Fields=$s.Fields[0] }
        emptyhash { $f.Empty.ContentDigest=$f.FileList.ContentDigest }
        unsupported { $f.Unreadable.Digest='2'*64 }
        mixedVersion { $mutant.PreferenceHistory.Version=$true }
        unknown { $f.Hidden | Add-Member NoteProperty Secret 'must stay out' }
        kind { $mutant.ReportMetadata.Kind='Audit' }
        scope { $mutant.PerformanceImpactTable=@(1) }
    }
    $message=''
    try { & $module { param($text) ConvertFrom-DefenderReportJson $text 'saved' } (ConvertTo-Json -InputObject $mutant -Depth 20 -Compress) | Out-Null }
    catch { $message=$_.Exception.Message }
    Confirm-History ($message -like '*Invalid preference history*') "reject $fault"
}
$plan=@{Ticket='EXAMPLE-001';Decision='Investigate';Owner='Local fixture';Reason='Compare saved observations';ReviewBy=[datetimeoffset]::UtcNow.AddDays(1)}
if ($env:OS -eq 'Windows_NT') {
    $oldSync=$env:OneDrive
    try {
        $blockedDir=Join-Path $dir 'simulated-sync'
        $env:OneDrive=$blockedDir
        foreach ($kind in 'review','html','xlsx','snapshot','comparison') {
            $blocked=$false
            try {
                switch ($kind) {
                    review { New-MsDefenderReview @plan -ReportPath $sample.Pair.JsonReport -OutputPath $blockedDir|Out-Null }
                    html { Export-MsDefenderDashboard -ReportPath $sample.Pair.JsonReport -OutputPath (Join-Path $blockedDir 's.html') |Out-Null }
                    xlsx { Export-MsDefenderWorkbook -ReportPath $sample.Pair.JsonReport -OutputPath (Join-Path $blockedDir 's.xlsx') |Out-Null }
                    snapshot { & $module { param($dest)
                        function Read-DefenderPreferenceSources { throw 'Read provider too soon.' }
                        Export-MsDefenderPreferenceSnapshot -OutputPath $dest
                    } $blockedDir |Out-Null }
                    comparison { Compare-MsDefenderPreference -Path $sample.A.JsonReport,$sample.B.JsonReport -OutputPath $blockedDir|Out-Null }
                }
            } catch { if ($_.Exception.Message -like '*cloud sync folders*') { $blocked=$true } else {throw} }
            Confirm-History ($blocked -and -not [IO.Directory]::Exists($blockedDir)) "block synced $kind before any write"
        }
    } finally { $env:OneDrive=$oldSync }
}
$review=New-MsDefenderReview @plan -ReportPath $sample.Pair.JsonReport -OutputPath $dir
Confirm-History ((Read-Fixture $review.JsonReport).Reviews.Count -eq 1 -and @(Get-MsDefenderPreferenceChange -ReportPath $review.JsonReport).Count -eq 6) 'preserve private review and evidence'
$original=[IO.File]::ReadAllText($sample.B.JsonReport)
$badPath=Join-Path $dir 'bad.json'
foreach ($broken in @(
    $original.Substring(0,$original.Length-3),
    ($original+'{}'),
    $original.Replace('"HashPolicy":','"hashpolicy":"Absent","HashPolicy":'),
    $original.Replace('"HashPolicy":','"\u0048ashPolicy":"Disabled","HashPolicy":'),
    (' '*524289+$original)
)) {
    [IO.File]::WriteAllText($badPath,$broken)
    Confirm-Rejected { Compare-MsDefenderPreference -Path $sample.A.JsonReport,$badPath -OutputPath $dir } 'reject damaged or out-of-bound source'
}
$legacy=@(foreach ($i in 0..2) {
    $value=if ($i -eq 0) { 'false' } else {'true'}
    $item=[pscustomobject]@{
        When=([datetimeoffset]::Parse('2026-02-03T14:00:00+02:00')).AddMinutes($i).ToString('o')
        Defender=[pscustomobject]@{
            AMRunningMode='Normal';AntivirusEnabled=$true;AMServiceEnabled=$true;RealTimeProtectionEnabled=$true
            OnAccessProtectionEnabled=$true;BehaviorMonitorEnabled=$true;IoavProtectionEnabled=$true;IsTamperProtected=$false
        }
        LastRecord=17000000+$i
        PreferenceHashes=[pscustomobject]@{
            PromptEvidenceCollection=Get-TestDigest $value
            Unset=Get-TestDigest ''
            Custom=Get-TestDigest '0'
        }
    }
    $path=Join-Path $dir "guard-$i.json"
    Write-Fixture $item $path
    $path
})
Confirm-Rejected { Compare-MsDefenderPreference -Path $legacy -OutputPath $dir } 'explicit legacy format'
Confirm-Rejected { Compare-MsDefenderPreference -Path $legacy -Format WindowsPowerShellGuard -OutputPath $dir } 'legacy host required'
Confirm-Rejected { Compare-MsDefenderPreference -Path $legacy -SourceHost 'Test-PC' -Format PowerShell7Guard -OutputPath $dir } 'reject incompatible empty null token'
foreach ($invalid in 'list','empty','mode','digest') {
    $guard=Read-Fixture $legacy[1]
    switch ($invalid) {
        list { $guard.Defender.RealTimeProtectionEnabled=@($false) }
        empty { $guard.Defender.RealTimeProtectionEnabled=@() }
        mode { $guard.Defender.AMRunningMode=@('Normal') }
        digest { $guard.PreferenceHashes.Custom=@(Get-TestDigest '0') }
    }
    Write-Fixture $guard $badPath
    Confirm-Rejected { Compare-MsDefenderPreference -Path $legacy[0],$badPath -SourceHost 'Test-PC' -Format WindowsPowerShellGuard -OutputPath $dir } "reject $invalid legacy input"
}
$lower=Compare-MsDefenderPreference -Path $legacy -Format windowspowershellguard -SourceHost 'Test-PC' -OutputPath $dir
Confirm-History ((Read-Fixture $lower.JsonReport).PreferenceHistory.Format -ceq 'WindowsPowerShellGuard') 'canonical legacy format'
$lower=Compare-MsDefenderPreference -Path $sample.A.JsonReport,$sample.B.JsonReport -Format snapshot -OutputPath $dir
Confirm-History ((Read-Fixture $lower.JsonReport).PreferenceHistory.Format -ceq 'Snapshot') 'canonical typed format'
$import=Compare-MsDefenderPreference -Path $legacy -SourceHost 'Test-PC' -Format WindowsPowerShellGuard -OutputPath $dir
$lrows=@(Get-MsDefenderPreferenceChange -ReportPath $import.JsonReport)
Confirm-History ($lrows.Count -eq 1 -and $lrows[0].Name -ceq 'PromptEvidenceCollection' -and $lrows[0].BeforeValue -eq $false -and $lrows[0].AfterValue -eq $true) 'hash bound legacy booleans'
$imported=[DefenderEvidence.Preferences]::Read((Read-Fixture $import.JsonReport))
Confirm-History ($imported.Samples[0].ObservedUtc -ceq '2026-02-03 12:00:00.000' -and $null -eq $imported.Samples[0].FinishedUtc -and
    $imported.Samples[0].Identity -ceq 'Supplied' -and $imported.Samples[0].HashPolicy -ceq 'Not recorded') 'preserve guard limitations and UTC'
Copy-Item -LiteralPath $import.JsonReport -Destination (Join-Path $OutputRoot 'preferences-legacy.json') -Force
foreach ($p in $legacy) { $o=Read-Fixture $p;$o.PreferenceHashes.Unset=Get-TestDigest 'null';$o.When='2026-02-03T12:0'+[IO.Path]::GetFileNameWithoutExtension($p)[-1]+':00.0000000Z';Write-Fixture $o $p }
$ps7=Compare-MsDefenderPreference -Path $legacy -SourceHost 'Test-PC' -Format PowerShell7Guard -OutputPath $dir
Confirm-History (@(Get-MsDefenderPreferenceChange -ReportPath $ps7.JsonReport).Count -eq 1) 'PowerShell guard shape'
Confirm-Rejected { Compare-MsDefenderPreference -Path $legacy -SourceHost 'Test-PC' -Format WindowsPowerShellGuard -OutputPath $dir } 'reject incompatible null token'
$guard=Read-Fixture $legacy[1]
$guard.When='2026-02-03T12:01:00.0000000'
Write-Fixture $guard $legacy[1]
Confirm-Rejected { Compare-MsDefenderPreference -Path $legacy -SourceHost 'Test-PC' -Format PowerShell7Guard -OutputPath $dir } 'explicit time offset'
function New-HashRegistryFixture($Policy,$Product) {
    $base=[pscustomobject]@{Policy=$Policy;Product=$Product;Calls=0;Closed=0;Writes=0;Missing=0;Unexpected=0}
    $base|Add-Member ScriptMethod OpenSubKey {
        param($Name,$Writable)
        $this.Calls++
        if ($Writable -isnot [bool] -or $Writable) { $this.Writes++;throw 'Expected read-only registry handle.' }
        $entry=switch -Exact ($Name) {
            'SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine' {$this.Policy}
            'SOFTWARE\Microsoft\Windows Defender\MpEngine' {$this.Product}
            default {$this.Unexpected++;throw 'Unexpected branch.'}
        }
        if ($null -eq $entry) { $this.Missing++;return }
        if ($entry -eq 'Denied') { $this.Missing++;throw 'Read failed.' }
        $key=[pscustomobject]@{Container=$this;Value=$entry}
        $key|Add-Member ScriptMethod GetValueNames {
            if ($this.Value -ne 'Other') { 'EnableFileHashComputation' }
        }
        $key|Add-Member ScriptMethod GetValueKind {
            param($Name)
            if ($Name -cne 'EnableFileHashComputation') { $this.Container.Unexpected++;throw 'Wrong value name.' }
            if ($this.Value -eq 'String') {return [Microsoft.Win32.RegistryValueKind]::String}
            [Microsoft.Win32.RegistryValueKind]::DWord
        }
        $key|Add-Member ScriptMethod GetValue {
            param($Name,$Fallback,$Options)
            if ($Name -cne 'EnableFileHashComputation' -or $null -ne $Fallback -or $Options -ne [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) {
                $this.Container.Unexpected++;throw 'Unexpected value read.'
            }
            if ($this.Value -ne 'Gone') { $this.Value }
        }
        $key|Add-Member ScriptMethod Dispose { $this.Container.Closed++ }
        $key
    }
    $base
}
$regStates=@(
    @{Value=$null;State='Absent'},@{Value='Other';State='Absent'},@{Value='String';State='Unsupported'},
    @{Value='Denied';State='Unavailable'},@{Value='Gone';State='Unavailable'},@{Value=0;State='Disabled'},
    @{Value=1;State='Enabled'},@{Value=2;State='Unsupported'},@{Value=-1;State='Unsupported'}
)
foreach ($p in $regStates) { foreach ($l in $regStates) {
    $base=New-HashRegistryFixture $p.Value $l.Value
    $row=& $module { param($registry) Read-DefenderHashSettings $registry } $base
    Confirm-History ($row.Policy -ceq $p.State -and $row.Product -ceq $l.State -and $base.Closed+$base.Missing -eq 2 -and
        $base.Calls -eq 2 -and -not $base.Unexpected -and -not $base.Writes) 'read and close the two exact registry controls'
}}
foreach ($observed in 'Enabled','Disabled','Unavailable','Not listed') {
    foreach ($policy in 'Enabled','Disabled','Absent','Unsupported','Unavailable') {
        foreach ($product in 'Enabled','Disabled','Absent','Unsupported','Unavailable') {
            $want=if ($policy -in 'Enabled','Disabled' -and $product -in 'Enabled','Disabled' -and $policy -cne $product) { 'Registry conflict' }
                elseif ($policy -notin 'Enabled','Disabled' -and $product -notin 'Enabled','Disabled') {
                    if ($observed -in 'Enabled','Disabled') { 'Preference only' } else { 'Unavailable' }
                } elseif ($observed -notin 'Enabled','Disabled') { 'Registry only' }
                elseif ($observed -in $product,$policy) { 'Matches preference' }
                else { 'Differs from preference' }
            Confirm-History ([DefenderEvidence.Preferences]::Assess($observed,$policy,$product) -ceq $want) 'all registry and observed value combinations'
        }
    }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$book=Export-MsDefenderWorkbook -ReportPath $sample.Pair.JsonReport -OutputPath (Join-Path $dir 'history.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
function Read-PreferencePart([string]$Part) {
    $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
    try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
}
try {
    $tabs=@((Read-PreferencePart 'xl/workbook.xml').workbook.sheets.sheet.name)
    $sheets=@{PreferenceSamples=2;PreferenceFields=28;PreferenceChanges=15}
    foreach ($name in $sheets.Keys) {
        $idx=[array]::IndexOf($tabs,$name)+1
        Confirm-History ($idx -gt 0) "include $name"
        $part=Read-PreferencePart "xl/worksheets/sheet$idx.xml"
        Confirm-History ($part.worksheet.sheetData.row.Count -eq $sheets[$name]+1) "record count in $name"
        Confirm-History ($null -eq $part.SelectSingleNode('//*[local-name()="f"]')) 'no executable cell'
    }
} finally { $archive.Dispose() }
Copy-Item -LiteralPath $sample.A.JsonReport -Destination (Join-Path $OutputRoot 'preferences-single.json') -Force
Copy-Item -LiteralPath $sample.Pair.JsonReport -Destination (Join-Path $OutputRoot 'preferences.json')
Copy-Item -LiteralPath $sample.Pair.HtmlReport -Destination (Join-Path $OutputRoot 'preferences.html')
Write-Host "[PASS] $($checks.Count) preference history checks."
