#Requires -Version 5.1
# No native collection. The ID, pointer and clock values are synthetic.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('nativeio-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param($Folder,$Out)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-NativeIo([bool]$Pass,[string]$Message) {
        if (-not $Pass) {throw "File event check failed for $Message"}
        $checks.Add($Message)
    }
    Initialize-ScanReader
    function New-Window([int]$Limit=20,[int]$Pending=12,[int]$Owner=0) {
        [DefenderEvidence.FileWindow]::new('D:\Project','\Device\HarddiskVolume99',$Limit,$Pending,$Owner)
    }
    $origin=[datetimeoffset]::Parse('2026-03-04T10:11:12.1234567Z').UtcDateTime.ToFileTimeUtc()
    $w=New-Window
    $path='\Device\HarddiskVolume99\Project\sub\test.obj'
    $w.Begin(12,101,501,4900,$origin,$path)
    $w.End(101,($origin+42),0)
    $w.Begin(16,202,501,4900,($origin+50),'')
    $w.Begin(15,303,501,4900,($origin+71),'')
    $w.End(303,($origin+81),0)
    $w.End(202,($origin+99),3221225473)
    $w.Begin(13,404,501,4900,($origin+130),'')
    $w.End(404,($origin+150),0)
    $w.Begin(14,505,501,4900,($origin+200),'')
    $w.End(505,($origin+211),0)
    $w.Begin(15,606,501,4900,($origin+289),'')
    $w.End(606,($origin+301),0)
    $snap=$w.Finish()
    Check-NativeIo ($snap.Pairs -eq 5 -and $snap.Eligible -eq 5 -and $snap.Pending -eq 0 -and $snap.Rows.Count -eq 5 -and $snap.OpenFiles -eq 0) 'link a file only from confirmed create through close'
    Check-NativeIo ($snap.Rows[0][2] -eq 'D:\Project\sub\test.obj' -and $snap.Rows[0][1] -eq 4900 -and $snap.Rows[0][0] -eq $origin) 'exact creator time and drive mapping'
    Check-NativeIo ($snap.Rows[1][3] -eq 'Read' -and $snap.Rows[1][4] -eq 10 -and $snap.Rows[2][4] -eq 49 -and $snap.Rows[2][5] -eq 3221225473) 'interleaved completion, unsigned error, 100 ns units'
    Check-NativeIo ($snap.TotalTicks -eq 132 -and $snap.Omitted -eq 0) 'sum exact ticks including failed operations'
    $isolated=New-Window -Owner 4900
    foreach ($other in '\Device\HarddiskVolume99\Project2\ignored.bin','\Device\HarddiskVolume991\Project\other.txt',
            'D:\Project\..\private.txt','D:\Project\.\dot','D:\Private\unrelated.obj','D:\Project\sub\..\a.txt','\\remote\share\test.obj') {
        $isolated.Begin(12,101,501,4900,$origin,$other)
        $isolated.End(101,($origin+41),0)
    }
    $isolated.Begin(12,222,555,4900,$origin,$path)
    $isolated.End(222,($origin+100),0)
    $isolated.Begin(15,221,555,4901,($origin+101),'')
    $isolated.End(221,($origin+150),0)
    $isolated.Begin(12,223,555,4900,($origin+200),'D:\Private\unrelated.obj')
    $isolated.End(223,($origin+251),0)
    $isolated.Begin(16,228,555,4900,($origin+260),'')
    $isolated.End(228,($origin+301),0)
    $private=$isolated.Finish()
    Check-NativeIo ($private.Pairs -eq 1 -and $private.OpenFiles -eq 0 -and $private.Rows.Count -eq 1) 'scope boundary, exact PID and out-of-scope object reuse'
    $failed=New-Window
    $failed.Begin(12,1,1,4900,$origin,$path)
    $failed.End(1,($origin+47),3221225473)
    $failed.Begin(15,2,1,4900,($origin+60),'')
    $failed.End(2,($origin+71),0)
    Check-NativeIo ($failed.Finish().Pairs -eq 1) 'failed open never provides a file identity'
    $collision=New-Window
    $collision.Begin(12,111,1,4900,$origin,$path)
    $collision.Begin(12,111,2,4900,($origin+5),$path)
    $collision.End(111,($origin+7),0)
    $collision.End(111,($origin+9),0)
    $collision.Begin(12,112,3,4900,($origin+10),$path)
    $collision.End(112,($origin+9),0)
    $c=$collision.Finish()
    Check-NativeIo ($c.Pairs -eq 0 -and $c.ReusedRequests -eq 1 -and $c.InvalidTimes -eq 1 -and $c.OpenFiles -eq 0) 'no ambiguous or backwards pair'
    $late=New-Window
    $late.Begin(12,11,45,4900,$origin,$path)
    $late.Begin(12,12,45,4900,($origin+50),'D:\Private\other.obj')
    $late.End(11,($origin+75),0)
    $late.Begin(15,13,45,4900,($origin+100),'')
    $late.End(13,($origin+115),0)
    Check-NativeIo ($late.Finish().Pairs -eq 0) 'late old create cannot map a reused object'
    $bounded=New-Window 2 3
    $bounded.Begin(12,1,11,4900,$origin,$path)
    $bounded.End(1,($origin+3),0)
    foreach ($n in 1..4) {
        $bounded.Begin(15,($n+2),11,4900,($origin+$n*10),'')
        $bounded.End(($n+2),($origin+$n*10+4),0)
    }
    foreach ($n in 1..4) { $bounded.Begin(15,($n+20),11,4900,($origin+$n*100),'') }
    $b=$bounded.Finish()
    Check-NativeIo ($b.Pending -eq 3 -and $b.CapacityDrops -eq 1 -and $b.Omitted -eq 3 -and $b.Rows.Count -eq 2 -and $b.TotalTicks -eq 19) 'bounded retention and pending state'
    Check-NativeIo ($b.Rows[0][0] -eq ($origin+30) -and $b.Rows[1][0] -eq ($origin+40)) 'tail ordering'
    function New-MockRecord([int]$Id,[uint64]$Request,[uint64]$File,[string]$Name,[uint32]$Status) {
        $size=switch ($Id) {12 {34+2*$Name.Length} 24 {20} 15 {48} 16 {48} default {28}}
        $bytes=[byte[]]::new($size)
        $start=if ($Id -eq 15 -or $Id -eq 16) {8} else {0}
        [BitConverter]::GetBytes($Request).CopyTo($bytes,$start)
        [BitConverter]::GetBytes($File).CopyTo($bytes,($start+8))
        if ($Id -eq 12) { [Text.Encoding]::Unicode.GetBytes($Name).CopyTo($bytes,32) }
        if ($Id -eq 24) { [BitConverter]::GetBytes($Status).CopyTo($bytes,16) }
        ,$bytes
    }
    $decoder=New-Window
    $sequence=0
    foreach ($eventId in 12,15,16,13,14) {
        $sequence++
        $buf=New-MockRecord $eventId $sequence 401 $path
        $now=$origin+$sequence*500
        $decoder.Decode($eventId,1,440,$now,$buf,$buf.Length)
        $end=New-MockRecord 24 $sequence 0 '' 0
        $decoder.Decode(24,0,440,($now+9),$end,20)
    }
    $decoded=$decoder.Finish()
    Check-NativeIo (($decoded.Rows|ForEach-Object {$_[3]}) -join ',' -eq 'Create,Read,Write,Cleanup,Close' -and
        $decoded.TotalTicks -eq 45 -and $decoded.InvalidSchema -eq 0) 'installed x64 event layouts'
    foreach ($test in 'partial','version','oversize','odd','unterminated','innerNull','surrogate','shortRead','readerVersion','shortEnd','endVersion') {
        $decoder=New-Window
        $decoder.Begin(12,1,304,4900,$origin,$path)
        $decoder.End(1,($origin+27),0)
        $decoder.Begin(15,100,304,4900,($origin+31),'')
        $buffer=New-MockRecord 12 23 304 $path
        $length=$buffer.Length
        $v=1
        $id=12
        switch ($test) {
            partial { $length=32 }
            version { $v=0 }
            oversize { $length++ }
            odd { $length-- }
            unterminated { $buffer[-2]=64 }
            innerNull { $buffer[32]=0 }
            surrogate { $buffer[33]=0xd9 }
            shortRead { $id=15; $length=44 }
            readerVersion { $id=16;$v=0;$length=48 }
            shortEnd { $id=24;$v=0;$length=18 }
            endVersion { $id=24;$length=20 }
        }
        $decoder.Decode($id,$v,4900,($origin+40),$buffer,$length)
        $decoder.End(100,($origin+80),0)
        $decoder.Begin(15,102,304,4900,($origin+84),'')
        $decoder.End(102,($origin+90),0)
        $malformed=$decoder.Finish()
        Check-NativeIo ($malformed.InvalidSchema -eq 1 -and $malformed.Pairs -eq 1 -and $malformed.OpenFiles -eq 0 -and
            $malformed.Pending -eq 0 -and $malformed.Unconfirmed -eq 1) "reject malformed $test without preserving links"
    }
    foreach ($badRoot in 'D:\','D:\xxx\..\other','D:\example\\sub','D:\other\..','D:\A:other','D:\program*','\\server\share','D:\X.\sub','D:\X \sub') {
        $stopped=$false
        try { $null=[DefenderEvidence.FileWindow]::new($badRoot,'\Device\HarddiskVolume99',10,10,0) } catch { $stopped=$true }
        Check-NativeIo $stopped 'reject unsafe or ambiguous directory'
    }
    $noKey=New-Window
    $noKey.Begin(12,1,0,55,$origin,$path)
    $noKey.Begin(12,2,991,[uint32]::MaxValue,$origin,$path)
    $noKey.End(2,($origin+16),0)
    $missing=$noKey.Finish()
    Check-NativeIo ($missing.UnknownPids -eq 1 -and $missing.MissingKeys -eq 1 -and $missing.Rows[0][1] -eq -1) 'preserve absent pid and discard missing object'

    $summary=New-FileIoTrace 100 $null
    $summary.ReadWindows($snap.Rows,[datetime]::FromFileTimeUtc($origin-170),$false)
    $list=$summary.Rows
    Check-NativeIo ($summary.Summary.Origin -eq 'Windows ETW' -and $summary.Summary.Clock -eq 'Request start' -and
        $summary.Summary.Retained -eq 5 -and $summary.Summary.TotalUs -eq 12 -and $summary.Summary.Errors -eq 1) 'live clock and integer microseconds for interoperability'
    Check-NativeIo ($list[0].OffsetTicks -eq 0 -and $list[1].OffsetTicks -eq 71 -and $list[2].OffsetTicks -eq 50 -and
        $list[0].DurationTicks -eq 42 -and $list[2].DurationTicks -eq 49 -and $list[2].StatusCode -eq '0xC0000001' -and
        $list[0].Utc -eq '2026-03-04T10:11:12.1234567Z' -and $list[0].ProcessName -eq '') 'retained row accuracy with completion order'
    $emptyName=New-FileIoTrace 100 $null
    $emptyName.ReadWindows($missing.Rows,[datetime]::FromFileTimeUtc($origin-170),$true)
    Check-NativeIo ($null -eq $emptyName.Rows[0].ProcessId -and $emptyName.Rows[0].ProcessName -eq '') 'unknown PID never becomes system'
    $fromSnap=New-FileIoCapture $snap 'D:\Project' 4900 10 100 0 0 'Not collected'
    $render=Write-FileIoReport $summary $Folder 100 'Example' 10 $fromSnap
    $report=Read-DefenderReport $render.JsonReport
    Check-NativeIo ($report.IoTrace.Capture.TotalTicks -eq 132 -and $report.IoTrace.Capture.RetainedTicks -eq 132 -and
        $report.IoTrace.Capture.SessionClosed -and $report.IoTrace.Capture.ScopeRoot -eq 'D:\Project') 'saved native clock and coverage'
    [IO.File]::Copy($render.HtmlReport,(Join-Path $Out 'io-native.html'),$true)
    [IO.File]::Copy($render.JsonReport,(Join-Path $Out 'io-native.json'),$true)
    $privateView=ConvertTo-RedactedReport $report @{} 1
    $clean=$privateView|ConvertTo-Json -Depth 20
    Check-NativeIo ($clean -notmatch 'test\.obj|Project|4900|2026-03|C0000001|ProcessId|ScopeRoot|HarddiskVolume|Utc|SourceHash' -and
        $privateView.IoTrace.Rows[1].OffsetTicks -eq 71 -and $privateView.IoTrace.Capture.Pairs -eq 5) 'private aliases keep relative time and coverage'
    Export-MsDefenderDashboard -ReportPath $render.JsonReport -Redact -Force -OutputPath (Join-Path $Out 'io-native-private.html')|Out-Null
    $raw=[IO.File]::ReadAllText($render.JsonReport)
    foreach ($key in 'ticks','offset','late','utc','pid','path','outside','clock','negative','counter','sum','count','limit','flag','hash','imported','pidtype','fraction','filters','seconds') {
        $bad=$raw|ConvertFrom-Json
        $q=$bad.IoTrace
        $h=$q.Capture
        switch ($key) {
            ticks {$q.Rows[0].DurationTicks=43}
            offset {$q.Rows[1].OffsetTicks=70}
            late {$q.Rows[0].DurationTicks=111}
            utc {$q.Rows[0].Utc='2026-03-04T10:11:12.1234560Z'}
            pid {$q.Rows[1].ProcessId=501}
            path {$h.ScopeRoot='D:\Project2'}
            outside {$h.ScopeRoot='D:\Pro'}
            clock {$q.Summary.Clock='Observer time'}
            negative {$h.Pending=-1}
            counter {$h.CapacityDrops=999}
            sum {$h.TotalTicks=128}
            count {$h.Pairs=77}
            limit {$h.Limit=1}
            flag {$h.SessionClosed=$false}
            hash {$q.Summary.SourceHash='D'*64}
            imported {$q.Summary.ImportedExtensions=2}
            pidtype {$h.ProcessId='4900'}
            fraction {$q.Summary.ReportedFraction=0.1}
            filters {$h.FilterStatus='no'}
            seconds {$h.DurationSeconds=9}
        }
        $copy=Join-Path $Folder "invalid-$key.json"
        [IO.File]::WriteAllText($copy,($bad|ConvertTo-Json -Depth 20 -Compress))
        $failed=$false
        try { $null=Read-DefenderReport $copy } catch { $failed=$true }
        Check-NativeIo $failed "reject inconsistent $key on re-read"
    }
    $invalidSession=@{ScopeRoot='\\server\share\sample';OutputPath=$Folder;DurationSeconds=2}
    $blocked=$false
    try { Watch-MsDefenderFileIo @invalidSession|Out-Null } catch { $blocked=$_.Exception.Message -match 'local|64-bit' }
    Check-NativeIo $blocked 'reject UNC before opening a session'
    foreach ($arg in @(@{DurationSeconds=301},@{DurationSeconds=0},@{Limit=100001},@{ProcessId=-1},@{TopN=10001},@{Calibrate=$true;BaselineUs=@{}})) {
        $blocked=$false
        try { Watch-MsDefenderFileIo -ScopeRoot '\\server\share\sample' -OutputPath $Folder @arg | Out-Null }
        catch { $blocked=$_.Exception -is [Management.Automation.ParameterBindingException] }
        Check-NativeIo $blocked 'bound the capture or reject conflicting baseline sources'
    }
    $blocked=$false
    try { Measure-MsDefenderFileBaseline -Path '\\server\share\sample'|Out-Null } catch { $blocked=$_.Exception.Message -match 'local|64-bit' }
    Check-NativeIo $blocked 'probe only in a local directory'
    $lines=@('header with different localization','-------------------   ----------    -----------  -----',
        'Driver Name                  17         12345.14    0','OtherName                0     245,500   1')
    $filters=@(ConvertFrom-FileIoFilter $lines)
    Check-NativeIo ($filters.Count -eq 2 -and $filters[0].DriverName -ceq 'Driver Name' -and $filters[0].Instances -eq 17 -and
        $filters[0].Altitude -eq 12345.14 -and $filters[1].Altitude -eq 245.5 -and $filters[1].VendorProduct -eq '') 'localized filter inventory without vendor assumptions'
    foreach ($invalid in 'not a filter','SomeName    0  123  ?','OtherName  15     111    0','SomeName  9999999999999  0  0','Recent   12  -1234  0') {
        $invalidFilter=$false
        try { ConvertFrom-FileIoFilter ($lines+@($invalid)) | Out-Null } catch { $invalidFilter=$true }
        Check-NativeIo $invalidFilter 'incomplete or duplicate inventories are unavailable'
    }
    $probePath=[IO.Directory]::CreateDirectory((Join-Path $Folder 'probe')).FullName
    [IO.File]::WriteAllText((Join-Path $probePath 'keep.txt'),'unrelated')
    $result=Invoke-FileIoProbe $probePath 11
    Check-NativeIo ($result.Samples.Length -eq 11 -and $result.Trim -eq 2 -and $result.SizeBytes -eq 4096 -and
        @(Get-ChildItem -LiteralPath $probePath -Force).Count -eq 1 -and [IO.File]::ReadAllText((Join-Path $probePath 'keep.txt')) -eq 'unrelated') 'verify owned files and clean only those files'
    foreach ($field in 'Create','Read','Write','Delete') {
        $series=@($result.Samples|ForEach-Object { $_.($field+'Us') }|Sort-Object)
        $expected=[math]::Floor(($series[2..8]|Measure-Object -Sum).Sum/7)
        Check-NativeIo ($result.BaselineUs[$field] -eq $expected) "recompute $field trimmed mean"
    }
    $cal=New-FileIoTrace 100 $result.BaselineUs
    $cal.ReadWindows($snap.Rows,[datetime]::FromFileTimeUtc($origin-170),$false)
    foreach ($filter in $filters) { $cal.Filters.Add($filter) }
    $fromSnap.FilterStatus='Collected'
    $withProbe=Write-FileIoReport $cal $Folder 100 'Example' 10 $fromSnap $result
    $live=Read-DefenderReport $withProbe.JsonReport
    Check-NativeIo ($live.IoTrace.Calibration.Count -eq 11 -and $live.IoTrace.Filters.Count -eq 2 -and
        $live.IoTrace.Summary.BaselineSource -eq 'Local probe') 'capture checked calibration'
    [IO.File]::Copy($withProbe.HtmlReport,(Join-Path $Out 'io-probe.html'),$true)
    [IO.File]::Copy($withProbe.JsonReport,(Join-Path $Out 'io-probe.json'),$true)
    foreach ($badKey in 'source','mean','sample','missing','length','id') {
        $bad=[IO.File]::ReadAllText($withProbe.JsonReport)|ConvertFrom-Json
        $q=$bad.IoTrace
        switch ($badKey) {
            source {$q.Summary.BaselineSource='Supplied'}
            mean {$q.Summary.ReadUs++}
            sample {foreach ($sample in $q.Calibration) {$sample.CreateUs++}}
            missing {$q.Calibration=$null}
            length {$q.Calibration=@($q.Calibration[0])}
            id {$q.Calibration[0].Ordinal++}
        }
        $copy=Join-Path $Folder "wrong-$badKey.json"
        [IO.File]::WriteAllText($copy,($bad|ConvertTo-Json -Depth 20 -Compress))
        $failed=$false
        try { $null=Read-DefenderReport $copy } catch { $failed=$true }
        Check-NativeIo $failed "reject inconsistent reference $badKey"
    }
    $book=Export-MsDefenderWorkbook -ReportPath $withProbe.JsonReport -OutputPath (Join-Path $Folder 'native.xlsx')
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
        try { $tabs=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
        foreach ($tab in 'IoCapture','IoCalibration','IoFilters') {Check-NativeIo ($tabs -contains $tab) "include $tab in workbook"}
    } finally { $zip.Dispose() }
    # Resolve this test process without observing any other process.
    if ($env:OS -eq 'Windows_NT') {
        $lookup=[DefenderEvidence.FileProcessNames]::new()
        $birth=[Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().ToFileTimeUtc()
        $stamp=[datetime]::UtcNow.ToFileTimeUtc()
        $ownName=$lookup.Lookup($PID,$stamp)
        Check-NativeIo ($ownName -ceq [Diagnostics.Process]::GetCurrentProcess().ProcessName) 'resolve process while running'
        Check-NativeIo ($lookup.Lookup($PID,($birth-500000)) -ceq '' -and $lookup.Lookup(0,$stamp) -ceq '' -and
            $lookup.Lookup(-1,$stamp) -ceq '') 'neither PID reuse nor idle manufacture a process name'
        $startArgs=[Diagnostics.ProcessStartInfo]::new()
        $binary=if ($PSVersionTable.PSVersion.Major -lt 6) { 'powershell.exe' } else { 'pwsh.exe' }
        $startArgs.FileName=Join-Path $PSHOME $binary
        $startArgs.Arguments='-NoProfile -NonInteractive -Command "Start-Sleep -Milliseconds 900"'
        $startArgs.UseShellExecute=$false
        $startArgs.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
        $startArgs.CreateNoWindow=$true
        $child=[Diagnostics.Process]::Start($startArgs)
        try {
            Start-Sleep -Milliseconds 60
            $childLabel=$child.ProcessName
            $initial=$lookup.Lookup($child.Id,[datetime]::UtcNow.ToFileTimeUtc())
            Start-Sleep -Milliseconds 100
            $during=[datetime]::UtcNow.ToFileTimeUtc()
            Check-NativeIo ($child.WaitForExit(15000) -and $initial -ceq $childLabel) 'child identity captured before exit'
            $id=$child.Id
            $after=$child.ExitTime.ToUniversalTime().ToFileTimeUtc()+1000000
        } finally { $child.Dispose() }
        Check-NativeIo ($lookup.Lookup($id,$during) -ceq $childLabel -and
            $lookup.Lookup($id,$after) -ceq '') 'late event is verified against process exit'
        $lookup.Dispose()
    }
    $withName=New-FileIoTrace 100 $null
    [object[][]]$view=@(,([object[]]@($origin,4900,'D:\Project\x.obj','Read',111L,[uint32]0,'shortlived')))
    $withName.ReadWindows($view,[datetime]::FromFileTimeUtc($origin-170),$true)
    Check-NativeIo ($withName.Rows[0].ProcessName -ceq 'shortlived') 'keep the name verified at capture time'
    $noNames=New-FileIoTrace 100 $null
    $noNames.ReadWindows($view,[datetime]::FromFileTimeUtc($origin-170),$false)
    Check-NativeIo ($noNames.Rows[0].ProcessName -ceq '') 'honor no names even with cached evidence'
    Write-Host "[PASS] $($checks.Count) file operation pairing and scope checks."
} $dir $OutputRoot
