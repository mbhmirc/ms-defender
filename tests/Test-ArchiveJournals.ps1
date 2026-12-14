#Requires -Version 5.1
# Synthetic SQLite WAL/SHM test vectors. No database or native engine required.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('journal-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Journal([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "SQLite journal evidence failed for $Name"}
    $checks.Add($Name)
}
function Convert-TestHex([string]$Text) {
    $b=[byte[]]::new($Text.Length/2)
    for ($i=0;$i -lt $b.Length;$i++) { $b[$i]=[Convert]::ToByte($Text.Substring(2*$i,2),16) }
    ,$b
}
# Checksums cover the fixed page, its frame header and the entire prefix.
# A transaction ends at frames 2 and 3. The fourth frame is uncommitted.
$sets=@(
    [pscustomobject]@{
        PageSize=512
        Header='377f0682002de21800000200000000581234567876543210a5213725c52d6340'
        Frames=@('00000001000000001234567876543210d92061c6b47adab0',
            '00000003000000031234567876543210bfc927f8772ea9a7',
            '000000030000000312345678765432104d15fa3d3f76d074',
            '00000004000000001234567876543210a59e8de257f6882c')
        Index=@('18e22d000000000001000000010000020200000003000000f827c9bfa7a92e77123456787654321001352f8527e71cda',
            '18e22d0000000000010000000100000203000000030000003dfa154d74d0763f12345678765432105d00116898ab9312')
    }
    [pscustomobject]@{
        PageSize=65536
        Header='377f0683002de21800010000000000581234567876543210283b1da7456927c8'
        Frames=@('00000001000000001234567876543210eb2494add84a4e68',
            '00000003000000031234567876543210e48556469559239f',
            '0000000300000003123456787654321087275d83a482115a',
            '0000000400000000123456787654321078128820fb6ebfca')
        Index=@('002de2180000000000000001010100010000000200000003e48556469559239f12345678765432107eb82dfb77b36601',
            '002de218000000000000000101010001000000030000000387275d83a482115a1234567876543210d3252a357deb5736')
    }
)
function Write-Sample([string]$Name,[int]$V=0,[string]$Issue='') {
    $inputData=$sets[$V]
    $size=$inputData.PageSize
    $log=[byte[]]::new(32+4*($size+24))
    (Convert-TestHex $inputData.Header).CopyTo($log,0)
    $map=[byte[]]::new(32768)
    $n=if($Issue -eq 'older'){0}else{1}
    $header=Convert-TestHex $inputData.Index[$n]
    $header.CopyTo($map,0);$header.CopyTo($map,48)
    foreach($j in 0..3) {
        $offset=32+$j*($size+24)
        (Convert-TestHex $inputData.Frames[$j]).CopyTo($log,$offset)
        [Text.Encoding]::ASCII.GetBytes('private-text').CopyTo($log,($offset+24))
        $map[136+$j*4+$V*3]=@(1,3,3,4)[$j]
    }
    $map[96+3*$V]=2
    switch ($Issue) {
        frame { $log[32+24+$size+24]=4 }
        salt { $log[32+8+3*($size+24)]=0 }
        zero { $log[35]=0 }
        checksum { $log[25]=0 }
        truncated { $log=[byte[]]$log[0..28] }
        signature { $log[0]=0 }
        version { $log[7]=3 }
        pagesize { $log[11]=3 }
        partial { $log=[byte[]]$log[0..($log.Length-3)] }
        none { $log=[byte[]]$log[0..31] }
        split { $map[57]=85 }
        tampered { $map[46]=6;$map[94]=6 }
        address { $map[140]=88 }
        small { $map=[byte[]]$map[0..99] }
        backfill { $map[96]=5 }
        between { $map[96]=1 }
        fresh { $map[96]=0 }
        mismatch { (Convert-TestHex $sets[1].Index[1]).CopyTo($map,0);$map[96]=0;(Convert-TestHex $sets[1].Index[1]).CopyTo($map,48) }
    }
    [IO.File]::WriteAllBytes((Join-Path $src ($Name+'-wal')),$log)
    if ($Issue -ne 'absent') { [IO.File]::WriteAllBytes((Join-Path $src ($Name+'-shm')),$map) }
}
Write-Sample 'little.db'
Write-Sample 'big.sqlite' 1
foreach($case in 'frame','salt','zero','checksum','truncated','signature','version','pagesize','partial','none','split','tampered','address','small','backfill','between','fresh','older','mismatch','absent') {
    Write-Sample ($case+'.db') 0 $case
}
[IO.File]::Copy((Join-Path $src 'little.db-wal'),(Join-Path $src ('A'+[char]0x3a3+'.db-wal')))
[IO.File]::Copy((Join-Path $src 'little.db-shm'),(Join-Path $src ('A'+[char]0x3c3+'.db-shm')))
$other=[IO.Directory]::CreateDirectory((Join-Path $src 'elsewhere')).FullName
[IO.File]::Copy((Join-Path $src 'little.db-shm'),(Join-Path $other 'absent.db-shm'))
[IO.File]::WriteAllBytes((Join-Path $src 'empty.db-wal'),[byte[]]::new(0))
[IO.File]::WriteAllBytes((Join-Path $src 'large.db-wal'),[byte[]]::new(1MB+1))
$result=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'deep') -DeepArchive -MaxFileMB 1
$text=[IO.File]::ReadAllText($result.JsonReport)
$report=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved journals' } $text
$rows=$report.SupportBundle.Inspection.Journals
Check-Journal (($report.SupportBundle.Files|Where-Object File -eq 'large.db-wal').Status -ceq 'Over limit') 'valid omission above configured threshold'
Check-Journal ($rows.Count -eq 23) 'one row per staged nonempty journal'
$all=@{}
foreach($row in $rows) {
    $name=$row.SourceFile.Split('.')[0]
    $all[$name]=$row
    Check-Journal ($row.SourceHash -ceq (Get-FileHash -LiteralPath (Join-Path $src $row.SourceFile)).Hash) "source $name"
    if($row.IndexFile){
        Check-Journal ($row.IndexHash -ceq (Get-FileHash -LiteralPath (Join-Path $src $row.IndexFile)).Hash) "index $name"
    }
}
foreach($name in 'little','big') {
    $row=$all[$name]
    Check-Journal ($row.State -ceq 'Verified' -and $row.IndexState -ceq 'Last commit' -and $row.Frames -eq 4 -and $row.VerifiedFrames -eq 4 -and $row.Commits -eq 2) "$name complete frames and commits"
    Check-Journal ($row.LastCommit -eq 3 -and $row.DatabasePages -eq 3 -and $row.UniquePages -eq 3 -and $row.IndexFrame -eq 3 -and $row.IndexPages -eq 3 -and $row.Backfill -eq 2 -and $row.Mapped -eq 3) "$name ignores uncommitted page for index"
}
Check-Journal ($all.little.PageSize -eq 512 -and $all.little.ChecksumOrder -ceq 'Little' -and $all.big.PageSize -eq 65536 -and $all.big.ChecksumOrder -ceq 'Big') 'both checksum byte orders and special size code'
Check-Journal ($all.frame.State -ceq 'Frame checksum' -and $all.frame.VerifiedFrames -eq 1 -and $all.frame.Commits -eq 0 -and $null -eq $all.frame.DatabasePages -and $all.frame.IndexState -ceq 'Beyond prefix') 'stop on first changed page'
Check-Journal ($all.salt.State -ceq 'Salt change' -and $all.salt.VerifiedFrames -eq 3 -and $all.salt.IndexState -ceq 'Last commit') 'older generation in tail'
Check-Journal ($all.zero.State -ceq 'Page number' -and $all.zero.VerifiedFrames -eq 0) 'page number zero invalid'
Check-Journal ($all.partial.State -ceq 'Partial tail' -and $all.partial.Frames -eq 3 -and $all.partial.TrailingBytes -eq 534 -and $all.partial.LastCommit -eq 3) 'last incomplete frame'
Check-Journal ($all.none.State -ceq 'Verified' -and $all.none.VerifiedFrames -eq 0 -and $all.none.Commits -eq 0 -and $all.none.IndexState -ceq 'Beyond prefix') 'header only'
$states=@{checksum='Header checksum';truncated='Short header';signature='Unknown format';version='Unsupported version';pagesize='Page size'}
foreach($key in $states.Keys){
    $item=$all[$key]
    Check-Journal ($item.State -ceq $states[$key] -and $null -eq $item.Frames -and $null -eq $item.VerifiedFrames -and $null -eq $item.PageSize -and $item.IndexState -ceq 'Not checked') "bad header $key"
}
Check-Journal ($all[('A'+[char]0x3a3)].IndexState -eq 'Last commit') 'ordinal case-insensitive pairing of Unicode siblings'
$states=@{between='Backfill boundary';fresh='Last commit';split='Header copies';tampered='Index checksum';address='Page map';small='Index length';backfill='Backfill count';older='Earlier commit';mismatch='Different journal';absent='Absent'}
foreach($key in $states.Keys){Check-Journal ($all[$key].IndexState -ceq $states[$key]) "index $key"}
Check-Journal ($all.address.Mapped -eq 2 -and $all.older.Mapped -eq 2 -and $all.older.IndexFrame -eq 2 -and $null -eq $all.absent.IndexHash) 'page map tally and same-folder matching'
Check-Journal (($rows|ConvertTo-Json -Depth 6) -notmatch 'private-text|12345678|76543210') 'no salts or page payload'
$null=Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'journal.xlsx')
foreach($bad in 'source','pair','bytes','hash','index','count','length','size','order','tail','commit','beyond','missing','repeated','mapped','page','sequence','state','extra','mark','unresolved','impossible','clash','distinct','dropped','manifest','mapClash','sharedIndex','committed','claimedEmpty','falseLimit','limitMismatch','indexLength','headerState','headerPages','boundary','extraCommit') {
    $old=ConvertFrom-Json -InputObject $text
    $collection=$old.SupportBundle.Inspection
    $v=$collection.Journals
    $j=$v|Where-Object SourceFile -eq 'little.db-wal'
    switch($bad){
        sharedIndex { ($v|Where-Object SourceFile -eq 'partial.db-wal').Backfill=0 }
        headerPages { ($v|Where-Object SourceFile -eq 'frame.db-wal').IndexPages=1 }
        committed { ($v|Where-Object SourceFile -eq 'fresh.db-wal').Backfill=1 }
        boundary { ($v|Where-Object SourceFile -eq 'between.db-wal').Backfill=2 }
        extraCommit {
            ($v|Where-Object SourceFile -eq 'between.db-wal').IndexState='Commit mismatch'
        }
        claimedEmpty { ($old.SupportBundle.Files|Where-Object File -eq 'little.db-wal').Status='Empty' }
        falseLimit {
            $s=$old.SupportBundle.Files|Where-Object File -eq 'little.db-wal'
            $m=$old.CABIntelligence.Manifest.Files|Where-Object File -eq 'little.db-wal'
            $s.Sha256=$null;$m.Sha256=$null;$s.Status='Over limit';$m.ParserStatus='Over limit'
            $collection.Journals=@($v|Where-Object SourceFile -ne 'little.db-wal')
        }
        limitMismatch { ($old.CABIntelligence.Manifest.Files|Where-Object File -eq 'large.db-wal').ParserStatus='Metadata only' }
        indexLength {
            ($v|Where-Object SourceFile -eq 'partial.db-wal').IndexBytes=65536
            ($old.SupportBundle.Files|Where-Object File -eq 'partial.db-shm').Bytes=65536
            ($old.CABIntelligence.Manifest.Files|Where-Object File -eq 'partial.db-shm').Bytes=65536
        }
        headerState {
            $p=$v|Where-Object SourceFile -eq 'partial.db-wal'
            $p.IndexState='Index checksum';$p.IndexFrame=$null;$p.Backfill=$null;$p.IndexPages=$null;$p.Mapped=$null
        }
        clash { $j.Commits=1 }
        distinct { $j.UniquePages=4 }
        mapClash { $j.IndexState='Commit mismatch' }
        dropped {
            ($old.SupportBundle.Files|Where-Object File -eq 'little.db-wal').Sha256=$null
            $collection.Journals=@($v|Where-Object SourceFile -ne 'little.db-wal')
        }
        manifest {
            ($old.CABIntelligence.Manifest.Files|Where-Object File -eq 'little.db-shm').Sha256=$null
        }
        source { $j.SourceHash='E'*64 }
        pair { $j.IndexFile='big.sqlite-shm';$j.IndexHash=$all.big.IndexHash }
        bytes { $j.Bytes++ }
        hash { $j.IndexHash='F'*64 }
        index { $j.IndexBytes++ }
        count { $j.Frames++ }
        length { $j.TrailingBytes++ }
        size { $j.PageSize=513 }
        order { $j.ChecksumOrder='none' }
        tail { $j.VerifiedFrames-- }
        commit { $j.Commits=5 }
        beyond { $j.IndexFrame=4 }
        missing { $collection.Journals=$v[0..18] }
        repeated { $v[0]=$v[1] }
        mapped { $j.Mapped=2 }
        page { $j.DatabasePages=4 }
        sequence { $j.LastCommit=1 }
        state { $j.State='Unconfirmed' }
        extra { ($v|Where-Object SourceFile -eq 'version.db-wal').Frames=3 }
        mark { $j.Backfill=9 }
        unresolved { $j.IndexState='Absent' }
        impossible { $j.UniquePages=0 }
    }
    $rejected=$false
    try { $null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved WAL' } ($old|ConvertTo-Json -Depth 24) }
    catch { $rejected=$_.Exception.Message -like 'Invalid journal index*' }
    Check-Journal $rejected "reject altered $bad"
}
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'journals.html') -Force
Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot 'journals.json') -Force
Write-Host "[PASS] $($checks.Count) saved SQLite journal, prefix and sidecar checks."
