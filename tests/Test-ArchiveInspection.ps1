#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
[void][IO.Directory]::CreateDirectory($OutputRoot)
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-Inspect([bool]$Pass,[string]$Name) {
        if (-not $Pass) {throw "Archive inspection failed for $Name"}
        $checks.Add($Name)
    }
    $start=[DateTimeOffset]::Parse('2025-01-02T03:04:05.0010001Z').UtcDateTime
    $publicId=[guid]'00000000-0000-0000-0000-000000000033'
    function New-Row($Time,$Guid,$Id,$Level) {
        $r=[pscustomobject]@{TimeCreated=$Time;ProviderId=$Guid;Id=$Id;Level=$Level;Message='private-token';Freed=0}
        $r|Add-Member -MemberType ScriptMethod -Name Dispose -Value {$this.Freed++}
        $r
    }
    $records=@(
        New-Row ($start.AddSeconds(3)) $publicId 84 2
        New-Row $start $publicId 84 2
        New-Row $null ([guid]::Empty) 0 0
        New-Row ($start.AddSeconds(1)) $publicId 84 3
        New-Row ($start.AddSeconds(7)) $null 85 $null
    )
    $reader=[pscustomobject]@{List=$records;Next=0;FailAt=-1}
    $reader|Add-Member -MemberType ScriptMethod -Name ReadEvent -Value {
        if ($this.Next -eq $this.FailAt) {throw 'private-token'}
        if ($this.Next -lt $this.List.Count) {return $this.List[$this.Next++]}
    }
    $f=[pscustomobject]@{File='trace.etl';Sha256=('1'*64);Scenario='Windows Update'}
    $r=Read-ArchiveEventIndex $reader $f 'ETL' 4 20
    Check-Inspect ($r.Summary.State -eq 'Record limit' -and $r.Summary.Records -eq 4 -and $r.Summary.Timed -eq 3) 'probe row excluded'
    Check-Inspect ($r.Summary.FirstUtc -ceq $start.ToString('o') -and $r.Summary.SpanMs -eq 3000) 'out-of-order records'
    Check-Inspect ($r.Groups.Count -eq 3 -and $r.Summary.MissingProvider -eq 1) 'provider, event and level grouped'
    $partialIndex=$r
    $g=@($r.Groups|Where-Object {$_.Id -eq 84 -and $_.Level -eq 2})
    Check-Inspect ($null -eq @($r.Groups|Where-Object Id -eq 0)[0].ProviderId) 'unknown provider stays null for exports'
    Check-Inspect ($g.Count -eq 1 -and $g[0].Count -eq 2 -and $g[0].FirstUtc -eq $r.Summary.FirstUtc -and $g[0].LastUtc -eq $r.Summary.LastUtc) 'group bounds and counts'
    Check-Inspect ($g[0].SourceHash -eq $f.Sha256 -and $g[0].SourceFile -eq $f.File -and $g[0].ProviderId -eq [string]$publicId) 'link to member'
    Check-Inspect (@($records|Where-Object Freed -ne 1).Count -eq 0) 'probe released'
    $reader.Next=0
    $r=Read-ArchiveEventIndex $reader $f 'ETL' 5 1
    Check-Inspect ($r.Summary.State -eq 'Indexed' -and $r.Summary.Records -eq 5) 'exact limit and end of stream'
    Check-Inspect ($r.Summary.Ungrouped -eq 3 -and $r.Groups.Count -eq 1 -and $r.Groups[0].Count -eq 2) 'bounded groups'
    Check-Inspect ($r.Summary.MissingProvider -eq 2 -and $r.Summary.Timed -eq 4) 'unknown providers and clocks'
    $reader.Next=0
    $reader.FailAt=2
    $r=Read-ArchiveEventIndex $reader $f 'WPP' 12 20
    Check-Inspect ($r.Summary.State -eq 'Read interrupted' -and $r.Summary.Records -eq 2 -and $r.Groups[0].Count -eq 2) 'partial native read'
    Check-Inspect (($r|ConvertTo-Json -Depth 6) -notmatch 'private-token') 'no event bodies or exceptions'
    $reader.Next=0
    $reader.FailAt=-1
    $reader.List=@()
    $r=Read-ArchiveEventIndex $reader $f 'EVTX' 20 1
    Check-Inspect ($r.Summary.State -eq 'Indexed' -and $r.Summary.Records -eq 0 -and $null -eq $r.Summary.SpanMs -and $r.Groups.Count -eq 0) 'empty source'
    $out=Join-Path $Root 'archive-input'
    [void][IO.Directory]::CreateDirectory($out)
    $off=[byte[]](222,4,0,0,241,201,105,201)
    $leaf=('a'*40)
    [IO.File]::WriteAllBytes((Join-Path $out $leaf),$off)
    $off[1]=5
    [IO.File]::WriteAllBytes((Join-Path $out ('b'*40)),$off)
    [IO.File]::WriteAllBytes((Join-Path $out 'other.bin'),$off)
    [IO.File]::WriteAllText((Join-Path $out 'customSettings'),'customSettings_v1')
    [IO.File]::WriteAllText((Join-Path $out 'customSettings_v1'),'{"inScopeProcessPatterns":["private-token"],"forceServiceDetermination":true}')
    foreach ($n in 'MpWppCoreTracing-20260330-113200-AAAAAAAA-123456789.bin','MpWppTracing-20260330-113200-00000000-1122334455667788.bin','MpWppUpdateLogging-20260330-113200.bin','OtherMpWppTracing-20260330-113200.bin','MpWppTracing-20260330-113200.bin.txt') {
        [IO.File]::WriteAllBytes((Join-Path $out $n),$off)
    }
    $wfp='<?xml version="1.0"?><wfpstate><providers><item/></providers><layers><item><filters><item><action><type>FWP_ACTION_BLOCK</type></action></item><item><action><type>FWP_ACTION_PERMIT</type></action></item><item><action><type>FWP_ACTION_CALLOUT_UNKNOWN</type></action></item><item><action><type>NOT_AN_ACTION</type></action></item></filters></item></layers></wfpstate><firewallState><dynamicKeywordAddresses/></firewallState>'
    [IO.File]::WriteAllText((Join-Path $out 'wfpstate.xml'),$wfp)
    $doc='<xml xmlns:rs="urn:schemas-microsoft-com:rowset" xmlns:z="#RowsetSchema"><rs:data><z:row Err="0" Msg="private-token"/><z:row Err="1"/></rs:data></xml>'
    function Test-DiagnosticDocuments([string]$Contents) {
        $dst=Join-Path $Root 'declared-rowset.xml'
        [IO.File]::WriteAllText($dst,$Contents)
        $item=@{Location=$dst;Bytes=(Get-Item -LiteralPath $dst).Length;Sha256=(Get-FileHash -LiteralPath $dst).Hash}
        $summary=@{Format='Diagnostic rowsets'}
        Read-ArchiveXmlSummary $item $summary
        $summary
    }
    $declaration='<?xml version="1.0" encoding="UTF-8"?>'
    $declared=Test-DiagnosticDocuments ($declaration+$doc+"`n"+$declaration+"`n"+$doc)
    Check-Inspect ($declared.State -eq 'Structured' -and $declared.Records -eq 4 -and $declared.Detail -like '2 complete, 0 incomplete*') 'declarations stay with their own rowsets'
    $mixed=Test-DiagnosticDocuments ($doc+$declaration+'<xml><broken>'+$declaration+$doc)
    Check-Inspect ($mixed.State -eq 'Partial' -and $mixed.Records -eq 4 -and $mixed.Detail -like '2 complete, 1 incomplete*') 'mixed declarations and partial recovery'
    $oversize=Test-DiagnosticDocuments (($declaration+$doc)*1001)
    Check-Inspect ($oversize.State -eq 'Fragment limit') 'bounded declared fragments'
    [IO.File]::WriteAllText((Join-Path $out 'diagerr.xml'),($doc+'<xml><broken>'+$doc))
    [IO.File]::WriteAllText((Join-Path $out 'diagwrn.xml'),('<!DOCTYPE xml [<!ENTITY x "private-token">]>'+$doc))
    $result=Import-MsDefenderSupportBundle -Path $out -OutputPath $Root -DeepArchive -SourceHost 'Test'
    $support=Get-Content -LiteralPath $result.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
    $deep=$support.SupportBundle.Inspection
    Check-Inspect ($deep -and $deep.Structures.Count -ge 5) 'detailed inspection requested'
    Check-Inspect (@($deep.Sources|Where-Object Kind -eq 'WPP').Count -eq 3) 'specific WPP types with dated suffixes'
    Check-Inspect (@($deep.Sources|Where-Object Records -gt 0).Count -eq 0) 'invalid WPP cannot produce records'
    $set=@($deep.Structures|Where-Object Format -eq 'Length envelope')
    Check-Inspect ($set.Count -eq 2 -and @($set|Where-Object State -eq 'Length verified').Count -eq 1) 'observed length format and exact name'
    Check-Inspect (@($set|Where-Object State -eq 'Length mismatch').Count -eq 1) 'wrong length reported'
    $w=@($deep.Structures|Where-Object Format -eq 'WFP state')
    Check-Inspect ($w.Count -eq 1 -and $w[0].Records -eq 4 -and $w[0].State -eq 'Structured') 'multiple XML roots'
    Check-Inspect ($w[0].Detail -match 'Block 1, permit 1, callout 1, other 1' -and $w[0].Detail -match 'layers 1, providers 1') 'filter action counts'
    $d=@($deep.Structures|Where-Object Format -eq 'Diagnostic rowsets')
    Check-Inspect ($d.Count -eq 2 -and @($d|Where-Object State -eq 'Rejected XML').Count -eq 1) 'DTD withheld'
    $piece=@($d|Where-Object State -eq 'Partial')[0]
    Check-Inspect ($piece.Records -eq 4 -and $piece.Detail -match '2 complete, 1 incomplete') 'separate complete fragments survive damage'
    Check-Inspect (($deep|ConvertTo-Json -Depth 6) -notmatch 'private-token') 'structure fields only'
    Check-Inspect (@($deep.Structures|Where-Object {$_.SourceHash -notmatch '^[A-F0-9]{64}$'}).Count -eq 0) 'all structures bound to digest'
    Check-Inspect (@($support.CABIntelligence.CacheReferences|Where-Object Status -eq 'Structure read').Count -eq 1) 'preserve cache links'
    $link=Join-Path $Root 'archive-inspection.html'
    # The disposable reader lets the UI and workbook exercise real output
    # shapes without requiring the event log service or saved system data.
    $deep.Sources=@($partialIndex.Summary)
    $deep.EventGroups=$partialIndex.Groups
    $deep.Records=$partialIndex.Summary.Records
    $mock=Join-Path $Root 'archive-inspection.json'
    $support|ConvertTo-Json -Depth 40|Set-Content -LiteralPath $mock -Encoding UTF8
    Export-MsDefenderDashboard -ReportPath $mock -OutputPath $link -Force | Out-Null
    $book=Export-MsDefenderWorkbook -ReportPath $mock -OutputPath (Join-Path $Root ('archive-inspection-'+[guid]::NewGuid().ToString('N')+'.xlsx'))
    Check-Inspect ($book.Length -gt 0) 'workbook'
    Add-Type -AssemblyName System.IO.Compression
    $z=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $reader=[IO.StreamReader]::new($z.GetEntry('xl/workbook.xml').Open())
        try { $sheets=([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name } finally { $reader.Dispose() }
        foreach ($t in 'ArchiveIndex','ArchiveEventGroups','ArchiveStructures') {
            Check-Inspect ($sheets -contains $t) "included $t"
        }
    } finally { $z.Dispose() }
    $plain=Import-MsDefenderSupportBundle -Path $out -OutputPath $Root
    $snapshot=Get-Content -LiteralPath $plain.JsonReport -Raw -Encoding UTF8 |ConvertFrom-Json
    Check-Inspect (-not ($snapshot.SupportBundle.PSObject.Properties.Name -contains 'Inspection')) 'ordinary import unchanged'
    Write-Host "[PASS] $($checks.Count) deep archive event, structure and privacy checks."
} $OutputRoot
