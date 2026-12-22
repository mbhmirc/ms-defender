#Requires -Version 5.1
# Test only saved release pages. Fail if an offline call tries a download.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
foreach ($name in 'Get-MsDefenderVersionReference','Compare-MsDefenderVersion') {
    if (-not (Get-Command $name -Module MSDefender -ErrorAction SilentlyContinue)) { throw "Expected public $name." }
}
& (Get-Module MSDefender) {
    param([string]$Root)
    function Request-DefenderVersionPage { throw 'Unexpected network request' }
    $dir=[IO.Directory]::CreateDirectory((Join-Path $Root ([guid]::NewGuid().ToString('N')))).FullName
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Release([bool]$Pass,[string]$Case) {
        if (-not $Pass) {throw "Release comparison failed for $Case"}
        $checks.Add($Case)
    }
    function Confirm-InvalidRelease([scriptblock]$Block,[string]$Case) {
        $rejected=$false
        try { &$Block|Out-Null } catch { if ($_.Exception.Message -like '*Unexpected network*') { throw }; $rejected=$true }
        Confirm-Release $rejected $Case
    }
    $list=@'
<ul class="c-list list-bottom-margin">
    <li>Version: <span>1.300.101.0</span></li>
    <li>Engine Version: <span>1.1.21001.5</span></li>
    <li>Platform Version: <span>4.18.23333.9</span></li>
    <li>Released: <span id="dateofrelease">2/29/2024 7:58:23 PM</span></li>
    <li>Documentation: <a href="unsupported">Notes</a></li>
</ul>
'@
    $file=Join-Path $dir 'release.html'
    $page="<html><script>window.fake=1</script><!--$list--><body>$list</body></html>"
    [IO.File]::WriteAllText($file,$page)
    $reference=Get-MsDefenderVersionReference -Path $file
    Confirm-Release ($reference.Origin -ceq 'Saved HTML' -and $reference.Schema -eq 1) 'origin'
    Confirm-Release ($reference.Bytes -eq (Get-Item -LiteralPath $file).Length -and $reference.Sha256 -ceq (Get-FileHash -LiteralPath $file).Hash) 'exact bytes'
    Confirm-Release ($reference.ReadUnixMs -gt 0 -and $reference.ReadUnixMs -le [datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()) 'read clock'
    Confirm-Release ($reference.Released -ceq '2/29/2024 7:58:23 PM') 'display time as published'
    Confirm-Release ($reference.Engine -ceq '1.1.21001.5' -and $reference.Platform -ceq '4.18.23333.9' -and $reference.Intelligence -ceq '1.300.101.0') 'four part versions'
    $invalid=@(
        '', '<li>Engine Version: 9.9.9.9</li>', ($list+$list), "<script>$list</script>", "<style>$list</style>", "<!--$list-->",
        ($list+$list.Replace('<li>','<li class="alt">').Replace('23333','33333')),
        "<div data-copy='$list'></div>",$list.Replace('<ul ','<ul-widget '),"<iframe>$list</iframe>",
        "<xmp>$list</xmp>","<textarea>$list</textarea>","<template>$list</template>","<noscript>$list</noscript>",
        "<script data-copy='</script>'>$list</script>","<template><template></template>$list</template>",
        ($list+'<li data-other=">">Engine Version: <span>1.2.3.4</span></li>'),
        ($list+'<li><strong>Engine Version</strong>: <span>1.2.3.4</span></li>'),
        ($list+'<li>Platform&#32;Version: <span>1.2.3.4</span></li>'),
        $list.Replace('2/29/2024','2/29/2025'),$list.Replace('7:58','13:58'),$list.Replace(' PM',''),
        $list.Replace('4.18','04.18'),$list.Replace('1.300','x.300'),$list.Replace('21001.5','21001'),$list.Replace('21001.5','21001.5.0'),
        $list.Replace('23333','1234567890'),$list.Replace('Version:','Build:'),$list.Replace('Engine Version','Platform Version'),
        $list.Replace('Version: <span>1.300','Version: <span>8.8.8.8</span></li><li>Version: <span>1.300'),
        $list.Replace('Engine Version','</ul><ul>Engine Version'),$list.Replace('1.300','<i>1.300</i>'),('X'*2097153)
    )
    for ($i=0;$i -lt $invalid.Count;$i++) {
        [IO.File]::WriteAllText($file,$invalid[$i])
        Confirm-InvalidRelease { Get-MsDefenderVersionReference -Path $file } "malformed or unsupported page $i"
    }
    [IO.File]::WriteAllBytes($file,([byte[]]@(255,254,255)+[Text.Encoding]::UTF8.GetBytes($list)))
    Confirm-InvalidRelease { Get-MsDefenderVersionReference -Path $file } 'wrong encoding'
    Confirm-InvalidRelease { Get-MsDefenderVersionReference -Path 'https://example.invalid/saved.html' } 'web URL cannot be used as evidence'
    Confirm-InvalidRelease { Get-MsDefenderVersionReference -FromMicrosoft:$false } 'explicit network opt-in required'
    $report=[ordered]@{
        ReportMetadata=[ordered]@{Kind='Audit';ComputerName='Reference test';GeneratedAt='2025-02-13 12:00:00'}
        PerformanceImpactTable=@()
        Endpoint=[ordered]@{Status=[ordered]@{AMProductVersion='4.18.23333.10';AMEngineVersion='1.1.21001.5';AntivirusSignatureVersion='1.300.99.0'}}
    }
    function Save-ReferenceReport($Data) {
        $path=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.json')
        [IO.File]::WriteAllText($path,($Data|ConvertTo-Json -Depth 15))
        $path
    }
    $first=Save-ReferenceReport $report
    $rows=@(Compare-MsDefenderVersion -ReportPath $first -VersionReference $reference)
    Confirm-Release ($rows.Count -eq 3 -and ($rows.Relation -join ',') -ceq 'Newer,Same,Older') 'numeric comparison'
    Confirm-Release ($rows[0].Observed -ceq '4.18.23333.10' -and $rows[0].Published -ceq '4.18.23333.9' -and $rows[0].Reading -ceq 'Snapshot') 'recorded values'
    Confirm-Release (@($rows|Where-Object {$_.Sha256 -ceq $reference.Sha256}).Count -eq 3) 'each row carries evidence'
    Confirm-InvalidRelease { Compare-MsDefenderVersion -ReportPath $first } 'reference is required'
    $report.VersionReference=$reference
    $second=Save-ReferenceReport $report
    $saved=@(Compare-MsDefenderVersion -ReportPath $second)
    Confirm-Release (($saved|ConvertTo-Json) -ceq ($rows|ConvertTo-Json)) 'read embedded reference'
    $report.ReportMetadata.DefenderEngine='4.18.23333.2'
    $report.Endpoint.Status.AMEngineVersion='unknown'
    $report.Endpoint.Status.AntivirusSignatureVersion=$null
    $third=Save-ReferenceReport $report
    $unknown=@(Compare-MsDefenderVersion -ReportPath $third)
    Confirm-Release (($unknown.Relation -join ',') -ceq 'Unknown,Unknown,Unknown') 'conflicts and missing values stay unknown'
    $report.Remove('Endpoint')
    $report.ReportMetadata+=@{VersionCheck=1;VersionStartUnixMs=500000;VersionEndUnixMs=512000;RecordingStartUnixMs=501000
        RecordDuration=10;DefenderEngineEnd='4.18.23333.10';RealTimeProtection=$true;RealTimeProtectionEnd=$true}
    $fourth=Save-ReferenceReport $report
    $last=@(Compare-MsDefenderVersion -ReportPath $fourth)
    Confirm-Release ($last[0].Reading -ceq 'End' -and $last[0].Observation -ceq 'Changed' -and $last[0].Relation -ceq 'Newer') 'latest valid end'
    $report.ReportMetadata.DefenderEngine=$null
    $partial=Save-ReferenceReport $report
    $endOnly=@(Compare-MsDefenderVersion -ReportPath $partial)
    Confirm-Release ($endOnly[0].Relation -ceq 'Newer' -and $endOnly[0].Observation -ceq 'Missing' -and $endOnly[0].Reading -ceq 'End') 'use a valid ending when the start is missing'
    Confirm-Release ((Get-DefenderVersionEvidence $report).State -ceq 'Incomplete') 'last reading cannot establish stability'
    $report.ReportMetadata.VersionEndUnixMs=500000
    $wrong=Save-ReferenceReport $report
    Confirm-Release ((Compare-MsDefenderVersion -ReportPath $wrong)[0].Relation -ceq 'Unknown') 'no end on invalid clock'
    $report.ReportMetadata=@{Kind='Audit';ComputerName='Reference test'}
    $empty=Save-ReferenceReport $report
    Confirm-Release (((Compare-MsDefenderVersion -ReportPath $empty).Relation -join ',') -ceq 'Unknown,Unknown,Unknown') 'no readings'
    $bad=@{
        Schema=@(0,2,'1',$true)
        Origin=@('Other','saved html',1)
        ReadUnixMs=@(0.1,253402300800000L,'1')
        Bytes=@(-1,2097153,$true)
        Sha256=@(('A'*63),('g'*64),('b'*64))
        Platform=@('2','00.1.2.3',42)
        Engine=@('1.2.3.4x',$null)
        Intelligence=@('1.2.3.4.5','')
        Released=@('2024-02-29','2/29/2025 7:58:23 PM','2/29/2024 7:58:23 pm')
    }
    foreach ($key in $bad.Keys) {
        $copy=($reference|ConvertTo-Json|ConvertFrom-Json)
        $copy.PSObject.Properties.Remove($key)
        Confirm-InvalidRelease {Compare-MsDefenderVersion -ReportPath $first -VersionReference $copy} "missing $key"
        $copy|Add-Member NoteProperty $key.ToLowerInvariant() $reference.$key
        Confirm-InvalidRelease {Compare-MsDefenderVersion -ReportPath $first -VersionReference $copy} "alias $key"
        foreach ($invalidValue in $bad[$key]+(,@($reference.$key))) {
            $copy=($reference|ConvertTo-Json|ConvertFrom-Json)
            $copy.$key=$invalidValue
            $report.VersionReference=$copy
            $faulty=Save-ReferenceReport $report
            Confirm-InvalidRelease { Read-DefenderReport $faulty } "invalid $key type or bounds"
        }
    }
    $copy=$reference.PSObject.Copy()
    $copy|Add-Member NoteProperty Content 'not report data'
    foreach ($invalidReference in @($null,$copy,37,'',@($reference))) {
        $report.VersionReference=$invalidReference
        $faulty=Save-ReferenceReport $report
        Confirm-InvalidRelease { Read-DefenderReport $faulty } 'nonconforming object'
    }
    $reports=@($first,$third,$fourth,$wrong,$empty,$partial,$second)
    $html=Export-MsDefenderDashboard -ReportPath $reports -OutputPath (Join-Path $Root 'published.html') -Force -VersionReference $reference
    $embedded=Export-MsDefenderDashboard -ReportPath $second -OutputPath (Join-Path $Root 'published-saved.html') -Force
    $hidden=Export-MsDefenderDashboard -ReportPath $reports -VersionReference $reference -Redact -OutputPath (Join-Path $Root 'published-hidden.html') -Force
    Confirm-Release ([IO.File]::ReadAllText($html.FullName).Contains($reference.Sha256)) 'HTML carries digest'
    Confirm-Release ([IO.File]::ReadAllText($embedded.FullName).Contains($reference.Sha256)) 'saved reference is preserved'
    Confirm-Release ([IO.File]::ReadAllText($hidden.FullName) -notmatch ($reference.Sha256+'|1\.300\.101\.0|2/29/2024')) 'redacted HTML withholds release'
    Confirm-Release (-not [IO.File]::ReadAllText($first).Contains('VersionReference')) 'source preserved'
    foreach ($redact in $false,$true) {
        $book=Export-MsDefenderWorkbook -ReportPath $reports -OutputPath (Join-Path $dir "sample-$redact.xlsx") -Redact:$redact -VersionReference $reference
        $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
        function Read-ReleasePart([string]$Part) {
            $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
            try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        try {
            $tabs=@((Read-ReleasePart 'xl/workbook.xml').workbook.sheets.sheet.name)
            $idx=[array]::IndexOf($tabs,'VersionReference')+1
            if ($redact) {
                Confirm-Release ($idx -eq 0) 'reference sheet withheld'
            } else {
                Confirm-Release ($idx -gt 0) 'version reference sheet'
                $data=(Read-ReleasePart "xl/worksheets/sheet$idx.xml").worksheet.sheetData.row
                Confirm-Release ($data.Count -eq 22 -and $data[1].InnerText.Contains($reference.Sha256)) 'complete version rows'
                Confirm-Release ($data[1].InnerText.Contains('Newer') -and $data[4].InnerText.Contains('Unknown') -and $data[7].InnerText.Contains('Changed')) 'derived comparison'
                Confirm-Release ($data[16].InnerText.Contains('Missing') -and $data[16].InnerText.Contains('Newer')) 'partial start is shown'
            }
        } finally { $archive.Dispose() }
    }
    Write-Host "[PASS] $($checks.Count) release reference checks."
} $OutputRoot
