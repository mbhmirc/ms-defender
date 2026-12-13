# Write a local Open XML workbook without requiring Excel or an installed module.
# Input strings are inline text, including strings beginning with "=".
function Export-MsDefenderWorkbook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$ReportPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$Redact
    )
    $ErrorActionPreference='Stop'
    $dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    if ([IO.Path]::GetExtension($dest) -ne '.xlsx') { throw 'OutputPath must end in .xlsx' }
    if ([IO.File]::Exists($dest)) { throw 'Workbook already exists.' }
    $aliases=@{}
    $index=0
    $reports=@(foreach ($path in $ReportPath) {
        $index++
        $report=Read-DefenderReport $path
        if ($Redact) { ConvertTo-RedactedReport $report $aliases $index } else { $report }
    })
    $sheets=[ordered]@{
        Runs=@('RecordDuration','RealTimeProtection','TopN','MinDurationMs','DefenderEngine','SignatureVersion')
        ResourceSummary=@('DefenderCpuSamples','DefenderCpuMean','DefenderCpuPeak','EngineCpuMean','HostCpuMean','DefenderMiBMean','HostRamMean','DefenderIoMiBsMean')
        PerformanceImpactTable=@('Category','Item','DurationMs','Count','Impact')
        ResourceSamples=@('AtMs','HostCpu','HostRam','DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs','DefenderCpuPeak','Readings')
        TopScanContexts=@('StartTimeLocal','TargetPath','ProcessPath','ScanType','DurationMs','Reason','SkipReason')
        ASR=@('RuleId','Action')
        Exposure=@('Device','DeviceId','CVE','Severity','Vendor','Software','Version','OS','Score','Update','FirstSeen','LastSeen')
        ScanProfile=@('Coverage','SourceRows','ReportedTotal','Measured','Skipped','ReportedSkipped','Unknown','Timed','Untimed','SpanMs','TotalMs','BusyMs','OverlapMs','PeakParallel','P50Ms','P95Ms','P99Ms','Clock','StartUnixMs')
        ScanRecords=@('OffsetMs','DurationMs','State','Type','Skip','Target','Process','Pid')
        SupportFindings=@('FindingId','Severity','Category','Summary','SourceFile','SourceHash','Parser','EvidenceType','Line','Count','NextStep')
        SupportMembers=@('File','Bytes','ModifiedUtc','Sha256','Parser','ParserStatus')
        TraceLink=@('Method','RecordingSha256','AuditSha256','ReplaySha256','MatchedRanks','RequestedStartMs','RequestedEndMs','TraceSpanMs','SamplesInTrace','SamplesOutside','WorkloadStartMs','WorkloadEndMs','ReplayMinDurationMs','ReplayScanLimit')
        LinkedEvents=@('Kind','Outcome','Link','Log','Stream','StartUtc','StartId','StartRecord','EndUtc','EndId','EndRecord','ElapsedMs','Threat','Action','ErrorCode','Responses','PriorErrors')
        OperationalEvents=@('Timestamp','Area','Id','Record','Outcome','RuleId','ScanId','Version','PreviousVersion','ErrorCode','Log','Stream')
        Detections=@('Timestamp','Id','Record','DetectionId','Threat','Outcome','Action','ActionId','ErrorCode','Log','Stream')
    }
    function Write-Part([string]$Name,[string]$Data) {
        $writer=[IO.StreamWriter]::new($zip.CreateEntry($Name).Open(),[Text.UTF8Encoding]::new($false))
        try { $writer.Write($Data) } finally { $writer.Dispose() }
    }
    function Write-Row([int]$Number,[array]$Values) {
        if ($Number -gt 1048576) { throw 'Excel row limit reached. Split the report set.' }
        $xml.Write('<row r="'+$Number+'">')
        for ($c=0;$c -lt $Values.Count;$c++) {
            $value=$Values[$c]
            if ($null -eq $value) { continue }
            $ref=([string][char](65+$c))+$Number
            if ($null -ne (Get-ReportNumber $value) -and [math]::Abs([double]$value) -lt 1e15) {
                $xml.Write('<c r="'+$ref+'"><v>'+$value.ToString([cultureinfo]::InvariantCulture)+'</v></c>')
            } else {
                $v=[string]$value -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]',''
                if ($v.Length -gt 32767) { throw 'Text exceeds the Excel cell limit. Use the original JSON.' }
                $v=[Security.SecurityElement]::Escape(($v -replace '_([xX][0-9a-fA-F]{4}_)','_x005F_$1'))
                $xml.Write('<c r="'+$ref+'" t="inlineStr"><is><t xml:space="preserve">'+$v+'</t></is></c>')
            }
        }
        $xml.Write('</row>')
    }
    Add-Type -AssemblyName System.IO.Compression
    $target=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
    $temp=Join-Path $target.FullName ([IO.Path]::GetRandomFileName())
    $stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    $zip=$null
    try {
        $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
        $base='http://schemas.openxmlformats.org'
        $ns="$base/spreadsheetml/2006/main"
        $rel="$base/officeDocument/2006/relationships"
        $rels='<Relationships xmlns="'+$base+'/package/2006/relationships">'
        Write-Part '_rels/.rels' ($rels+'<Relationship Id="rId1" Type="'+$rel+'/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        $type='application/vnd.openxmlformats-officedocument.spreadsheetml'
        $types='<Types xmlns="'+$base+'/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="'+$type+'.sheet.main+xml"/>'
        $book='<workbook xmlns="'+$ns+'" xmlns:r="'+$rel+'"><sheets>'
        $n=0
        foreach ($name in $sheets.Keys) {
            $n++
            $fields=$sheets[$name]
            $part="worksheets/sheet$n.xml"
            $book+='<sheet name="'+$name+'" sheetId="'+$n+'" r:id="rId'+$n+'"/>'
            $rels+='<Relationship Id="rId'+$n+'" Type="'+$rel+'/worksheet" Target="'+$part+'"/>'
            $types+='<Override PartName="/xl/'+$part+'" ContentType="'+$type+'.worksheet+xml"/>'
            $xml=[IO.StreamWriter]::new($zip.CreateEntry("xl/$part").Open(),[Text.UTF8Encoding]::new($false))
            try {
                $xml.Write('<worksheet xmlns="'+$ns+'"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" state="frozen"/></sheetView></sheetViews><cols><col min="1" max="24" width="23" customWidth="1"/></cols><sheetData>')
                $number=1
                Write-Row $number (@('Host','Run')+$fields)
                foreach ($report in $reports) {
                    $m=Get-Prop $report ReportMetadata
                    $source=Get-Prop $report SupportBundle
                    if (-not $source) { $source=Get-Prop $report Endpoint }
                    $items=switch ($name) {
                        Runs { $m }
                        ASR { Get-Prop (Get-Prop $report Endpoint) ASR }
                        Exposure { Get-Prop (Get-Prop $report Exposure) Records }
                        ScanRecords { Get-Prop (Get-Prop $report ScanProfile) Rows }
                        SupportFindings { Get-Prop (Get-Prop $report CABIntelligence) Findings }
                        SupportMembers { Get-Prop (Get-Prop (Get-Prop $report CABIntelligence) Manifest) Files }
                        LinkedEvents { Get-Prop (Get-Prop $source Activity) Incidents }
                        OperationalEvents { Get-Prop (Get-Prop $source Activity) Events }
                        Detections { Get-Prop $source Detections }
                        default { Get-Prop $report $name }
                    }
                    foreach ($item in $items) {
                        if (-not $item) { continue }
                        $number++
                        $cells=@((Get-Prop $m ComputerName),(Get-Prop $m GeneratedAt))
                        foreach ($field in $fields) { $cells+=,(Get-Prop $item $field) }
                        Write-Row $number $cells
                    }
                }
                $last=[char](66+$fields.Count)
                $xml.Write('</sheetData><autoFilter ref="A1:'+$last+$number+'"/></worksheet>')
            } finally { $xml.Dispose() }
        }
        Write-Part 'xl/_rels/workbook.xml.rels' ($rels+'</Relationships>')
        Write-Part 'xl/workbook.xml' ($book+'</sheets></workbook>')
        Write-Part '[Content_Types].xml' ($types+'</Types>')
        $zip.Dispose()
        $stream.Dispose()
        [IO.File]::Move($temp,$dest)
    } finally {
        if ($zip) { $zip.Dispose() }
        $stream.Dispose()
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
    Get-Item -LiteralPath $dest
}
