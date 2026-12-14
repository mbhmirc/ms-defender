# Record metadata only. In particular, do not request messages, binary
# properties or private provider payloads. A complete index says nothing
# about whether a particular provider's messages can be decoded.
function Read-ArchiveEventIndex {
    param($Reader,$Member,[string]$Kind,[ValidateRange(1,500000)][int]$Limit,[ValidateRange(0,4096)][int]$GroupLimit)
    $state='Indexed'
    $n=0;$timed=0;$missing=0;$unassigned=0
    $first=$null;$last=$null
    $buckets=@{}
    try {
        while ($null -ne ($record=$Reader.ReadEvent())) {
            try {
                if ($n -ge $Limit) {$state='Record limit';break}
                $guid=$record.ProviderId
                $provider=if ($guid -and $guid -ne [guid]::Empty) {[string]$guid} else {$null}
                $code=$record.Id
                $level=$record.Level
                $utc=$record.TimeCreated
                if ($null -ne $utc) { $utc=$utc.ToUniversalTime() }
                $n++
                if (-not $provider) { $missing++ }
                if ($null -ne $utc) {
                    if ($null -eq $first -or $utc -lt $first) { $first=$utc }
                    if ($null -eq $last -or $utc -gt $last) { $last=$utc }
                    $timed++
                }
                $key="$provider|$code|$level"
                $bucket=$buckets[$key]
                if ($null -eq $bucket) {
                    if ($buckets.Count -ge $GroupLimit) { $unassigned++; continue }
                    $bucket=[pscustomobject]@{
                        SourceFile=$Member.File;SourceHash=$Member.Sha256;Kind=$Kind
                        ProviderId=$provider;Id=$code;Level=$level;Count=0;Timed=0;FirstUtc=$null;LastUtc=$null
                    }
                    $buckets[$key]=$bucket
                }
                $bucket.Count++
                if ($null -ne $utc) {
                    $bucket.Timed++
                    if ($null -eq $bucket.FirstUtc -or $utc -lt $bucket.FirstUtc) { $bucket.FirstUtc=$utc }
                    if ($null -eq $bucket.LastUtc -or $utc -gt $bucket.LastUtc) { $bucket.LastUtc=$utc }
                }
            } finally { $record.Dispose() }
        }
    } catch { $state='Read interrupted' }
    $groups=@(foreach ($key in ($buckets.Keys | Sort-Object)) {
        $bucket=$buckets[$key]
        if ($bucket.Timed) {
            $bucket.FirstUtc=$bucket.FirstUtc.ToString('o')
            $bucket.LastUtc=$bucket.LastUtc.ToString('o')
        }
        $bucket
    })
    $summary=[pscustomobject]@{
        SourceFile=$Member.File;SourceHash=$Member.Sha256;Kind=$Kind;State=$state
        Records=$n;Timed=$timed;MissingProvider=$missing;Groups=$groups.Count;Ungrouped=$unassigned
        FirstUtc=$null;LastUtc=$null;SpanMs=$null
    }
    if ($timed) {
        $summary.FirstUtc=$first.ToString('o')
        $summary.LastUtc=$last.ToString('o')
        $summary.SpanMs=($last.Ticks-$first.Ticks)/10000.0
    }
    [pscustomobject]@{Summary=$summary;Groups=$groups}
}

function Read-ArchiveXmlFragment([string]$Text) {
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.XmlResolver=$null
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.MaxCharactersInDocument=16MB
    $settings.MaxCharactersFromEntities=1024
    $inputText=[IO.StringReader]::new($Text)
    try {
        $reader=[Xml.XmlReader]::Create($inputText,$settings)
        try {
            $doc=[Xml.XmlDocument]::new()
            $doc.XmlResolver=$null
            $doc.Load($reader)
            return $doc
        } finally { $reader.Dispose() }
    } finally { $inputText.Dispose() }
}

# Restrict fragment recovery to the observed Windows logging formats.
# Ignore incomplete rowsets, not individual malformed fields. No tag names,
# message strings, addresses, rule names or error text come from the file.
function Read-ArchiveXmlSummary($Entry,$Result) {
    $Result.State='Rejected XML'
    if ($Entry.Bytes -gt 12MB) { $Result.State='Size limit'; return }
    $data=Read-CacheMember $Entry 12MB
    if ($data -match '<!\s*(DOCTYPE|ENTITY)' -or $data -match '<!\[CDATA\[|<!--') { return }
    if ($Result.Format -eq 'WFP state') {
        $data=$data -replace '^\s*<\?xml\s+[^?<>]{1,256}\?>',''
        $doc=Read-ArchiveXmlFragment ('<wrapper>'+$data+'</wrapper>')
        $root=$doc.DocumentElement
        $node=$root.SelectNodes('./wfpstate')
        if ($node.Count -ne 1 -or $root.SelectNodes('./firewallState').Count -gt 1 -or
            $root.SelectNodes('./*[not(self::wfpstate or self::firewallState)]|./text()[normalize-space()]').Count) {return}
        $layers=$node[0].SelectNodes('./layers/item')
        $providers=$node[0].SelectNodes('./providers/item')
        if (-not $layers.Count) {return}
        $counts=@{Block=0;Permit=0;Callout=0;Other=0}
        $filters=$node[0].SelectNodes('./layers/item/filters/item')
        foreach ($rule in $filters) {
            $action=$rule.SelectNodes('./action/type')
            if ($action.Count -ne 1 -or $action[0].SelectNodes('./*').Count) { $counts.Other++;continue }
            switch -CaseSensitive ($action[0].InnerText.Trim()) {
                'FWP_ACTION_BLOCK' {$counts.Block++}
                'FWP_ACTION_PERMIT' {$counts.Permit++}
                {$_ -cin 'FWP_ACTION_CALLOUT_TERMINATING','FWP_ACTION_CALLOUT_INSPECTION','FWP_ACTION_CALLOUT_UNKNOWN'} {$counts.Callout++}
                default {$counts.Other++}
            }
        }
        $Result.State='Structured'
        $Result.Records=$filters.Count
        $Result.Detail="Block $($counts.Block), permit $($counts.Permit), callout $($counts.Callout), other $($counts.Other), layers $($layers.Count), providers $($providers.Count). Configured filters only."
        return
    }
    # Consume an optional XML declaration and its root together. Splitting
    # at <xml> alone leaves the next declaration in the previous document.
    $boundary=[regex]::new('(?:<\?xml\s+[^?<>]{1,256}\?>\s*)?<xml(?=\s|>)',
        [Text.RegularExpressions.RegexOptions]::CultureInvariant,[timespan]::FromSeconds(2))
    $starts=[Collections.Generic.List[int]]::new()
    for ($m=$boundary.Match($data);$m.Success;$m=$m.NextMatch()) {
        if ($starts.Count -ge 1000) { $Result.State='Fragment limit'; return }
        $starts.Add($m.Index)
    }
    if (-not $starts.Count) {return}
    $total=0;$complete=0;$broken=0
    if ($starts[0] -gt 0 -and $data.Substring(0,$starts[0]).Trim()) { $broken++ }
    $starts.Add($data.Length)
    for ($i=0;$i -lt $starts.Count-1;$i++) {
        $fragment=$data.Substring($starts[$i],$starts[$i+1]-$starts[$i])
        try {
            $doc=Read-ArchiveXmlFragment $fragment
            $ns=[Xml.XmlNamespaceManager]::new($doc.NameTable)
            $ns.AddNamespace('rs','urn:schemas-microsoft-com:rowset')
            $ns.AddNamespace('z','#RowsetSchema')
            if ($doc.SelectNodes('/xml/rs:data',$ns).Count -ne 1) {$broken++;continue}
            $total+=$doc.SelectNodes('/xml/rs:data/z:row',$ns).Count
            $complete++
        } catch { $broken++ }
    }
    if ($complete) {
        $Result.State=if ($broken) {'Partial'} else {'Structured'}
        $Result.Records=$total
        $Result.Detail="$complete complete, $broken incomplete or unrecognised. Row contents withheld."
    }
}

function Get-ArchiveJournals($Inventory) {
    $members=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Inventory) {
        if ($entry.Parser -eq 'File metadata' -and $entry.Location -and $entry.Sha256 -and $entry.File -match '-(?:wal|shm)$') {
            $members.Add($entry.File,$entry)
        }
    }
    foreach ($entry in $members.Values) {
        if ($entry.File -notmatch '-wal$') {continue}
        Initialize-DefenderDiagnosticLog
        $sibling=$entry.File.Substring(0,$entry.File.Length-4)+'-shm'
        $other=$null
        if ($members.ContainsKey($sibling)) { $other=$members[$sibling] }
        [DefenderEvidence.ArchiveJournal]::Read($entry.Location,$entry.File,$entry.Sha256,$entry.Bytes,
            (Get-Prop $other Location),(Get-Prop $other File),(Get-Prop $other Sha256),(Get-Prop $other Bytes))
    }
}

function Get-ArchiveInspection {
    param($Inventory,[int]$RecordBudget=2000000,[int]$GroupBudget=16384)
    $windows=[Collections.Generic.List[object]]::new()
    $groups=[Collections.Generic.List[object]]::new()
    $structures=[Collections.Generic.List[object]]::new()
    $total=0
    foreach ($entry in $Inventory) {
        $leaf=[IO.Path]::GetFileName($entry.File)
        $kind=switch -Regex ($leaf) {
            '\.etl$' {'ETL';break}
            '\.evtx$' {'EVTX';break}
            '^MpWpp(?:CoreTracing|UpdateLogging|Tracing)(?:-[0-9]{8}-[0-9]{6}(?:-[a-f0-9]{8}-[a-f0-9]{1,16})?)?\.bin$' {'WPP';break}
            '^wfpstate\.xml$' {'WFP state';break}
            '^diag(err|wrn)\.xml$' {'Diagnostic rowsets';break}
            '^[a-f0-9]{40}$' {'Length envelope';break}
        }
        if (-not $kind) {continue}
        $hasData=$entry.Location -and $entry.Sha256 -and $entry.Bytes -gt 0
        if ($kind -in 'ETL','EVTX','WPP') {
            $reason=if (-not $hasData) {'Not staged'}
                    elseif ($env:OS -ne 'Windows_NT') {'Requires Windows'}
                    elseif ($total -ge $RecordBudget) {'Archive limit'}
            if (-not $reason) {
                try {
                    $log=[Diagnostics.Eventing.Reader.EventLogReader]::new($entry.Location,[Diagnostics.Eventing.Reader.PathType]::FilePath)
                    try {
                        $sample=Read-ArchiveEventIndex $log $entry $kind ([math]::Min(500000,$RecordBudget-$total)) ([math]::Min(4096,$GroupBudget-$groups.Count))
                    } finally { $log.Dispose() }
                    $total+=$sample.Summary.Records
                    $windows.Add($sample.Summary)
                    foreach ($g in $sample.Groups) { $groups.Add($g) }
                    continue
                } catch { $reason='Reader unavailable' }
            }
            $windows.Add([pscustomobject]@{
                SourceFile=$entry.File;SourceHash=$entry.Sha256;Kind=$kind;State=$reason
                Records=$null;Timed=$null;MissingProvider=$null;Groups=$null;Ungrouped=$null
                FirstUtc=$null;LastUtc=$null;SpanMs=$null
            })
            continue
        }
        $r=[pscustomobject]@{
            SourceFile=$entry.File;SourceHash=$entry.Sha256;Format=$kind
            State='Not staged';Bytes=$entry.Bytes;Records=$null;Detail=$null
        }
        $structures.Add($r)
        if (-not $hasData) {continue}
        try {
            if ($kind -eq 'Length envelope') {
                # Observed framing, not a documented format. Validate only the
                # marker and declared length, never infer what the bytes mean.
                $r.State='Unknown framing'
                $file=[IO.File]::OpenRead($entry.Location)
                try {
                    $prefix=[byte[]]::new(8)
                    if ($file.Read($prefix,0,8) -ne 8 -or $prefix[0] -ne 222 -or
                        [BitConverter]::ToString($prefix,4,4) -cne 'F1-C9-69-C9') {continue}
                    $size=[int]$prefix[1]+256*[int]$prefix[2]+65536*[int]$prefix[3]
                    $r.State=if ($size+4 -eq $file.Length) {'Length verified'} else {'Length mismatch'}
                    $r.Detail="Observed 24-bit length field $size. Payload opaque."
                } finally { $file.Dispose() }
            } else {
                Read-ArchiveXmlSummary $entry $r
            }
        } catch { $r.State='Reader stopped';$r.Records=$null;$r.Detail=$null }
    }
    [pscustomobject]@{
        RecordBudget=$RecordBudget;GroupBudget=$GroupBudget;Records=$total
        Journals=@(Get-ArchiveJournals $Inventory)
        Sources=$windows.ToArray();EventGroups=$groups.ToArray();Structures=$structures.ToArray()
    }
}
