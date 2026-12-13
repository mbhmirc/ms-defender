# Windows path comparisons only. Never resolve an evidence path against the
# reviewing PC. These are hashes of path strings, not hashes of file contents.
function ConvertTo-WorkloadPath([string]$Path) {
    $value=$Path.Replace('/','\')
    if ($value.StartsWith('\\?\')) { $value=$value.Substring(4) }
    if ($value -notmatch '^[A-Za-z]:\\' -or $value -match '(?:^|\\)\.{1,2}(?:\\|$)|[\\]$|[\x00-\x1f]' -or
        $value.Substring(2).Contains(':') -or $value.Contains('\\')) { return $null }
    $value.ToUpperInvariant()
}

function Get-WorkloadParent([string]$Path,[string]$Leaf) {
    if (-not $Path -or $Leaf -notmatch '^DefenderWorkload_[0-9a-f]{32}$') { return $null }
    $token='\'+$Leaf+'\'
    $offset=$Path.IndexOf($token,[StringComparison]::OrdinalIgnoreCase)
    if ($offset -lt 2 -or $Path.LastIndexOf($token,[StringComparison]::OrdinalIgnoreCase) -ne $offset) { return $null }
    return $Path.Substring(0,$offset+$token.Length-1)
}

function Get-WorkloadDigest($Hasher,[string]$Text) {
    [BitConverter]::ToString($Hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-','')
}

function Get-InventoryChecksum($Hasher,[string]$RootHash,[string]$HelperHash,[string[]]$Hashes) {
    [array]::Sort($Hashes,[StringComparer]::Ordinal)
    Get-WorkloadDigest $Hasher ('DefenderPathInventory/1|'+$RootHash+'|'+$HelperHash+'|'+($Hashes -join '|'))
}

function New-DefenderWorkloadInventory($Receipt) {
    $sha=[Security.Cryptography.SHA256]::Create()
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $parent=$null
    try {
        foreach ($entry in $Receipt.Files) {
            $name=ConvertTo-WorkloadPath $entry
            $prefix=Get-WorkloadParent $name $Receipt.Leaf
            if (-not $prefix -or ($parent -and $parent -cne $prefix)) { throw 'Workload inventory contains a different or ambiguous run.' }
            $parent=$prefix
            if ($name -eq "$parent\defender-workload-helper.exe") { throw 'A helper is not a generated data file.' }
            [void]$seen.Add((Get-WorkloadDigest $sha $name))
        }
        if (-not $seen.Count) { throw 'Empty workload inventory.' }
        $rootHash=Get-WorkloadDigest $sha $parent
        $helperHash=if ($Receipt.NativeHelper) { Get-WorkloadDigest $sha "$parent\DEFENDER-WORKLOAD-HELPER.EXE" } else { '' }
        $entries=[string[]]$seen
        $digest=Get-InventoryChecksum $sha $rootHash $helperHash $entries
        [pscustomobject]@{Version=1;RootHash=$rootHash;HelperHash=$helperHash;PathHashes=$entries;Sha256=$digest}
    } finally { $sha.Dispose() }
}

function Get-DefenderWorkloadReplay {
    param($Inventory,$Load,$Profile,[long]$TraceStart,[int]$Seconds)
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $observed=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $leaf=Get-Prop $Load Folder
        $requested=Get-Prop $Load NativeHelper
        $rootHash=Get-Prop $Inventory RootHash
        $helperHash=Get-Prop $Inventory HelperHash
        $expected=Get-Prop $Load InventorySha256
        if ((Get-Prop $Inventory Version) -ne 1 -or $leaf -notmatch '^DefenderWorkload_[0-9a-f]{32}$' -or
            $rootHash -isnot [string] -or $rootHash -cnotmatch '^[A-F0-9]{64}$' -or
            $requested -isnot [bool] -or $helperHash -isnot [string] -or
            ($requested -and $helperHash -cnotmatch '^[A-F0-9]{64}$') -or (-not $requested -and $helperHash) -or
            $expected -isnot [string] -or $expected -cne (Get-Prop $Inventory Sha256)) {
            throw 'Invalid workload inventory header.'
        }
        foreach ($hash in (Get-Prop $Inventory PathHashes)) {
            if ($hash -isnot [string] -or $hash -cnotmatch '^[A-F0-9]{64}$' -or $hash -eq $helperHash -or -not $ids.Add($hash)) {
                throw 'Invalid or duplicate workload inventory entry.'
            }
        }
        if (-not $ids.Count -or $ids.Count -ne (Get-ReportNumber (Get-Prop $Load Files)) -or
            $expected -cne (Get-InventoryChecksum $sha $rootHash $helperHash ([string[]]$ids))) {
            throw 'Workload inventory length or checksum mismatch.'
        }
        $from=Get-ReportNumber (Get-Prop $Load StartMs)
        $to=Get-ReportNumber (Get-Prop $Load EndMs)
        $fraction=Get-ReportNumber (Get-Prop $Profile StartRemainderTicks)
        if ($Profile.Clock -ne 'Trace start' -or $null -eq $fraction -or $fraction -lt 0 -or $fraction -ge 10000 -or
            $fraction -ne [long]$fraction -or $from -le 0 -or $to -le $from -or $TraceStart -le 0 -or $Seconds -lt 1) {
            throw 'Workload replay requires valid run times and an exact ETL origin. Re-import the recording.'
        }
        # Compare integer 100 ns offsets. The epoch in the audit and receipt is
        # truncated to milliseconds. The ETL clock also has a fractional part.
        $lo=([math]::Max($TraceStart,[long]$from)-[long]$Profile.StartUnixMs)*10000L-$fraction
        $hi=([math]::Min(($TraceStart+1000L*$Seconds),[long]$to)-[long]$Profile.StartUnixMs)*10000L-$fraction
        $rejected=[ordered]@{OtherTarget=0;MissingTime=0;OutsideWindow=0;Skipped=0;Unconfirmed=0}
        $rank=0
        $helpers=0
        $totalTicks=0L
        $hits=@(foreach ($row in $Profile.Rows) {
            $rank++
            if ($row.Target -isnot [string] -or $row.Target.IndexOf($leaf,[StringComparison]::OrdinalIgnoreCase) -lt 0) {
                $rejected.OtherTarget++;continue
            }
            $name=ConvertTo-WorkloadPath $row.Target
            $parent=Get-WorkloadParent $name $leaf
            if (-not $parent -or (Get-WorkloadDigest $sha $parent) -cne $rootHash) { $rejected.OtherTarget++;continue }
            $id=Get-WorkloadDigest $sha $name
            if (-not $ids.Contains($id)) { $rejected.OtherTarget++;continue }
            $offset=Get-ReportNumber $row.OffsetMs
            if ($null -eq $offset) { $rejected.MissingTime++;continue }
            if ($offset -lt 0 -or $offset -ge $Profile.SpanMs) { $rejected.OutsideWindow++;continue }
            $tick=[long][math]::Round($offset*10000.0)
            if ($tick -lt $lo -or $tick -ge $hi) { $rejected.OutsideWindow++;continue }
            $state=Get-DefenderScanState $row.Type $row.Skip
            if ($state -eq 'Skipped' -or $row.State -eq 'Skipped') { $rejected.Skipped++;continue }
            $ms=Get-ReportNumber $row.DurationMs
            if ($state -ne 'Measured' -or $row.State -ne 'Measured' -or $ms -lt 0.0001) { $rejected.Unconfirmed++;continue }
            $process=ConvertTo-WorkloadPath $row.Process
            $byHelper=$helperHash -and $process -and (Get-WorkloadDigest $sha $process) -ceq $helperHash
            if ($byHelper) { $helpers++ }
            [void]$observed.Add($id)
            $totalTicks+=[long][math]::Round($ms*10000.0)
            [pscustomobject]@{
                Rank=$rank;File=Get-ReportLeaf $row.Target;Process=Get-ReportLeaf $row.Process
                Helper=$byHelper;Type=$row.Type;OffsetMs=$offset;DurationMs=$ms
            }
        })
        [pscustomobject]@{
            InventorySha256=$expected;Examined=$rank;Coverage=$Profile.Coverage;MatchedCount=$hits.Count
            DistinctFiles=$observed.Count;HelperScans=$helpers;TotalMs=$totalTicks/10000.0
            Rejected=[pscustomobject]$rejected;Matches=$hits
        }
    } finally { $sha.Dispose() }
}

# A helper with the same filename can be visible from another concurrent or
# earlier run. Tie it to the full generated directory, even on older reports.
function Get-WorkloadHelperEvidence {
    param($Load,[object[]]$Processes,[object[]]$Scans,$Inventory)
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $leaf=Get-Prop $Load Folder
        $requested=Get-Prop $Load NativeHelper
        $hash=$null
        $method='Unresolved'
        $matched=@(foreach ($hit in (Get-Prop $Load Matches)) {
            $idx=Get-Prop $hit Rank
            if ($idx -isnot [int] -and $idx -isnot [long]) { continue }
            if ($idx -lt 1 -or $idx -gt $Scans.Count) { continue }
            $Scans[$idx-1]
        })
        if ($requested -is [bool] -and -not $requested) { $method='No helper requested' }
        elseif ($requested -is [bool] -and $requested -and $leaf) {
            if ($Inventory -and $Inventory.HelperHash) { $hash=$Inventory.HelperHash;$method='Recorded path digest' }
            elseif ($matched.Count) {
                $roots=@(foreach ($scan in $matched) {
                    $target=ConvertTo-WorkloadPath (Get-Prop $scan TargetPath)
                    $parent=Get-WorkloadParent $target $leaf
                    if ($parent) { $parent }
                })
                if ($roots.Count -eq $matched.Count -and @($roots|Sort-Object -Unique).Count -eq 1) {
                    $hash=Get-WorkloadDigest $sha ($roots[0]+'\DEFENDER-WORKLOAD-HELPER.EXE')
                    $method='Matched file directory'
                }
            }
        }
        $thisRun=0
        $other=0
        $unknown=0
        $scansForHelper=0
        foreach ($p in $Processes) {
            $proc=Get-Prop $p ProcessPath
            if (-not $proc) { $proc=Get-Prop $p Process }
            if ((Get-ReportLeaf $proc) -ne 'defender-workload-helper.exe') { continue }
            $canonical=ConvertTo-WorkloadPath $proc
            if ($method -eq 'No helper requested') { $other++ }
            elseif (-not $canonical -or -not $hash) { $unknown++ }
            elseif ((Get-WorkloadDigest $sha $canonical) -eq $hash) { $thisRun++ }
            else { $other++ }
        }
        if ($hash) {
            foreach ($s in $matched) {
                $proc=ConvertTo-WorkloadPath (Get-Prop $s ProcessPath)
                if ($proc -and (Get-WorkloadDigest $sha $proc) -eq $hash) { $scansForHelper++ }
            }
        }
        [pscustomobject]@{Method=$method;ThisRun=$thisRun;Other=$other;Unresolved=$unknown;MatchedScans=$scansForHelper}
    } finally { $sha.Dispose() }
}
