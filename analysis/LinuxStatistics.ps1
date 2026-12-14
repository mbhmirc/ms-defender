# Saved English mdatp hot event source and eBPF output. The two eBPF
# rankings have independent totals and provide no link between their rows.
function Read-MdatpConsole([string]$Text,[string]$Format,[int]$TopN) {
    $ebpf=$Format -eq 'MdatpEbpf'
    $expected=if ($Format -eq 'MdatpHotFiles') { 'file' } else { 'executable' }
    $records=[Collections.Generic.List[object]]::new()
    $syscalls=[Collections.Generic.List[object]]::new()
    $byId=[Collections.Generic.Dictionary[long,object]]::new()
    $reported=$seconds=$rate=$declared=$null
    $sum=0L
    $lineNumber=0
    $position='Start'
    $finished=$false
    $inputReader=[IO.StringReader]::new($Text)
    try {
        while ($null -ne ($raw=$inputReader.ReadLine())) {
            $lineNumber++
            if ($raw.Length -gt 33024 -or $lineNumber -gt 110000) {throw 'Oversized mdatp text input.'}
            $line=$raw.TrimStart([char[]]@(32,9))
            if (-not $line) { continue }
            # The Troubleshooter surrounds output with labelled status lines.
            # Do not silently skip a failed check or an interrupted table.
            if ($line -cmatch '^\[(?:INFO|WARN|OK)\] ') {
                if ($position -ne 'Start') { $finished=$true }
                continue
            }
            if ($finished) { throw 'Unexpected content after mdatp output.' }
            $header=$line.TrimEnd([char[]]@(32,9))
            if ($ebpf) {
                if ($position -eq 'Start' -and $header -ceq 'Top initiator paths:') {
                    $position='Initiators'
                    continue
                }
                if ($position -eq 'Initiators' -and $header -ceq 'Top syscall ids:') {
                    if (-not $records.Count) { throw 'No initiator paths were listed.' }
                    $position='Syscalls'
                    continue
                }
                if ($position -eq 'Syscalls') {
                    if ($syscalls.Count -ge 50000 -or $header -cnotmatch '\A([0-9]{1,10})[ \t]+:[ \t]+([0-9]{1,18})\z') {
                        throw 'Expected a syscall ID and count.'
                    }
                    $id=Get-ActivityInteger $Matches[1] 4294967295L
                    $count=Get-ActivityInteger $Matches[2]
                    $sum+=$count
                    if ($sum -gt 9007199254740991L) {throw 'Syscall counts exceed the dashboard integer range.'}
                    if (-not $byId.ContainsKey($id)) {
                        $byId.Add($id,[pscustomobject]@{Id=$id;Rows=0;Count=0L;SharePct=$null})
                    }
                    $group=$byId[$id]
                    $group.Rows++
                    $group.Count+=$count
                    $syscalls.Add([pscustomobject]@{Row=$syscalls.Count+1;Line=$lineNumber;Id=$id;Count=$count})
                    continue
                }
                $delimiter=$header.LastIndexOf(' : ',[StringComparison]::Ordinal)
                if ($position -ne 'Initiators' -or $delimiter -lt 1) {throw 'Expected an initiator path and count.'}
                $source=$header.Substring(0,$delimiter)
                $count=Get-ActivityInteger $header.Substring($delimiter+3)
            } else {
                if ($position -eq 'Start' -and $header -cmatch '\ATotal Events:[ \t]+([0-9]{1,18})[ \t]+Time:[ \t]+([0-9]{1,10})s\.[ \t]+Throughput:[ \t]+([0-9]{1,15}(?:\.[0-9]{1,9})?)[ \t]+events/sec\.\z') {
                    $reported=Get-ActivityInteger $Matches[1]
                    $seconds=Get-ActivityInteger $Matches[2]
                    $rate=[double]::Parse($Matches[3],[Globalization.CultureInfo]::InvariantCulture)
                    $position='Summary'
                    continue
                }
                if ($position -in 'Start','Summary' -and $header -cmatch '\A=+[ \t]+Top[ \t]+([0-9]{1,18})[ \t]+Hot Event Sources[ \t]+=+\z') {
                    $declared=Get-ActivityInteger $Matches[1]
                    $position='Columns'
                    continue
                }
                if ($position -eq 'Columns' -and $header -cmatch '\Acount[ \t]+(file|executable)[ \t]+path\z' -and $Matches[1] -ceq $expected) {
                    $position='Sources'
                    continue
                }
                if ($position -ne 'Sources' -or $line -cnotmatch '\A([0-9]{1,18})[ \t]+(/[^\x00-\x1f]*)\z') {
                    throw 'Expected the matching hot event source heading and counts.'
                }
                $source=$Matches[2]
                $count=Get-ActivityInteger $Matches[1]
            }
            if (-not $source.StartsWith('/') -or $source.Length -gt 32768 -or $source -match '[\x00-\x1f]' -or $records.Count -ge 50000) {
                throw 'Expected at most 50,000 absolute source paths.'
            }
            $records.Add([pscustomobject]@{path=$source;Events=$count;Line=$lineNumber})
        }
    } finally { $inputReader.Dispose() }
    if ($ebpf -and -not $syscalls.Count) { throw 'Expected initiator and syscall rankings.' }
    if (-not $ebpf -and ($position -ne 'Sources' -or $records.Count -gt $declared)) { throw 'Unexpected hot event source count.' }
    $ranked=@($byId.Values | Sort-Object -Property @{Expression='Count';Descending=$true},Id | Select-Object -First $TopN)
    if ($sum) {foreach ($g in $ranked) { $g.SharePct=[math]::Round($g.Count*100.0/$sum,6) }}
    [pscustomobject]@{
        Rows=$records.ToArray();Reported=$reported;Declared=$declared;Seconds=$seconds;Rate=$rate
        SyscallCount=$sum;SyscallIdCount=$byId.Count;SyscallRowCount=$syscalls.Count
        SyscallRows=$syscalls.ToArray();SyscallGroups=$ranked
    }
}
