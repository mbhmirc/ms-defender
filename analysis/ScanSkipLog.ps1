# MPScanSkip files are historical and can include repeated attempts. Retain
# locations and counts, never infer a unique file count or an ETL scan result.
function Get-DefenderSkipHistory([object[]]$Files,[int]$GroupLimit=10000) {
    $pattern=[regex]::new(
        '^(?:(?<stamp>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[-+]\d\d:\d\d)?)\s+'+
        '[a-z0-9 -]{0,80}\bskipped\b[a-z0-9 -]{0,80}\bscan for\s*\[(?<target>.*)\]\.\s*)?'+
        'Reason\s*\[(?<reason>[a-z][a-z0-9 ()_-]{0,79})\](?:\.\s*Error\s+Code\s*\[(?<code>(?:0x)?[0-9a-f]{1,16})\])?\.?$',
        [Text.RegularExpressions.RegexOptions]'IgnoreCase,CultureInvariant',[timespan]::FromMilliseconds(150))
    $groups=@{}
    $counts=@{}
    $total=0
    $unknown=0
    $ungrouped=0
    $sources=[Collections.Generic.List[object]]::new()
    foreach ($f in $Files) {
        $src=[pscustomobject]@{File=$f.SourceMember;Sha256=$f.MemberHash;Count=0;FirstLine=$null;Unrecognised=0}
        $sources.Add($src)
        $reader=Open-DefenderText $f.FullName
        try {
            $number=0
            while ($null -ne ($line=$reader.ReadLine())) {
                $number++
                if ($line -notmatch '\bReason\s*\[') {continue}
                $m=$null
                if ($line.Length -le 32768) {
                    try { $m=$pattern.Match($line.Trim()) } catch [Text.RegularExpressions.RegexMatchTimeoutException] {}
                }
                if (-not $m -or -not $m.Success) { $src.Unrecognised++;$unknown++;continue }
                $fields=$m.Groups
                $stamp=$fields['stamp'].Value
                $day=$null
                if ($stamp) {
                    $date=[datetime]::MinValue
                    if (-not [datetime]::TryParseExact($stamp.Substring(0,19),'yyyy-MM-ddTHH:mm:ss',
                        [cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date)) {
                        $src.Unrecognised++;$unknown++;continue
                    }
                    $day=$stamp.Substring(0,10)
                }
                $reason=$fields['reason'].Value.Trim()
                if (-not $counts.ContainsKey($reason) -and $counts.Count -ge 255) { $reason='Other reasons' }
                # Use the 0x spelling of the other views so one code forms one group.
                $code=$fields['code'].Value.ToUpperInvariant() -creplace '^0X','0x'
                $target=if (-not $fields['target'].Success) { 'Unspecified' }
                    elseif ($fields['target'].Value -match '^pid:\d+(?:,|$)') { 'Process reference' }
                    else { 'Other target' }
                $counts[$reason]++
                $total++
                $src.Count++
                if (-not $src.FirstLine) { $src.FirstLine=$number }
                $key=$sources.Count,$day,$reason,$target,$code -join [char]0
                if (-not $groups.ContainsKey($key)) {
                    if ($groups.Count -ge $GroupLimit) { $ungrouped++;continue }
                    $groups[$key]=[pscustomobject]@{
                        File=$src.File;Date=$day;TargetType=$target;Reason=$reason;ErrorCode=$code;Count=0
                        FirstLine=$number;LastLine=$number;FirstRecorded=$stamp;LastRecorded=$stamp
                    }
                }
                $group=$groups[$key]
                $group.Count++
                $group.LastLine=$number
                $group.LastRecorded=$stamp
            }
        } finally { $reader.Dispose() }
    }
    [pscustomobject]@{
        TotalSkipped=$total;ByReason=[pscustomobject]$counts;Unrecognised=$unknown
        Ungrouped=$ungrouped;GroupLimit=$GroupLimit;Sources=$sources.ToArray()
        Groups=@($groups.Values | Sort-Object @{Expression='Count';Descending=$true},File,FirstLine)
    }
}
