# Saved MDE Troubleshooter for Linux HTML. Read only the pinned English
# report structure as text. Never execute markup or open a referenced file.
function Get-SessionCheckOutput([string]$Value) {
    $payload=[Text.StringBuilder]::new()
    $finished=$false
    $reader=[IO.StringReader]::new($Value)
    try {
        while ($null -ne ($line=$reader.ReadLine())) {
            if ($line -cmatch '^\[(?:INFO|OK|WARN)\] ') {
                if ($payload.Length) { $finished=$true }
                continue
            }
            if (-not $line.Trim()) { continue }
            if ($finished) { throw 'Interrupted statistics output.' }
            [void]$payload.AppendLine($line)
        }
    } finally { $reader.Dispose() }
    $payload.ToString().Trim()
}

function Read-MdatpSessionStep([int]$Number,[string]$Label,[string]$When,[string]$Value,[int]$TopN) {
    $check=switch -CaseSensitive ($Label) {
        'RTP: Collect Statistics'             {'RTP JSON'}
        'RTP: Top Offending Processes'        {'RTP text'}
        'Hot Event Sources: Check Log Level'  {'Log level'}
        'Hot Event Sources: Files'            {'Hot files'}
        'Hot Event Sources: Executables'      {'Hot executables'}
        'eBPF Statistics'                     {'eBPF'}
        default                               {'Other'}
    }
    $step=[pscustomobject][ordered]@{
        Step=$Number;Check=$check;Captured=$When;Status='Unsupported';Level=$null;Data=$null
    }
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Trim() -ceq '(no output captured for this step)') {
        $step.Status='Empty'
        return $step
    }
    if ($Value -cmatch '(?m)^[ \t]*\[ERROR\](?:\s|$)') {
        $step.Status='Failed'
        return $step
    }
    if ($check -ceq 'Other') {return $step}
    try {
        switch ($check) {
            'RTP JSON' { $step.Data=ConvertFrom-MdatpStatistics (Get-SessionCheckOutput $Value) MdatpStatistics $false $TopN }
            'RTP text' { $step.Data=ConvertFrom-MdatpStatistics (Get-SessionCheckOutput $Value) MdatpStatistics $true $TopN }
            'Hot files' { $step.Data=ConvertFrom-MdatpStatistics $Value MdatpHotFiles $true $TopN }
            'Hot executables' { $step.Data=ConvertFrom-MdatpStatistics $Value MdatpHotExecutables $true $TopN }
            'eBPF' { $step.Data=ConvertFrom-MdatpStatistics $Value MdatpEbpf $true $TopN }
            'Log level' {
                if ((Get-SessionCheckOutput $Value) -cnotmatch '\Alog_level:[ \t]+(default|debug|info|verbose|warning|error)\z') {
                    throw 'Unknown log level.'
                }
                $step.Level=$Matches[1]
            }
        }
        $step.Status='Imported'
    } catch {
        # An error in one command must not hide another command's valid evidence.
        # Error details can contain private paths. Retain the outcome only.
        $step.Data=$null
        $step.Level=$null
        $step.Status='Invalid'
    }
    $step
}

function ConvertFrom-MdatpSession([string]$Text,[int]$TopN) {
    $failure='Expected a complete MDE Troubleshooter for Linux session export.'
    $text=$Text.Replace(([string][char]13+[char]10),[string][char]10)
    if ($text.Contains([char]13) -or $text.Contains([char]0) -or
        -not $text.TrimStart().StartsWith('<!DOCTYPE html>',[StringComparison]::Ordinal) -or
        -not $text.Contains('<title>MDE Linux Performance Troubleshooting Report</title>') -or
        -not $text.TrimEnd().EndsWith('</body></html>',[StringComparison]::Ordinal) -or
        $text -match '<(?:!--|script\b|iframe\b|object\b|template\b|textarea\b|noscript\b)') {throw $failure}
    $navigation='<nav class="toc"><h2>Checks included in this report</h2><ol>'
    $begin=$text.IndexOf($navigation,[StringComparison]::Ordinal)
    if ($begin -lt 0 -or $begin -gt 65536 -or $begin -ne $text.LastIndexOf($navigation,[StringComparison]::Ordinal)) {throw $failure}
    $pos=$begin+$navigation.Length
    # Accept a single complete report. In particular a card ahead of the
    # table of contents must not be silently left out of the evidence.
    $timeout=[timespan]::FromSeconds(3)
    $option=[Text.RegularExpressions.RegexOptions]::CultureInvariant
    $head='\A\s*<!DOCTYPE html>\s*<html lang="en">\s*<head>\s*'+
        '(?:<meta [^<>]{1,256}>\s*){0,8}<title>MDE Linux Performance Troubleshooting Report</title>\s*'+
        '(?:<style>[^<]*</style>\s*)?</head>\s*<body>\s*<header>'+
        '(?>[^<]+|</?(?:h1|p|em|strong)>)*</header>\s*<main>\s*'+
        '(?:<div class="summary-grid">\s*<div class="stat"><div class="num">([0-9]{1,3})</div><div class="label">Checks run</div></div>\s*'+
        '<div class="stat"><div class="num">[^<>]*</div><div class="label">Host</div></div>\s*'+
        '<div class="stat"><div class="num">[^<>]*</div><div class="label">Report time</div></div>\s*</div>\s*)?\z'
    $outer=[regex]::Match($text.Substring(0,$begin),$head,$option,$timeout)
    if (-not $outer.Success) {throw $failure}
    $link=[regex]::new('\G\s*<li><a href="#step-([0-9]{1,3})">([^<>\r\n]{1,256})</a></li>',$option,$timeout)
    $labels=[Collections.Generic.List[string]]::new()
    while ($pos -lt $text.Length) {
        $m=$link.Match($text,$pos)
        if (-not $m.Success) {break}
        if ($labels.Count -ge 64 -or $m.Groups[1].Value -cne [string]$labels.Count) {throw $failure}
        $labels.Add($m.Groups[2].Value)
        $pos+=$m.Length
    }
    $endNav=[regex]::new('\G\s*</ol></nav>',$option,$timeout).Match($text,$pos)
    if (-not $labels.Count -or -not $endNav.Success) {throw $failure}
    if ($outer.Groups[1].Success -and $outer.Groups[1].Value -cne [string]$labels.Count) {throw $failure}
    $pos+=$endNav.Length
    $pattern='\G\s*<section class="card" id="step-([0-9]{1,3})">\s*<details open>\s*<summary>\s*'+
        '<span class="title-wrap"><span class="badge step">Step ([0-9]{1,3})</span>([^<>\r\n]{1,256})</span>\s*'+
        '<span class="meta">([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})</span>\s*</summary>\s*'+
        '<pre>([^<>]*)</pre>\s*</details>\s*</section>'
    $card=[regex]::new($pattern,$option,$timeout)
    $steps=[Collections.Generic.List[object]]::new()
    $rows=0
    $imported=0
    for ($i=0;$i -lt $labels.Count;$i++) {
        $m=$card.Match($text,$pos)
        if (-not $m.Success -or $m.Groups[1].Value -cne [string]$i -or $m.Groups[2].Value -cne [string]($i+1) -or
            -not $m.Groups[3].Value.Equals($labels[$i],[StringComparison]::Ordinal)) {throw $failure}
        $pos+=$m.Length
        $date=[datetime]::MinValue
        $when=$m.Groups[4].Value
        if (-not [datetime]::TryParseExact($when,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None,[ref]$date)) {throw $failure}
        # Only the three entities escaped by the exporter. Unescape once.
        $body=$m.Groups[5].Value
        if ($body -cmatch '&(?!(?:amp|lt|gt);)') { throw $failure }
        $body=$body.Replace('&lt;','<').Replace('&gt;','>').Replace('&amp;','&')
        $step=Read-MdatpSessionStep ($i+1) $labels[$i] $when $body $TopN
        if ($step.Status -ceq 'Imported') {
            $imported++
            if ($step.Data) {
                $rows+=$step.Data.RowCount
                if ($step.Check -ceq 'eBPF') { $rows+=$step.Data.SyscallRowCount }
            }
        }
        if ($rows -gt 100000) {throw 'Expected at most 100,000 retained session records.'}
        $steps.Add($step)
    }
    $footer='\G\s*</main>\s*<footer>Generated by mdatp-perf-troubleshoot\.sh'+
        '(?: &middot; Source:\s*<a href="https://learn\.microsoft\.com/en-us/defender-endpoint/linux-support-perf" target="_blank">'+
        'learn\.microsoft\.com/en-us/defender-endpoint/linux-support-perf</a>)?</footer>\s*</body></html>\s*\z'
    if ($text.Length-$pos -gt 4096 -or -not [regex]::new($footer,$option,$timeout).IsMatch($text,$pos)) {throw $failure}
    [pscustomobject][ordered]@{
        Metric='Session';Imported=$imported;RowCount=$rows;Steps=$steps.ToArray();Rows=@();Groups=@()
    }
}
