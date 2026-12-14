# Some Windows exports are UTF-16 without a byte-order mark. Detect a strong
# alternating zero pattern before splitting CRLF. Stripping NULs afterwards
# corrupts non-ASCII text and makes every carriage return a second line break.
function Get-DefenderTextEncoding([IO.Stream]$Stream,[switch]$Strict) {
    $buffer=[byte[]]::new(1024)
    $start=$Stream.Position
    try { $bytes=$Stream.Read($buffer,0,$buffer.Length) }
    finally { $Stream.Position=$start }
    $utf8=[Text.UTF8Encoding]::new($false,[bool]$Strict)
    # StreamReader handles explicit UTF-8/16/32 marks, including byte order.
    if (($bytes -ge 2 -and (($buffer[0] -eq 255 -and $buffer[1] -eq 254) -or ($buffer[0] -eq 254 -and $buffer[1] -eq 255))) -or
        ($bytes -ge 3 -and $buffer[0] -eq 239 -and $buffer[1] -eq 187 -and $buffer[2] -eq 191)) {return $utf8}
    $even=0
    $odd=0
    $pairs=[int][math]::Floor($bytes/2)
    if ($pairs -lt 4) {return $utf8}
    for ($i=0;$i -lt $pairs;$i++) {
        if ($buffer[2*$i] -eq 0) {$even++}
        if ($buffer[2*$i+1] -eq 0) {$odd++}
    }
    if ($odd -ge 0.6*$pairs -and $even -le 0.1*$pairs) {return [Text.UnicodeEncoding]::new($false,$false,[bool]$Strict)}
    if ($even -ge 0.6*$pairs -and $odd -le 0.1*$pairs) {return [Text.UnicodeEncoding]::new($true,$false,[bool]$Strict)}
    return $utf8
}

function Get-DefenderFileHint([string]$Path) {
    $file=[IO.File]::OpenRead($Path)
    try {
        $buf=[byte[]]::new(512)
        $size=$file.Read($buf,0,$buf.Length)
        $prefix=[Text.Encoding]::ASCII.GetString($buf,0,$size)
        $kind=switch -Regex ($prefix) {
            '^SQLite format 3\x00' { 'SQLite';break }
            '^MSCF' { 'Cabinet';break }
            '^PK\x03\x04' { 'ZIP';break }
            '^ElfFile\x00' { 'EVTX';break }
            '^regf' { 'Registry hive';break }
            '^MDMP|^PAGE(DUMP|DU64)' { 'Dump';break }
            '^MZ' { 'Windows executable';break }
            '^PML_' { 'Process Monitor';break }
            { $size -ge 3 -and $buf[0] -eq 31 -and $buf[1] -eq 139 -and $buf[2] -eq 8 } { 'Gzip';break }
            default {
                if ($prefix.Replace("`0",'') -match '^[?\s]*[{\[]') { 'Structured text prefix' }
                elseif ($prefix.Replace("`0",'') -match '^[?\s]*<') { 'Markup prefix' }
                elseif ($prefix.Replace("`0",'') -notmatch '[\x01-\x08\x0e-\x1f]' -and $prefix -match '[a-z]{3}') { 'Text-like prefix' }
                else { 'Unidentified binary' }
            }
        }
    } finally { $file.Dispose() }
    return $kind
}

function Open-DefenderText([string]$Path) {
    $stream=[IO.File]::OpenRead($Path)
    try {return [IO.StreamReader]::new($stream,(Get-DefenderTextEncoding $stream),$true)}
    catch { $stream.Dispose();throw }
}

function Read-NormalizedTextFile([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $reader=Open-DefenderText $Path
    try { return $reader.ReadToEnd().Replace([string][char]0,'') }
    finally { $reader.Dispose() }
}

function Get-NormalizedTextLines([string]$Path) {
    $content = Read-NormalizedTextFile $Path
    if ($null -eq $content) { return @() }
    return @($content -split '\r?\n')
}
