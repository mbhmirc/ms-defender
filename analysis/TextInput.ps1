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
