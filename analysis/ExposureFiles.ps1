# Local files only. Hash and read the same open stream. Free each shard
# before moving to the next one and never retain the original inventory.
. (Join-Path $PSScriptRoot 'ReaderSource.ps1')
function Read-ExposureSource {
    param([string]$Path,[string]$Kind,[Collections.Generic.List[object]]$Inputs,[scriptblock]$Read,[switch]$Bytes)
    $resolved=Resolve-LocalEvidencePath -Path $Path -InputFile
    $source=Get-Item -LiteralPath $resolved -ErrorAction Stop
    if ($source -isnot [IO.FileInfo]) { throw 'Expected a local input file.' }
    $original=$source.OpenRead()
    $stream=$original
    $reader=$null
    try {
        $hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        $Inputs.Add([pscustomobject]@{Kind=$Kind;Bytes=$stream.Length;Sha256=$hash})
        $stream.Position=0
        if ($source.Extension -eq '.gz') {
            $gzipSource=Get-DefenderReaderFile SingleGzip
            if (-not (Test-DefenderReaderLoaded 'DefenderEvidence.SingleGzipStream' SingleGzip $gzipSource)) {
                $code=[IO.File]::ReadAllText($gzipSource)+(Get-DefenderReaderStamp SingleGzip $gzipSource)
                Add-Type -TypeDefinition $code -ErrorAction Stop
            }
            $stream=[DefenderEvidence.SingleGzipStream]::new($original)
        }
        if ($Bytes) { & $Read $stream }
        else {
            $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$true)
            & $Read $reader
        }
        if ($source.Extension -eq '.gz') { $stream.ConfirmEnd() }
    } finally {
        if ($reader) { $reader.Dispose() }
        $stream.Dispose()
        if ($stream -ne $original) { $original.Dispose() }
    }
}

function Read-ExposureText([IO.StreamReader]$Reader) {
    $buffer=[char[]]::new(32768)
    $body=[Text.StringBuilder]::new()
    while (($length=$Reader.Read($buffer,0,$buffer.Length)) -gt 0) {
        if ($body.Length+$length -gt 64MB) { throw 'Split the export into files under 64 million characters.' }
        [void]$body.Append($buffer,0,$length)
    }
    $body.ToString().Trim()
}

function Read-DefenderExport {
    param([string]$Path,[Collections.Generic.List[object]]$Inputs)
    $ext=[IO.Path]::GetExtension(($Path -replace '\.gz$',''))
    if ($ext -notin '.json','.jsonl','.ndjson','.csv') { throw 'Expected JSON, JSONL, NDJSON or CSV, optionally gzip compressed.' }
    Read-ExposureSource $Path 'Inventory' $Inputs {
        param($Reader)
        if ($ext -in '.jsonl','.ndjson') {
            # Bound a line even if an input never contains a newline.
            $buffer=[char[]]::new(32768)
            $pending=''
            $read=0L
            while (($length=$Reader.Read($buffer,0,$buffer.Length)) -gt 0) {
                $read+=$length
                if ($read -gt 64MB) { throw 'Split the export into files under 64 million characters.' }
                $parts=($pending+[string]::new($buffer,0,$length)) -split '\n'
                $pending=$parts[-1]
                for ($i=0;$i -lt $parts.Count-1;$i++) {
                    if ($parts[$i].Trim()) { ConvertFrom-Json -InputObject $parts[$i] @jsonOptions -ErrorAction Stop }
                }
                if ($pending.Length -gt 2MB) { throw 'An inventory row exceeds the line limit.' }
            }
            if ($pending.Trim()) { ConvertFrom-Json -InputObject $pending @jsonOptions -ErrorAction Stop }
            return
        }
        $data=Read-ExposureText $Reader
        if (-not $data) { return }
        if ($ext -eq '.csv') { ConvertFrom-Csv -InputObject $data -ErrorAction Stop; return }
        # The file export can use .json for a newline-delimited sequence.
        try { $parsed=ConvertFrom-Json -InputObject $data @jsonOptions -ErrorAction Stop }
        catch {
            if ($data -notmatch '\}\s*\n\s*\{') { throw }
            foreach ($line in ($data -split '\r?\n')) {
                if ($line.Trim()) { ConvertFrom-Json -InputObject $line @jsonOptions -ErrorAction Stop }
            }
            return
        }
        if ($null -eq $parsed) { return }
        if ($parsed -isnot [array] -and $parsed.PSObject.Properties['value']) { $parsed.value } else { $parsed }
    }
}

# Windows PowerShell normally returns strings. PowerShell 7.0-7.4 can
# convert timestamps to UTC or local DateTime before the caller sees them.
# Never pass the result through culture-dependent string formatting.
function Get-ExposureTimestamp($Value,[switch]$AllowDay) {
    $invariant=[cultureinfo]::InvariantCulture
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('o',$invariant) }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return $null }
        return $Value.ToUniversalTime().ToString('o',$invariant)
    }
    if ($Value -isnot [string]) { return $null }
    $day=[datetime]::MinValue
    if ($AllowDay -and [datetime]::TryParseExact($Value,'yyyy-MM-dd',$invariant,[Globalization.DateTimeStyles]::None,[ref]$day)) {
        return $Value
    }
    $instant=[datetimeoffset]::MinValue
    if ($Value -cmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|[+-]\d\d:\d\d)\z' -and
        [datetimeoffset]::TryParse($Value,$invariant,[Globalization.DateTimeStyles]::None,[ref]$instant)) {
        return $instant.UtcDateTime.ToString('o',$invariant)
    }
    return $null
}

# These two reference formats are deliberately narrow. Keep only the dates,
# scores and membership for CVEs in the supplied export. Do not copy advisory
# text, workspace names or download links into a report.
function Read-ExposureReference {
    param($Cves,[string]$KevPath,[string]$EpssPath,[Collections.Generic.List[object]]$Inputs)
    $kev=@{}
    $scores=@{}
    $ref=[ordered]@{KevVersion=$null;KevReleased=$null;EpssModel=$null;EpssDate=$null;KevSupplied=[bool]$KevPath;EpssSupplied=[bool]$EpssPath}
    if ($KevPath) {
        Read-ExposureSource $KevPath 'CISA KEV' $Inputs {
            param($Reader)
            $catalog=ConvertFrom-Json -InputObject (Read-ExposureText $Reader) @jsonOptions -ErrorAction Stop
            $items=Get-Prop $catalog vulnerabilities
            $version=Get-Prop $catalog catalogVersion
            $released=Get-ExposureTimestamp (Get-Prop $catalog dateReleased) -AllowDay
            if ($version -isnot [string] -or $version -notmatch '^[\w.-]{1,48}$' -or
                -not $released -or
                $null -eq $items -or $catalog.vulnerabilities -isnot [array] -or
                (Get-Prop $catalog count) -ne $catalog.vulnerabilities.Count) { throw 'Invalid KEV catalog or count mismatch.' }
            $ref.KevVersion=$version
            $ref.KevReleased=$released
            $unique=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($item in $catalog.vulnerabilities) {
                $id=Get-Prop $item cveID
                $date=Get-Prop $item dateAdded
                $parsed=[datetime]::MinValue
                if ($id -isnot [string] -or $id -notmatch '^CVE-[0-9]{4}-[0-9]{4,}$' -or
                    -not [datetime]::TryParseExact([string]$date,'yyyy-MM-dd',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$parsed) -or
                    -not $unique.Add($id)) { throw 'Invalid or duplicate KEV catalog entry.' }
                if ($Cves.Contains($id)) { $kev[$id]=[string]$date }
            }
        }
    }
    if ($EpssPath) {
        Read-ExposureSource $EpssPath 'FIRST EPSS' $Inputs {
            param($Reader)
            $data=Read-ExposureText $Reader
            $lines=[IO.StringReader]::new($data)
            try {
                $header=$lines.ReadLine()
                if ($header -match '^#model_version:([a-z0-9._-]{1,48}),score_date:(\S+)\s*$') {
                    $ref.EpssModel=$Matches[1]
                    # FIRST also publishes offsets without a colon.
                    $raw=$Matches[2] -replace '([+-]\d\d)(\d\d)$','$1:$2'
                    $when=Get-ExposureTimestamp $raw -AllowDay
                    if (-not $when) { throw 'Invalid EPSS reference date.' }
                    $ref.EpssDate=$when.Substring(0,10)
                    $header=$lines.ReadLine()
                }
                if ($header -ne 'cve,epss,percentile') { throw 'Invalid EPSS score header.' }
                $n=0
                $culture=[cultureinfo]::InvariantCulture
                # Small percentiles in the daily CSV can use scientific notation.
                $fraction='(?:0(?:\.[0-9]+)?|1(?:\.0+)?|[0-9](?:\.[0-9]+)?e-0{0,2}[1-9][0-9]?)'
                $syntax=[regex]::new(('^CVE-[0-9]{4}-[0-9]{4,},'+$fraction+','+$fraction+'$'),[Text.RegularExpressions.RegexOptions]::IgnoreCase)
                while ($null -ne ($line=$lines.ReadLine())) {
                    if (-not $line.Trim()) { continue }
                    if ($line.Length -gt 160 -or -not $syntax.IsMatch($line)) { throw 'Invalid EPSS score row.' }
                    $n++
                    $id=$line.Substring(0,$line.IndexOf(','))
                    if (-not $Cves.Contains($id)) { continue }
                    if ($scores.ContainsKey($id)) { throw 'Duplicate EPSS score for a matching CVE.' }
                    $parts=$line.Split(',')
                    $scores[$id]=@([double]::Parse($parts[1],$culture),[double]::Parse($parts[2],$culture))
                }
                if (-not $n) { throw 'Empty EPSS score file.' }
            } finally { $lines.Dispose() }
        }
    }
    [pscustomobject]@{Metadata=[pscustomobject]$ref;Kev=$kev;Scores=$scores}
}
