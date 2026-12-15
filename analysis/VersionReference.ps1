# A reference is the text of one published release list, never a request to
# update a component. Only the explicit download command can use the network.
function Request-DefenderVersionPage {
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $handler=[Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect=$false
    $handler.UseCookies=$false
    $handler.UseDefaultCredentials=$false
    $client=[Net.Http.HttpClient]::new($handler)
    try {
        $client.MaxResponseContentBufferSize=2097152
        $client.Timeout=[timespan]::FromSeconds(25)
        $response=$client.GetAsync('https://www.microsoft.com/en-us/wdsi/defenderupdates').GetAwaiter().GetResult()
        try {
            if ([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -ine 'text/html') {
                throw 'Expected an HTML release page from Microsoft.'
            }
            return ,$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        } finally { $response.Dispose() }
    } finally { $client.Dispose() }
}

function Test-ReleaseTime($Value) {
    if ($Value -isnot [string] -or $Value.Length -gt 22) { return $false }
    # The source supplies a wall clock with no UTC offset. Preserve that fact.
    $date=[datetime]::MinValue
    $format='M/d/yyyy h:mm:ss tt'
    $culture=[Globalization.CultureInfo]::InvariantCulture
    return [datetime]::TryParseExact($Value,$format,$culture,[Globalization.DateTimeStyles]::None,[ref]$date) -and
        $date.Year -ge 2000 -and $date.ToString($format,$culture).Equals($Value,[StringComparison]::Ordinal)
}

function Assert-DefenderVersionReference($Reference) {
    $errorText='Invalid Defender version reference.'
    $names=@('Schema','Origin','ReadUnixMs','Bytes','Sha256','Released','Platform','Engine','Intelligence')
    if ($Reference -is [Collections.IDictionary]) { $keys=@($Reference.get_Keys()) }
    elseif ($Reference -is [Management.Automation.PSCustomObject]) { $keys=@($Reference.PSObject.Properties.Name) }
    else { throw $errorText }
    if ($keys.Count -ne $names.Count) { throw $errorText }
    foreach ($key in $keys) {
        if ($key -isnot [string] -or [array]::IndexOf($names,$key) -lt 0) { throw $errorText }
    }
    $origin=Get-ConfigurationSection $Reference Origin
    $sha=Get-ConfigurationSection $Reference Sha256
    if ($origin -isnot [string] -or [array]::IndexOf(@('Saved HTML','Microsoft HTTPS'),$origin) -lt 0 -or
        $sha -isnot [string] -or $sha -cnotmatch '\A[0-9A-F]{64}\z' -or
        -not (Test-MeasurementInteger (Get-ConfigurationSection $Reference Schema) 1 1) -or
        -not (Test-MeasurementInteger (Get-ConfigurationSection $Reference ReadUnixMs) 1 253402300799999) -or
        -not (Test-MeasurementInteger (Get-ConfigurationSection $Reference Bytes) 1 2097152) -or
        -not (Test-ReleaseTime (Get-ConfigurationSection $Reference Released))) { throw $errorText }
    foreach ($component in 'Platform','Engine','Intelligence') {
        if (-not (Get-DefenderVersionString (Get-ConfigurationSection $Reference $component))) { throw $errorText }
    }
}

function Get-DefenderReleaseMarkup([string]$Html) {
    # Tokenise tags before looking for release text. A list in an attribute,
    # comment, template or script is not a candidate. Reject unsupported
    # markup rather than recovering from broken quotes or unterminated blocks.
    $flags=[Text.RegularExpressions.RegexOptions]'IgnoreCase,Singleline,CultureInvariant'
    $timeout=[timespan]::FromSeconds(1)
    $bad='Malformed or unsupported release page markup.'
    $tag=[regex]::new('\G<(/?)([a-z][a-z0-9:_.-]*)(?:\s+(?>[^<>"'']+|"[^"]*"|''[^'']*'')*)?/?>',$flags,$timeout)
    $result=[Text.StringBuilder]::new()
    $pos=0
    $tokens=0
    $templates=0
    while ($pos -lt $Html.Length) {
        $at=$Html.IndexOf([char]60,$pos)
        if ($at -lt 0) { $at=$Html.Length }
        if ($at -gt $pos -and $templates -eq 0) { [void]$result.Append($Html,$pos,($at-$pos)) }
        if ($at -ge $Html.Length) { break }
        if (++$tokens -gt 20000) { throw $bad }
        if ($Html.Length-$at -ge 4 -and $Html.Substring($at,4) -ceq '<!--') {
            $end=$Html.IndexOf('-->',$at+4,[StringComparison]::Ordinal)
            if ($end -lt 0) { throw $bad }
            $pos=$end+3
            continue
        }
        if ($Html.Length-$at -ge 9 -and $Html.Substring($at,9) -ieq '<!DOCTYPE') {
            $end=$Html.IndexOf([char]62,$at+9)
            if ($end -lt 0 -or $Html.Substring($at,$end-$at+1) -notmatch '\A<!DOCTYPE\s+html\s*>\z') { throw $bad }
            $pos=$end+1
            continue
        }
        $token=$tag.Match($Html,$at)
        if (-not $token.Success) { throw $bad }
        $pos=$at+$token.Length
        $name=$token.Groups[2].Value.ToLowerInvariant()
        $closing=$token.Groups[1].Value
        if ($name -eq 'template') {
            if ($closing) { $templates-- } else { $templates++ }
            if ($templates -lt 0) { throw $bad }
            continue
        }
        if ($name -in 'script','style','title','textarea','xmp','iframe','noscript','noembed','noframes') {
            if ($closing) { throw $bad }
            $terminator=[regex]::new('</'+$name+'\s*>',$flags,$timeout)
            $end=$terminator.Match($Html,$pos)
            if (-not $end.Success) { throw $bad }
            $pos=$end.Index+$end.Length
            continue
        }
        if ($name -in 'plaintext','select') { throw $bad }
        if ($templates -eq 0) { [void]$result.Append('<'+$closing+$name+'>') }
    }
    if ($templates -ne 0) { throw $bad }
    $result.ToString()
}

function Read-DefenderVersionPage([byte[]]$Bytes,[string]$Origin) {
    if (-not $Bytes.Length -or $Bytes.Length -gt 2097152) { throw 'Expected 1 byte to 2 MiB of UTF-8 release HTML.' }
    $html=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
    $flags=[Text.RegularExpressions.RegexOptions]'IgnoreCase,Singleline,CultureInvariant'
    $timeout=[timespan]::FromSeconds(1)
    $html=Get-DefenderReleaseMarkup $html
    $bad='Expected a single complete Microsoft Defender release list.'
    # Count release labels even in a second list using different attributes,
    # inline formatting or encoded whitespace. Accept only the expected layout.
    $text=[Net.WebUtility]::HtmlDecode([regex]::Replace($html,'<(?!li>)[^>]+>','',$flags,$timeout))
    $marker='<li>\s*(?:Version|Engine\s+Version|Platform\s+Version|Released)\s*:'
    if ([regex]::Matches($text,$marker,$flags,$timeout).Count -ne 4) { throw $bad }
    $pattern='<ul>\s*'
    foreach ($label in 'Version','Engine Version','Platform Version','Released') {
        $pattern+='<li>\s*'+$label+'\s*:\s*<span>\s*([^<>]{1,64}?)\s*</span>\s*</li>\s*'
    }
    $pattern+='(?:<li>\s*Documentation\s*:\s*<a>[^<]{0,256}</a>\s*</li>\s*)?</ul>'
    $found=[regex]::Match($html,$pattern,$flags,$timeout)
    if (-not $found.Success) { throw $bad }
    $hash=[Security.Cryptography.SHA256]::Create()
    try { $sha=[BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','') }
    finally { $hash.Dispose() }
    $reference=[pscustomobject][ordered]@{
        Schema=1;Origin=$Origin;ReadUnixMs=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds();Bytes=$Bytes.Length
        Sha256=$sha;Released=$found.Groups[4].Value;Platform=$found.Groups[3].Value
        Engine=$found.Groups[2].Value;Intelligence=$found.Groups[1].Value
    }
    Assert-DefenderVersionReference $reference
    $reference
}

function Get-MsDefenderVersionReference {
    <#
    .SYNOPSIS
        Read a saved English Microsoft Defender security intelligence updates page.
    .DESCRIPTION
        Extract the three version numbers and release time, with the read time
        and digest of the page. A saved page has no verified provenance.
    .PARAMETER FromMicrosoft
        Make one anonymous HTTPS GET to the fixed Microsoft release page.
        No redirects, cookies, credentials, device measurements or reports.
    .EXAMPLE
        Get-MsDefenderVersionReference -Path .\defenderupdates.html
    #>
    [CmdletBinding(DefaultParameterSetName='Saved')]
    param(
        [Parameter(Mandatory,ParameterSetName='Saved')][string]$Path,
        [Parameter(Mandatory,ParameterSetName='Online')][switch]$FromMicrosoft
    )
    if ($PSCmdlet.ParameterSetName -eq 'Online') {
        if (-not $FromMicrosoft) { throw 'Specify -FromMicrosoft to request the public page.' }
        return Read-DefenderVersionPage (Request-DefenderVersionPage) 'Microsoft HTTPS'
    }
    $file=Resolve-LocalEvidencePath -Path $Path -InputFile
    $inputFile=[IO.BinaryReader]::new([IO.File]::OpenRead($file))
    try { $bytes=$inputFile.ReadBytes(2097153) }
    finally { $inputFile.Dispose() }
    Read-DefenderVersionPage $bytes 'Saved HTML'
}

function Add-DefenderVersionReference($Report,$Reference) {
    Assert-DefenderVersionReference $Reference
    $Report | Add-Member NoteProperty VersionReference $Reference -Force
}

function Get-DefenderVersionRelation($Versions,$Reference) {
    Assert-DefenderVersionReference $Reference
    $names=@('Platform','Engine','Intelligence')
    for ($i=0;$i -lt 3;$i++) {
        $component=$names[$i]
        $source=if ($Versions.Rows.Count) { $Versions.Rows[$i] }
        $published=$Reference.$component
        $observation=if ($source) { $source.State } else { 'Unrecorded' }
        $reading='Unavailable'
        $value=$null
        if ($observation -eq 'Snapshot') { $reading='Snapshot';$value=$source.Start }
        elseif ($observation -in 'Stable','Changed','Missing' -and $source.End -and $Versions.Clock -eq 'Covered') {
            $reading='End'
            $value=$source.End
        }
        $relation='Unknown'
        if ($value) {
            $cmp=([version]$value).CompareTo([version]$published)
            $relation=if ($cmp -lt 0) { 'Older' } elseif ($cmp -gt 0) { 'Newer' } else { 'Same' }
        }
        [pscustomobject][ordered]@{
            Component=$component;Observed=$value;Published=$published;Relation=$relation
            Reading=$reading;Observation=$observation;Released=$Reference.Released;Origin=$Reference.Origin
            ReadUnixMs=$Reference.ReadUnixMs;Bytes=$Reference.Bytes;Sha256=$Reference.Sha256
        }
    }
}

function Compare-MsDefenderVersion {
    <#
    .SYNOPSIS
        Compare a saved report to a supplied or embedded release reference.
    .DESCRIPTION
        Compare the last verified end reading or a single snapshot, component
        by component. A difference does not establish a required update.
        All data stays local. This command never contacts a web service.
    .EXAMPLE
        $ref=Get-MsDefenderVersionReference -Path .\defenderupdates.html
        Compare-MsDefenderVersion -ReportPath .\report.json -VersionReference $ref
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ReportPath,[ValidateNotNull()]$VersionReference)
    $report=Read-DefenderReport (Resolve-LocalEvidencePath -Path $ReportPath -InputFile)
    if (-not $PSBoundParameters.ContainsKey('VersionReference')) {
        $VersionReference=Get-ConfigurationSection $report VersionReference
        if ($null -eq $VersionReference) { throw 'Supply a version reference or use a report that includes one.' }
    }
    Get-DefenderVersionRelation (Get-DefenderVersionEvidence $report) $VersionReference
}
