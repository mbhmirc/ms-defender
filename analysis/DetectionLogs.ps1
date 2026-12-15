# Marker and hash evidence is contextual. No detection ID is present in
# these lines, so these rows must stay outside the native response count.
function New-DetectionLogBuffer {
    [pscustomobject]@{
        Rows=[Collections.Generic.List[object]]::new()
        Groups=@{};Markers=0;Limit=2000;Omitted=0
        Recent=[Collections.Generic.List[string]]::new()
    }
}

function Add-DetectionLogMarker($Buffer,$File,[string]$Kind,[string]$Text,[int]$Line) {
    if ($Text -cnotmatch '^(?<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|[-+]\d\d:\d\d)?)\s+(?<stage>DETECTION(?:EVENT|_CLEANEVENT|_ADD(?:#\d{1,6})?)?)\s+(?<body>.+)$') {return}
    $time=$Matches['time']
    $marker=($Matches['stage'] -split '#')[0].ToUpperInvariant()
    $content=$Matches['body']
    # Validate the calendar date without converting or inferring the source time zone.
    $parsed=[datetime]::MinValue
    if (-not [datetime]::TryParse($time,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$parsed)) {return}
    $Buffer.Markers++
    if ($Buffer.Rows.Count -ge $Buffer.Limit -or $Text.Length -gt 32768) { $Buffer.Omitted++;return }
    $clock=if ($time.EndsWith('Z')) {'UTC'} elseif ($time -match '[-+]\d\d:\d\d$') {'Offset'} else {'No zone'}
    $testLabel=$null
    if ($content -match '^(?:[a-z0-9._-]{1,48}\s+){0,5}[a-z0-9._-]{1,32}:[a-z0-9._-]{1,32}/EICAR(?:[._!:/-][a-z0-9.!:_/-]{1,60})?(?:\s|$)') { $testLabel='EICAR' }
    $count=[regex]::Matches($content,'(?i)\bSHA256\s*:').Count
    $digest=$null
    $testDigest=$null
    $result=if (-not $count) { 'Absent' }
        elseif ($count -gt 1) { 'Ambiguous' }
        elseif ($content -notmatch '\sSHA1:\s*[a-f0-9]{40}\s+MD5:\s*[a-f0-9]{32}\s+SHA256:\s*([a-f0-9]{64});?\s*$') { 'Incomplete' }
        else {
            $digest=$Matches[1].ToUpperInvariant()
            # Same reference bytes as the independent optional EICAR check.
            $testDigest=$digest -eq '275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F'
            if ($testDigest) { 'EICAR digest' }
            elseif ($testLabel) { 'Label mismatch' }
            else { 'Recorded digest' }
        }
    if ($Kind -eq 'MPDetection') { $Buffer.Recent.Add("$time $marker") }
    $row=[pscustomobject]@{
        SourceFile=$File.SourceMember;SourceHash=$File.MemberHash;Line=$Line;LogType=$Kind
        Timestamp=$time;Clock=$clock;Marker=$marker;TestLabel=$testLabel
        DigestStatus=$result;Sha256=$digest;TestDigest=$testDigest
    }
    $Buffer.Rows.Add($row)
    if (-not $digest) {return}
    if (-not $Buffer.Groups.ContainsKey($digest)) {
        $Buffer.Groups[$digest]=[pscustomobject]@{
            Sha256=$digest;TestDigest=$testDigest;MPLog=0;MPDetection=0;Records=0
            Members=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            Mismatches=0
        }
    }
    $group=$Buffer.Groups[$digest]
    if ($result -eq 'Label mismatch') { $group.Mismatches++ }
    $group.$Kind++
    $group.Records++
    [void]$group.Members.Add($File.SourceMember)
}

function Complete-DetectionLogs($Buffer) {
    $items=@(foreach ($entry in ($Buffer.Groups.Values|Sort-Object Sha256)) {
        [pscustomobject]@{
            Sha256=$entry.Sha256;TestDigest=$entry.TestDigest;Sources=$entry.Members.Count
            Records=$entry.Records;MPLog=$entry.MPLog;MPDetection=$entry.MPDetection;Mismatches=$entry.Mismatches
        }
    })
    [pscustomobject]@{
        Markers=$Buffer.Markers;Omitted=$Buffer.Omitted;Limit=$Buffer.Limit
        Rows=$Buffer.Rows.ToArray();Digests=$items
    }
}
