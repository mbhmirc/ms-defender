function Read-CacheMember($Member,[long]$Limit) {
    $stream=[IO.File]::OpenRead($Member.Location)
    try {
        if ($stream.Length -gt $Limit -or $stream.Length -ne $Member.Bytes -or
            (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $Member.Sha256) {
            throw 'Unexpected cache member size or content.'
        }
        $stream.Position=0
        $reader=[IO.StreamReader]::new($stream,(Get-DefenderTextEncoding $stream -Strict),$true)
        try { $text=$reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    if ($text.IndexOf([char]0) -ge 0) {throw 'Unexpected null character in cache text.'}
    return $text
}

# Some support files are indexes containing a sibling's leaf name. A link
# describes the exported cache. It never establishes effective policy.
function Get-CacheReferences([object[]]$Inventory) {
    $known='networkProtectionSettings','customSettings','customDncList','customSupportedUris','supportedConnections','supportedUris','topTraffic'
    $pointers=[Collections.Generic.List[object]]::new()
    $siblings=@{}
    $variants=@{}
    foreach ($entry in $Inventory) {
        if ($entry.Nested) {continue}
        $split=$entry.File.LastIndexOf('/')+1
        $leaf=$entry.File.Substring($split)
        if ($leaf -in $known) {
            $pointers.Add($entry)
        } elseif ($leaf -match '^([a-z]+)_' -and $Matches[1] -in $known) {
            $scope=$entry.File.Substring(0,$split)+$Matches[1]
            $variants[$scope]+=1
            if ($siblings.ContainsKey($entry.File)) { $siblings[$entry.File]=$null }
            else { $siblings[$entry.File]=$entry }
        }
    }
    $remaining=16MB
    foreach ($entry in $pointers) {
        $split=$entry.File.LastIndexOf('/')+1
        $family=$entry.File.Substring($split)
        $link=[pscustomobject]@{
            Family=$family;Reference=$entry.File;ReferenceHash=$entry.Sha256;Variants=[int]$variants[$entry.File]
            Target=$null;TargetHash=$null;Bytes=$null;Status='Invalid reference'
            GeoMappings=$null;SamplingBuckets=$null;ProcessBuckets=$null
            ProcessPatterns=$null;ForceServiceDetermination=$null
        }
        try {
            if (-not $entry.Location -or -not $entry.Sha256 -or $entry.Bytes -gt 1024) { $link;continue }
            $name=(Read-CacheMember $entry 1024).Trim()
            if (-not $name.StartsWith(($family+'_'),[StringComparison]::OrdinalIgnoreCase) -or
                $name -notmatch '\A[a-z]+_[a-z0-9._-]{1,190}\z' -or $name.Contains('..')) { $link;continue }
            # Resolve only via names enumerated during staging. No path read
            # from an index is ever handed to the filesystem.
            $key=$entry.File.Substring(0,$split)+$name
            if (-not $siblings.ContainsKey($key)) { $link.Status='Missing member'; $link;continue }
            $target=$siblings[$key]
            if (-not $target -or -not $target.Sha256 -or -not $target.Location -or
                $target.Parser -notin 'File metadata','Structured JSON') { $link.Status='Unavailable';$link;continue }
            $link.Target=$target.File
            $link.TargetHash=$target.Sha256
            $link.Bytes=$target.Bytes
            if ($family -notin 'networkProtectionSettings','customSettings') { $link.Status='Linked only';$link;continue }
            if ($target.Bytes -gt 1MB -or $target.Bytes -gt $remaining) { $link.Status='Over limit'; $link;continue }
            $remaining-=$target.Bytes
            $link.Status='Unreadable structure'
            $data=Read-CacheMember $target 1MB
            if (-not $data.TrimStart().StartsWith('{')) { $link;continue }
            $value=ConvertFrom-Json -InputObject $data -ErrorAction Stop
            if ($family -eq 'customSettings') {
                $patterns=$value.inScopeProcessPatterns
                if ($value.forceServiceDetermination -isnot [bool] -or $patterns -isnot [array] -or $patterns.Count -gt 4096) { $link;continue }
                foreach ($pattern in $patterns) {
                    if ($pattern -isnot [string]) { throw 'Unexpected cache entry.' }
                }
                $link.ProcessPatterns=$patterns.Count
                $link.ForceServiceDetermination=$value.forceServiceDetermination
            } else {
                foreach ($k in 'geoidMap','samplingBuckets','processSamplingBuckets') {
                    $list=$value.$k
                    if ($list -isnot [array] -or $list.Count -gt 4096) { throw 'Unexpected cache list.' }
                    foreach ($v in $list) {
                        if ($v.key -isnot [string]) {throw 'Expected a mapping key.'}
                        if ($k -eq 'geoidMap') {
                            if ($v.value -isnot [string]) {throw 'Expected a region mapping.'}
                        } elseif ($v.value -isnot [long] -and $v.value -isnot [int] -and
                            $v.value -isnot [double] -and $v.value -isnot [decimal]) { throw 'Expected a numeric bucket.' }
                    }
                }
                $link.GeoMappings=$value.geoidMap.Count
                $link.SamplingBuckets=$value.samplingBuckets.Count
                $link.ProcessBuckets=$value.processSamplingBuckets.Count
            }
            $link.Status='Structure read'
        } catch { $link.Status='Unreadable structure' }
        $link
    }
}
