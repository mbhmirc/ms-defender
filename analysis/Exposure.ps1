# Local import of existing Defender Vulnerability Management exports only.
function Read-DefenderExport {
    param([string]$Path)
    $source=Get-Item -LiteralPath $Path -ErrorAction Stop
    $ext=[IO.Path]::GetExtension(($source.Name -replace '\.gz$',''))
    if ($ext -notin '.json','.jsonl','.ndjson','.csv') { throw 'Expected JSON, JSONL, NDJSON or CSV, optionally gzip compressed.' }
    $stream=$source.OpenRead()
    $reader=$null
    try {
        if ($source.Extension -eq '.gz') { $stream=[IO.Compression.GZipStream]::new($stream,[IO.Compression.CompressionMode]::Decompress) }
        $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true)
        $buffer=[char[]]::new(32768)
        $body=[Text.StringBuilder]::new()
        while (($length=$reader.Read($buffer,0,$buffer.Length)) -gt 0) {
            if ($body.Length+$length -gt 64MB) { throw 'Split the export into files under 64 million characters.' }
            [void]$body.Append($buffer,0,$length)
        }
        $data=$body.ToString().Trim()
        if (-not $data) { return }
        if ($ext -eq '.csv') { ConvertFrom-Csv -InputObject $data -ErrorAction Stop; return }
        if ($ext -eq '.json') {
            # Defender file exports may contain one JSON object per line.
            try { $parsed=ConvertFrom-Json -InputObject $data -ErrorAction Stop }
            catch { if (-not ($data -match '\}\s*\n\s*\{')) { throw }; $parsed=$null }
            if ($parsed) {
                if ($parsed -isnot [array] -and $parsed.PSObject.Properties['value']) { $parsed.value } else { $parsed }
                return
            }
        }
        foreach ($line in ($data -split '\r?\n')) {
            if ($line.Trim()) { ConvertFrom-Json -InputObject $line -ErrorAction Stop }
        }
    } finally {
        if ($reader) { $reader.Dispose() }
        $stream.Dispose()
    }
}

function Import-MsDefenderExposure {
    <#
    .SYNOPSIS
        Make a portable remediation report from one snapshot of existing Defender exports.
        No network requests, asset probing, cloud deployment or API secrets.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Path,[Parameter(Mandatory)][string]$OutputPath)
    $ErrorActionPreference='Stop'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $duplicates=0
    $entries=@(foreach ($file in $Path) {
        foreach ($item in (Read-DefenderExport $file)) {
            $device=Get-Prop $item 'DeviceName'
            $id=Get-Prop $item 'DeviceId'
            if (-not $id) { $id=$device }
            if (-not $device) { $device=$id }
            $cve=Get-Prop $item 'CveId'
            if (-not $cve) { $cve=Get-Prop $item 'Cve' }
            if (-not $id -or -not $cve) { throw 'Expected DeviceName or DeviceId and CveId on every record.' }
            $vendor=Get-Prop $item 'SoftwareVendor'
            $name=Get-Prop $item 'SoftwareName'
            $version=Get-Prop $item 'SoftwareVersion'
            $key=ConvertTo-Json -InputObject @($id,$cve,$vendor,$name,$version) -Compress
            if (-not $seen.Add($key)) { $duplicates++; continue }
            $severity=Get-Prop $item 'VulnerabilitySeverityLevel'
            if (-not $severity) { $severity=Get-Prop $item 'Severity' }
            if ($severity -notin 'Critical','High','Medium','Low') { $severity='Unknown' }
            $score=Get-Prop $item 'CvssScore'
            $number=0.0
            $valid=[double]::TryParse([string]$score,[Globalization.NumberStyles]::Float,[cultureinfo]::InvariantCulture,[ref]$number)
            [pscustomobject]@{
                Device=$device; DeviceId=$id; CVE=$cve; Severity=$severity
                Vendor=$vendor; Software=$name; Version=$version; OS=Get-Prop $item 'OSPlatform'
                Score=if ($valid -and $number -ge 0 -and $number -le 10) { $number } else { $null }
                Update=Get-Prop $item 'RecommendedSecurityUpdate'
                FirstSeen=Get-Prop $item 'FirstSeenTimestamp'; LastSeen=Get-Prop $item 'LastSeenTimestamp'
            }
        }
    })
    if (-not $entries.Count) { throw 'No exposure records found.' }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{SchemaVersion=3;Kind='Exposure';ComputerName='Exposure snapshot';GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
        PerformanceImpactTable=@()
        Exposure=[pscustomobject]@{Records=$entries;Duplicates=$duplicates;Files=$Path.Count}
    }
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Exposure'
}
