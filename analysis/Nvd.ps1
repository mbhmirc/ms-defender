# NIST's digest covers the uncompressed JSON bytes, including any BOM.
# Retain a separate digest for the file as supplied (possibly compressed).
function Confirm-NvdMetadata {
    param([string]$FeedPath,$Inputs,$FeedSource)
    if ($FeedSource.Format -ne 'NVD CVE 2.0') { throw 'Only an NVD 2.0 feed supports META verification.' }
    $manifest=$FeedPath -replace '\.json(?:\.gz)?$','.meta'
    Read-ExposureSource $manifest 'NVD META' $Inputs {
        param($Reader)
        if ($Reader.BaseStream.Length -gt 8192) { throw 'Invalid NVD metadata length.' }
        $fields=@{}
        foreach ($line in ($Reader.ReadToEnd() -split '\r?\n')) {
            if (-not $line.Trim()) { continue }
            if ($line -notmatch '\A([a-zA-Z0-9]+):\s*(\S+)\s*\z' -or $fields.ContainsKey($Matches[1])) {
                throw 'Malformed NVD metadata.'
            }
            $fields[$Matches[1]]=$Matches[2]
        }
        if ($fields.sha256 -notmatch '\A[A-Fa-f0-9]{64}\z' -or $fields.sha256 -ne $FeedSource.DecodedSha256 -or
            $fields.size -notmatch '\A[0-9]{1,12}\z' -or [long]$fields.size -ne $FeedSource.DecodedBytes -or
            -not (Get-ExposureTimestamp $fields.lastModifiedDate)) { throw 'NVD metadata mismatch.' }
        if ($FeedPath -match '\.gz$' -and ($fields.gzSize -notmatch '\A[0-9]{1,12}\z' -or
            [long]$fields.gzSize -ne $Inputs[$FeedSource.SourceInput-1].Bytes)) { throw 'NVD compressed length mismatch.' }
        $FeedSource.VerifiedMetaInput=$Inputs.Count
    }
}

function Read-NvdReferences {
    param([string[]]$Paths,$Inputs,$Cves,$Records,[string]$Snapshot,[bool]$IncludeText,[bool]$VerifyMeta)
    if (-not ('DefenderEvidence.NvdIndex' -as [type])) {
        Add-Type -AssemblyName System.Runtime.Serialization -ErrorAction Stop
        $code=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ReferenceFeed.cs'))+
            [environment]::NewLine+[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'NvdReader.cs'))
        $compile=@{}
        if ($PSVersionTable.PSVersion.Major -lt 6) { $compile.ReferencedAssemblies=@('System','System.Core','System.Xml') }
        Add-Type -TypeDefinition $code -ErrorAction Stop @compile
    }
    if ($Paths.Count -gt 128) {throw 'Use at most 128 NVD files per report.'}
    $index=[DefenderEvidence.NvdIndex]::new($Cves,$Snapshot,$IncludeText)
    $quotas=[Xml.XmlDictionaryReaderQuotas]::new()
    $quotas.MaxDepth=60
    $quotas.MaxNameTableCharCount=1MB
    $quotas.MaxBytesPerRead=64KB
    $quotas.MaxStringContentLength=2MB
    foreach ($path in $Paths) {
        if ($path -notmatch '\.json(?:\.gz)?$' -or $path -match '^[\\/]{2}|::|^(?![a-z]:[\\/])[^\\/]+:') {
            throw 'Supply a local NVD .json or .json.gz file.'
        }
        $ordinal=$index.Summary.Files+1
        try {
            Read-ExposureSource $path 'NVD' $Inputs {
                param($Reader)
                $hash=[Security.Cryptography.SHA256]::Create()
                try {
                    $crypto=[Security.Cryptography.CryptoStream]::new($Reader.BaseStream,$hash,[Security.Cryptography.CryptoStreamMode]::Read)
                    try {
                        $bounded=[DefenderEvidence.FeedStream]::new($crypto,512MB)
                        try {
                            $xml=[Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader($bounded,$quotas)
                            try {
                                $index.Add($xml,$Inputs.Count)
                                $source=$index.Sources[$index.Sources.Count-1]
                                $source.DecodedBytes=$bounded.Position
                                $source.DecodedSha256=[BitConverter]::ToString($hash.Hash).Replace('-','')
                            } finally { $xml.Close() }
                        } finally { $bounded.Dispose() }
                    } finally { $crypto.Dispose() }
                } finally { $hash.Dispose() }
            }
            if ($VerifyMeta) {
                try { Confirm-NvdMetadata $path $Inputs $index.Sources[$index.Sources.Count-1] }
                catch { throw [IO.InvalidDataException]::new('NVD META verification failed.') }
            }
        } catch {
            # Reader errors can echo arbitrary input. Keep the error free of source contents.
            $reason=$_.Exception.GetBaseException()
            $explanation=if ($reason -is [IO.InvalidDataException] -and $reason.TargetSite -and
                $reason.TargetSite.DeclaringType.Namespace -eq 'DefenderEvidence') { $reason.Message } else { 'Check the file, compression, schema and limits.' }
            if ($reason -is [IO.InvalidDataException] -and $reason.Message -eq 'NVD META verification failed.') {
                $explanation='The matching .meta file is missing, malformed or disagrees with the decoded feed.'
            }
            throw "Could not read NVD input $ordinal. $explanation"
        }
    }
    # Keep one advisory per CVE. Retain the inventory's severity and score
    # alongside the reference values, even when they conflict.
    foreach ($record in $Records) {
        $device=$record.Identity+[char]31+$record.DeviceId
        $a=$index.Match($record.CVE,$device,$record.Score)
        $record.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('NvdScore',$a.Score))
        $record.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('NvdSeverity',$a.Severity))
        $record.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('NvdState',$a.State))
    }
    [pscustomobject]@{Summary=$index.Summary;Sources=$index.Sources.ToArray();Rows=$index.Results()}
}
