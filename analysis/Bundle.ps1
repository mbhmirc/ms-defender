. (Join-Path $PSScriptRoot 'ArchiveInspection.ps1')
# Local support bundles are untrusted. Only stage recognised evidence in a fresh
# directory. Do not follow links, run embedded HTML or load a supplied stylesheet.
function Test-BundleName([string]$Name) {
    if (-not $Name -or $Name.Length -gt 1024 -or $Name -match '^[\\/]|[:*?"<>|\x00-\x1f]') { return $false }
    foreach ($part in ($Name.TrimEnd('/','\') -split '[\\/]')) {
        if (-not $part -or $part.Length -gt 180 -or $part -match '[. ]$|^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$') { return $false }
    }
    return $true
}


function Expand-DefenderCab {
    # Validate the cabinet member table before handing a single local cabinet
    # to the Windows decompressor. No spanned cabinets or external references.
    # Member table faults are InvalidDataException so callers can tell an
    # invalid cabinet from a failed extraction.
    param([string]$Path,[string]$Destination,[long]$Budget,[long]$FileLimit)
    $source=[IO.File]::Open($Path,'Open','Read','Read')
    $reader=[IO.BinaryReader]::new($source)
    $members=[Collections.Generic.Dictionary[string,long]]::new([StringComparer]::OrdinalIgnoreCase)
    try {
        if ($source.Length -lt 36 -or $reader.ReadUInt32() -ne 0x4643534D) { throw [IO.InvalidDataException]'Invalid cabinet header.' }
        $source.Position=8
        if ($reader.ReadUInt32() -gt $source.Length) { throw [IO.InvalidDataException]'Truncated cabinet.' }
        $source.Position=16
        $pos=$reader.ReadUInt32()
        $source.Position=26
        $folders=$reader.ReadUInt16()
        $count=$reader.ReadUInt16()
        if (($reader.ReadUInt16() -band 3) -or $pos -lt 36 -or $pos -ge $source.Length -or $count -gt 4096 -or -not $count) {
            throw [IO.InvalidDataException]'Invalid or multi-part cabinet.'
        }
        $source.Position=$pos
        $total=0L
        for ($i=0;$i -lt $count;$i++) {
            $length=[long]$reader.ReadUInt32()
            $total+=$length
            if ($total -gt $Budget -or $length -gt $FileLimit) { throw [IO.InvalidDataException]'Cabinet exceeds extraction budget.' }
            [void]$reader.ReadUInt32()
            if ($reader.ReadUInt16() -ge $folders) { throw [IO.InvalidDataException]'Invalid or multi-part cabinet member.' }
            $source.Position+=6
            $leaf=''
            while (($byte=$reader.ReadByte()) -ne 0) {
                if ($leaf.Length -ge 240 -or $byte -gt 127) { throw [IO.InvalidDataException]'Unsupported cabinet member name.' }
                $leaf+=[char]$byte
            }
            $key=$leaf.Replace('\','/')
            if (-not (Test-BundleName $leaf) -or $members.ContainsKey($key)) { throw [IO.InvalidDataException]'Unsafe or duplicate cabinet member.' }
            $members.Add($key,$length)
        }
        if ($env:OS -ne 'Windows_NT') { throw 'Native cabinet extraction requires Windows.' }
        $expand=Join-Path ([Environment]::SystemDirectory) 'expand.exe'
        [void][IO.Directory]::CreateDirectory($Destination)
        if ($count -eq 1 -and $key -notmatch '/') {
            # For a single compressed member expand.exe can derive the output
            # name from the archive itself. Supply the verified leaf explicitly.
            $single=Join-Path $Destination $key
            & $expand $Path $single *> $null
        } else {
            & $expand $Path '-F:*' $Destination *> $null
        }
        if ($LASTEXITCODE) { throw 'Windows could not expand the cabinet.' }
        $out=@(Read-BundleDirectory $Destination)
        if ($out.Count -ne $count) { throw 'Incomplete cabinet expansion.' }
        # Compare against the expanded form. TEMP is often an 8.3 short path.
        $root=(Get-Item -LiteralPath $Destination -Force).FullName.TrimEnd('\','/')
        foreach ($f in $out) {
            $key=$f.FullName.Substring($root.Length+1).Replace('\','/')
            if (-not $members.ContainsKey($key) -or $members[$key] -ne $f.Length) { throw 'Unexpected cabinet output.' }
        }
    } finally { $reader.Dispose();$source.Dispose() }
}

function Invoke-DefenderCabExtraction {
    # expand.exe exits 0 for an empty or non-cabinet file and copies it
    # unchanged, so an exit code alone never proves extraction.
    param([string]$Path,[string]$Destination,[long]$Budget=4GB,[long]$FileLimit=2GB)
    $result=[pscustomobject]@{Status='Extracted';Error=$null}
    try { Expand-DefenderCab $Path $Destination $Budget $FileLimit }
    catch [IO.InvalidDataException],[IO.EndOfStreamException] { $result.Status='InvalidCabinet';$result.Error=$_.Exception.Message }
    catch { $result.Status='ExtractFailed';$result.Error=$_.Exception.Message }
    $result
}

function Copy-BundleStream($Stream,[string]$Path,[long]$Length) {
    $file=[IO.File]::Open($Path,'CreateNew','Write','None')
    try {
        $buf=[byte[]]::new(65536)
        while (($n=$Stream.Read($buf,0,$buf.Length)) -gt 0) {
            if ($file.Length+$n -gt $Length) { throw 'Member exceeded its declared size.' }
            $file.Write($buf,0,$n)
        }
        if ($file.Length -ne $Length) { throw 'Incomplete member.' }
    } finally { $file.Dispose() }
}

function Import-MsDefenderSupportBundle {
    <#
    .SYNOPSIS
        Read a Defender support CAB, Client Analyzer result ZIP, EVTX, MPOperationalEvents, MPRegistry, service, MpSigStub or MpCmdRun log or extracted directory.
        Produce a standalone local evidence report. No collection or elevation required.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$SourceHost,
        [string]$RecordingMember,
        [ValidateRange(1,1000)][int]$TopN=25,
        [ValidateRange(0,100000)][int]$ScanLimit=0,
        [ValidateRange(1,512)][int]$MaxFileMB=64,
        [ValidateRange(1,2048)][int]$MaxTotalMB=512,
        [switch]$DeepArchive,
        [switch]$IncludeOperationalLog,
        [switch]$IncludeRegistryIndex,
        [switch]$IncludeServiceLogs,
        [switch]$IncludeLogContext
    )
    $ErrorActionPreference='Stop'
    if (-not $ScanLimit) { $ScanLimit=$TopN }
    if ($ScanLimit -lt $TopN) { throw 'ScanLimit must be at least TopN.' }
    if ($PSBoundParameters.ContainsKey('RecordingMember') -and
        (-not (Test-BundleName $RecordingMember) -or [IO.Path]::GetExtension($RecordingMember) -ne '.etl')) {
        throw 'Specify one exact relative recording member ending in .etl.'
    }
    $source=Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Links are not accepted in support bundles.' }
    $folder=Join-Path ([IO.Path]::GetTempPath()) ('DefenderReview_'+[guid]::NewGuid().ToString('N'))
    $owned=New-Item -ItemType Directory -Path $folder -ErrorAction Stop
    $budget=$MaxTotalMB*1MB
    $limit=$MaxFileMB*1MB
    $state=@{Bytes=0L;Count=0;Cab=$null;Wfp=$null;Entries=0}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $inventory=[Collections.Generic.List[object]]::new()
    $staging=Join-Path $folder 'evidence'
    $kind='Directory'
    $digest=$null
    function Read-ZipEntries([string]$Archive,[string]$Prefix) {
        Add-Type -AssemblyName System.IO.Compression
        $stream=[IO.File]::OpenRead($Archive)
        $zip=$null
        try {
            $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
            if ($zip.Entries.Count -gt 4096-$state.Entries) { throw 'Too many entries in ZIP.' }
            foreach ($member in $zip.Entries) {
                if (-not (Test-BundleName $member.FullName)) { throw 'Unsafe ZIP member.' }
                Stage-Entry $member ($Prefix+$member.FullName) $true ($Prefix -ne '')
            }
        } finally { if ($zip) { $zip.Dispose() }; $stream.Dispose() }
    }
    function Stage-Entry($Entry,[string]$Name,[bool]$Zip,[bool]$Nested=$false) {
        if (++$state.Entries -gt 4096) { throw 'Too many entries in bundle.' }
        $name=$Name.Replace('\','/')
        if (-not (Test-BundleName $name) -or -not $seen.Add($name)) { throw 'Unsafe or duplicate bundle member.' }
        if ($Zip -and ((($Entry.ExternalAttributes -shr 16) -band 0xf000) -eq 0xa000 -or ($Entry.ExternalAttributes -band 1024))) {
            throw 'Links are not accepted in support bundles.'
        }
        if ($Zip -and $name.EndsWith('/')) { return }
        if (++$state.Count -gt 4096) { throw 'Too many files in bundle.' }
        $leaf=($name -split '/')[-1]
        $parser=Get-BundleParser $leaf
        # Do not let a secondary diagnostic archive impersonate the host's
        # effective settings, onboarding or Analyzer findings.
        if ($Nested) {
            if ($parser -in 'Embedded CAB','Network CAB','Nested ZIP') { $parser='Inventory only' }
            elseif ($parser -in 'Defender state','Defender log','Client Analyzer','Device registration','Onboarding','Diagnostics') {
                $parser=switch -Regex ($leaf) {
                    '\.json$' { 'Structured JSON' }
                    '\.xml$' { 'Structured XML' }
                    default { 'Text signals' }
                }
            }
        }
        $row=[pscustomobject]@{File=$name;Bytes=$Entry.Length;Scenario=Get-AnalyzerScenario $name
            Sha256=$null;Nested=$Nested;ModifiedUtc=if ($Zip) { $Entry.LastWriteTime.UtcDateTime.ToString('o') } else { $Entry.LastWriteTimeUtc.ToString('o') }
            Parser=$parser;Status='Inventory only';Signals=$null;Location=$null}
        $inventory.Add($row)
        if ($parser -eq 'Inventory only') { return }
        if ($Entry.Length -gt $limit -and $parser -in 'File metadata','Network capture','Binary metadata','Trace index','Counter log','Event log','Network CAB','Nested ZIP') {
            $row.Status='Over limit'
            return
        }
        $state.Bytes+=$Entry.Length
        if ($Entry.Length -gt $limit -or $state.Bytes -gt $budget) { throw 'Bundle exceeds extraction budget.' }
        if (-not $Entry.Length) { $row.Status='Empty';return }
        $area=if ($parser -in 'Defender state','Defender log') { $staging } else { Join-Path $folder 'additional' }
        $parent=Join-Path $area ([string]$state.Count)
        [void][IO.Directory]::CreateDirectory($parent)
        $target=Join-Path $parent $leaf
        $inputStream=if ($Zip) { $Entry.Open() } else { $Entry.OpenRead() }
        try { Copy-BundleStream $inputStream $target $Entry.Length } finally { $inputStream.Dispose() }
        if ($Zip) { [IO.File]::SetLastWriteTimeUtc($target,$Entry.LastWriteTime.UtcDateTime) }
        else { [IO.File]::SetLastWriteTimeUtc($target,$Entry.LastWriteTimeUtc) }
        $row.Location=$target
        $row.Sha256=(Get-FileHash -LiteralPath $target -Algorithm SHA256 -ErrorAction Stop).Hash
        $row.Status='Selected'
        if ($parser -eq 'Embedded CAB') {
            if ($state.Cab) { throw 'Separate multiple support cabinets before analysing them.' }
            $state.Cab=$row
        } elseif ($parser -eq 'Network CAB') {
            if ($state.Wfp) { throw 'Multiple network cabinets in one bundle.' }
            $state.Wfp=$row
        } elseif ($parser -eq 'Nested ZIP') {
            Read-ZipEntries $target ($name+'/')
            $row.Status='Expanded'
        }
    }
    try {
        [void][IO.Directory]::CreateDirectory($staging)
        $base=$source.FullName
        if (-not $source.PSIsContainer) {
            $log=$source.Name -match '^(?:MpSigStub|MpCmdRun(?:-[\w-]+)?|MP(?:Log|Detection|ScanSkip|DeviceControl)(?:-.+)?)\.log(?:\.bak)?$'
            if ($source.Name -match '^MP(?:Registry|OperationalEvents)\.txt(?:\.bak)?$') { $log=$true }
            if (-not $log -and $source.Extension -notin '.zip','.cab','.evtx') { throw 'Expected a ZIP, CAB, EVTX, supported Defender log or directory.' }
            if ($source.Length -gt 2GB) { throw 'Support archive exceeds 2 GiB.' }
            $digest=(Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
            if ($log -or $source.Extension -eq '.evtx') {
                $kind=if ($log) {'Log'} else {'EVTX'}
                Stage-Entry $source $source.Name $false
                if ($inventory[0].Sha256 -and $inventory[0].Sha256 -ne $digest) { throw 'Source log changed while reading.' }
            } elseif ($source.Extension -eq '.cab') {
                $kind='CAB'
                $base=Join-Path $folder 'cab'
                Expand-DefenderCab $source.FullName $base $budget $limit
            } else {
                $kind='ZIP'
                Read-ZipEntries $base ''
            }
        }
        if ($kind -notin 'ZIP','EVTX','Log') {
            foreach ($item in (Read-BundleDirectory $base)) {
                Stage-Entry $item ($item.FullName.Substring($base.Length).TrimStart('\','/')) $false
            }
        }
        if ($state.Cab) {
            if ($env:OS -eq 'Windows_NT') {
                $base=Join-Path $folder 'embedded'
                Expand-DefenderCab $state.Cab.Location $base ($budget-$state.Bytes) $limit
                $state.Cab.Status='Expanded'
                foreach ($item in (Read-BundleDirectory $base)) {
                    Stage-Entry $item ('Cabinet/'+$item.FullName.Substring($base.Length+1)) $false
                }
            } else { $state.Cab.Status='Requires Windows' }
        }
        if ($state.Wfp) {
            if ($env:OS -eq 'Windows_NT') {
                $base=Join-Path $folder 'network'
                Expand-DefenderCab $state.Wfp.Location $base ($budget-$state.Bytes) $limit
                $state.Wfp.Status='Expanded'
                foreach ($item in (Read-BundleDirectory $base)) {
                    Stage-Entry $item ($state.Wfp.File+'/'+$item.FullName.Substring($base.Length+1)) $false $true
                }
            } else { $state.Wfp.Status='Requires Windows' }
        }
        if (-not $inventory.Count) { throw 'The support bundle is empty.' }
        # Never pass an archive-provided path to a cmdlet. Only a staged ETL
        # named explicitly by the reviewer can be opened as a recording.
        $trace=$null
        if ($RecordingMember) {
            $memberName=$RecordingMember.Replace('\','/')
            $selected=@($inventory | Where-Object {
                $_.File -eq $memberName -and $_.Parser -eq 'Trace index' -and $_.Status -eq 'Selected' -and -not $_.Nested
            })
            if ($selected.Count -ne 1) { throw 'No readable, top-level recording member matched the exact name within the size limits.' }
            $entry=$selected[0]
            $file=Get-Item -LiteralPath $entry.Location -ErrorAction Stop
            $trace=Read-DefenderRecording $file $SourceHost 0 $TopN $ScanLimit 0 3
            if ($trace.SourceInfo.Sha256 -ne $entry.Sha256) {throw 'The recording member changed during analysis.'}
            $trace.SourceInfo | Add-Member NoteProperty Member $entry.File
            $entry.Status='Replayed'
            $entry.Signals="Ranked rows $($trace.PerformanceImpactTable.Count), scan rows $($trace.ScanProfile.SourceRows)"
        }
        Set-DefenderSnapshotStatus $inventory.ToArray()
        $issues=@()
        $details=Get-SupportBundleDetails $inventory
        if ($DeepArchive) {
            $details | Add-Member NoteProperty Inspection (Get-ArchiveInspection $inventory)
        }
        $cab=Get-DefenderCabIntelligenceFromExtractedDirectory -ExtractedDirectory $staging -EvidenceInventory $inventory.ToArray() -IncludeLogContext:$IncludeLogContext -WarningVariable issues -WarningAction SilentlyContinue
        $operational=$null
        if ($DeepArchive -or $IncludeOperationalLog -or $kind -eq 'Log') {
            $operational=Get-DefenderOperationalIndex $inventory
            if ($operational) { $details | Add-Member NoteProperty OperationalLog $operational }
        }
        $registry=$null
        if ($DeepArchive -or $IncludeRegistryIndex -or $kind -eq 'Log') {
            $registry=Get-DefenderRegistryIndex $inventory $cab $details
            if ($registry) { $details | Add-Member NoteProperty Registry $registry }
        }
        $service=$null
        if ($DeepArchive -or $IncludeServiceLogs -or $kind -eq 'Log') {
            $service=Get-DefenderServiceIndex $inventory
            if ($service) { $details | Add-Member NoteProperty ServiceLogs $service }
        }
        $history=Get-Prop $cab CommandHistory
        if ($history) {
            $byFile=@{}
            foreach ($s in $history.Sources) { $byFile[$s.File]=$s }
            foreach ($member in $details.Files) {
                $s=$byFile[$member.File]
                if ($s) {
                    $member.Signals="Lines $($s.Lines), commands $($s.Attempts), warning or error lines $($s.WarningLines), reader $($s.Status)"
                }
            }
        }
        $details | Add-Member NoteProperty ParseWarnings (@($issues).Count)
        $report=[pscustomobject]@{
            ReportMetadata=[pscustomobject]@{Kind='Support'; SchemaVersion=3; ComputerName=$SourceHost
                GeneratedAt=[datetime]::UtcNow.ToString('u'); BundleType=$kind; SourceSha256=$digest}
            PerformanceImpactTable=@()
            CABIntelligence=$cab; SupportBundle=$details
        }
        if ($trace) {
            foreach ($key in 'PerformanceImpactTable','TopScanContexts','ExtensionHotspots','ScanProfile','ExclusionSuggestions','SourceInfo') {
                $report | Add-Member NoteProperty $key $trace.$key -Force
            }
            foreach ($key in 'TopN','MinDurationMs','RawDurationUnit','DuplicateStartWarnings') {
                $report.ReportMetadata | Add-Member NoteProperty $key $trace.ReportMetadata.$key
            }
        }
        Save-DefenderReport $report $OutputPath 'DefenderPerf_Support' -Compact:($null -ne $history -or $null -ne $service -or $null -ne $registry -or $null -ne $operational)
    } finally {
        if ($owned -and (Test-Path -LiteralPath $owned.FullName -PathType Container)) {
            Remove-Item -LiteralPath $owned.FullName -Recurse -Force -ErrorAction Stop
        }
    }
}
