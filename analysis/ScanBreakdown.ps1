. (Join-Path $PSScriptRoot 'ReaderSource.ps1')
function New-ScanBreakdownOptions {
    param([string]$Category,[string]$Path,[int]$Top,[int]$Inner,[int]$Scans,[int]$Depth,[int]$Threshold)
    $keys=@{Path=$Path;TopScans=$Top;Raw=$true;Overview=$true;MinDuration="$($Threshold)ms"}
    $columns=@{
        File='TopFiles'
        Process='TopProcesses'
        Path='TopPaths'
        Extension='TopExtensions'
    }
    $nested=@{File=@('Process');Path=@('File','Extension','Process');Extension=@('File','Process','Path');Process=@('File','Extension','Path')}
    $keys[$columns[$Category]]=$Top
    if ($Category -ne 'File'){ $keys.TopPathsDepth=$Depth }
    $keys["TopScansPer$Category"]=$Scans
    foreach($child in $nested[$Category]){
        $keys[($columns[$child]+'Per'+$Category)]=$Inner
        $keys[('TopScansPer'+$child+'Per'+$Category)]=$Scans
    }
    $keys
}

function Read-ScanBreakdownPart($Options) {
    if ($env:OS -ne 'Windows_NT' -or -not (Get-Command Get-MpPerformanceReport -ErrorAction SilentlyContinue)) {
        throw 'ETL processing requires the Windows Defender performance reader. Raw JSON can be read offline.'
    }
    Get-DefenderNativeReport $Options
}

function Initialize-ScanPlatformReader {
    param([switch]$Summary)
    if ($env:OS -ne 'Windows_NT' -or [IntPtr]::Size -ne 8) { throw 'Provider details require 64-bit Windows.' }
    $reader=@(Get-DefenderReaderFile PlatformReader)
    $parts=@(Get-DefenderReaderFile ReplayProjection)
    $native=-not (Test-DefenderReaderLoaded 'DefenderProvider.SavedReader' PlatformReader $reader)
    $project=$Summary -and !('DefenderEvidence.ScanBreakdown' -as [type]) -and !(Test-DefenderReaderLoaded 'DefenderReplay.ScanBreakdown' ReplayProjection $parts)
    if (!$native -and !$project) { return }
    # The first short replay should not have to build unrelated analyses.
    # Compile a distinct namespace from the same validation source so either
    # order of replay, full module use and dashboard reopening is supported.
    $source=@(
        if ($project) {
            '#define DEFENDER_REPLAY'
            foreach ($file in $parts) { [IO.File]::ReadAllText($file) }
        }
        if ($native) { [IO.File]::ReadAllText($reader[0]) }
        if ($project) { Get-DefenderReaderStamp ReplayProjection $parts }
        if ($native) { Get-DefenderReaderStamp PlatformReader $reader }
    ) -join [Environment]::NewLine
    $compile=@{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $compile.ReferencedAssemblies=@('System','System.Core') }
    Add-Type -TypeDefinition $source -ErrorAction Stop @compile
}

function Read-ScanPlatformParts($Stream,$Scope) {
    Initialize-ScanPlatformReader
    try {
        $result=[DefenderProvider.SavedReader]::Read($Stream,$Scope.TopN,$Scope.Nested,$Scope.ScansPerGroup,$Scope.PathDepth,$Scope.MinDurationMs)
    } catch { throw 'Platform replay failed. Check the installed platform, trace, signature trust, size and query limits.' }
    if ($result.Warnings -gt 0) { Write-Warning 'The platform reported duplicate starts. Review the counts in Source.' }
    $result
}

function Import-MsDefenderScanBreakdown {
    <#
    .SYNOPSIS
        Explore native file, process, extension and folder rankings and the scans behind each one.
    .DESCRIPTION
        Reads one saved local ETL with Get-MpPerformanceReport, or accepts the JSON
        serialization of one raw report on any platform. Keep the output private.
        ProviderDetails uses the active signed Windows platform directly and
        retains thread IDs, target fields and secondary operation timings.
        The same scan can appear in many lists. Do not sum across lists.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,100)][int]$TopN=10,
        [ValidateRange(1,25)][int]$Nested=5,
        [ValidateRange(1,25)][int]$ScansPerGroup=3,
        [ValidateRange(1,8)][int]$PathDepth=3,
        [ValidateRange(0,900000)][int]$MinDurationMs=0,
        [switch]$ProviderDetails
    )

    $ErrorActionPreference='Stop'
    $source=Resolve-LocalEvidencePath -Path $Path -InputFile
    $target=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $type=[IO.Path]::GetExtension($source)
    if ($type -notin '.etl','.json') { throw 'Expected an ETL or JSON file.' }
    $native=$type -eq '.etl'
    if (-not $native) {
        if ($ProviderDetails) {throw 'Provider details apply to ETL only.'}
        foreach ($name in 'TopN','Nested','ScansPerGroup','PathDepth','MinDurationMs') {
            if ($PSBoundParameters.ContainsKey($name)) {throw 'Ranking limits and duration filters apply to ETL only.'}
        }
    }
    Initialize-DefenderJsonReader
    $scope=[DefenderEvidence.BreakdownScope]::new()
    $scope.FileName=[IO.Path]::GetFileName($source)
    $stream=[IO.File]::Open($source,'Open','Read','Read')
    try {
        $scope.Bytes=$stream.Length
        if (-not $stream.Length -or $stream.Length -gt 2GB -or (-not $native -and $stream.Length -gt 32MB)) {
            throw 'Expected a nonempty native breakdown file up to 2 GiB for ETL or 32 MiB for JSON.'
        }
        $scope.Sha256=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        $stream.Position=0
        if ($native) {
            $scope.Format='ETL'
            $scope.TopN=$TopN
            $scope.Nested=$Nested
            $scope.ScansPerGroup=$ScansPerGroup
            $scope.PathDepth=$PathDepth
            $scope.MinDurationMs=$MinDurationMs
            if ($ProviderDetails) {
                $scope.Format='Platform'
                $platform=Read-ScanPlatformParts $stream $scope
                $documents=$platform.Documents
            } else {
                $length=0L
                $documents=[string[]]@(foreach ($category in 'File','Process','Extension','Path') {
                    $options=New-ScanBreakdownOptions $category $source $TopN $Nested $ScansPerGroup $PathDepth $MinDurationMs
                    $part=Read-ScanBreakdownPart $options
                    $doc=ConvertTo-Json -InputObject $part -Compress -Depth 40 -WarningAction Stop
                    $length+=$doc.Length
                    if ($length -gt 32MB) {throw 'Large native breakdown. Reduce ranking depth or the number of examples.'}
                    $doc
                })
            }
        } else {
            $scope.Format='Raw'
            $bounded=[DefenderEvidence.FeedStream]::new($stream,32MB)
            $reader=[IO.StreamReader]::new($bounded,[Text.UTF8Encoding]::new($false,$true),$false,65536)
            try { $documents=[string[]]@($reader.ReadToEnd()) }
            catch { throw 'Expected valid UTF-8 native breakdown JSON.' }
            finally { $reader.Dispose() }
        }
    } finally { $stream.Dispose() }
    try {
        if ($ProviderDetails) {
            $result=[DefenderEvidence.ScanBreakdown]::ImportPlatform($scope,$documents,$platform.Warnings,$platform.Version,$platform.Hash)
        } else { $result=[DefenderEvidence.ScanBreakdown]::Import($scope,$documents) }
    }
    catch { throw 'Invalid native breakdown. Check native raw JSON, compatible queries, duration totals and ranking limits.' }

    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='ScanBreakdown';ComputerName='Performance recording'
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        ScanBreakdown=$result
    }
    Save-DefenderReport $report $target 'DefenderPerf_ScanBreakdown' -Compact -PrivateOutput
}
