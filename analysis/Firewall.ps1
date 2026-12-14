# Saved or already enabled local Windows Firewall logs. Data in an input
# never determines another location to open or a host to contact.
function Read-DefenderFirewallBytes([string]$Path,[long]$Remaining,[bool]$Live) {
    $file=Resolve-LocalEvidencePath -Path $Path -InputFile
    $share=if ($Live) { [IO.FileShare]::ReadWrite } else { [IO.FileShare]::Read }
    $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,$share)
    try {
        $length=$stream.Length
        if ($length -gt $Remaining) {throw [IO.InvalidDataException]::new('Firewall inputs together must fit in 64 MiB.')}
        $bin=[IO.BinaryReader]::new($stream)
        $sha=[Security.Cryptography.SHA256]::Create()
        try {
            $bytes=$bin.ReadBytes([int]$length)
            if ($bytes.Length -ne $length) {throw 'The firewall log changed during the read.'}
            $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')
            if ($Live) {
                # Read only the original prefix. A writer may have appended to it.
                $stream.Position=0
                $again=$bin.ReadBytes([int]$length)
                if ($again.Length -ne $length -or $hash -cne [BitConverter]::ToString($sha.ComputeHash($again)).Replace('-','')) {
                    throw 'The active firewall log was rewritten during the read.'
                }
            }
        } finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
    $memory=[IO.MemoryStream]::new($bytes,$false)
    try { $text=Read-DefenderBoundedText $memory 64MB }
    finally { $memory.Dispose() }
    [pscustomobject]@{File=[IO.Path]::GetFileName($file);Hash=$hash;Size=$length;Text=$text}
}

function Get-DefenderFirewallPreview {
    [CmdletBinding(DefaultParameterSetName='File')]
    param(
        [Parameter(Mandatory,ParameterSetName='File')][string]$Path,
        [Parameter(Mandatory,ParameterSetName='Captured')]$FirewallEvidence,
        [ValidateRange(1,500)][int]$Limit=50
    )
    if ($PSCmdlet.ParameterSetName -eq 'Captured') { return $FirewallEvidence.Preview($Limit) }
    Initialize-DefenderDiagnosticLog
    $file=Resolve-LocalEvidencePath -Path $Path -InputFile
    $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
        $encoding=Get-DefenderTextEncoding $stream -Strict
        $stream.Position=$encoding.GetPreamble().Length
        [DefenderEvidence.FirewallLog]::PreviewFile($stream,$encoding,$Limit)
    } finally { $stream.Dispose() }
}

function Get-DefenderFirewallProfiles {
    $all=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    $known=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $ordered=[Collections.Generic.List[object]]::new()
    foreach ($name in 'Domain','Private','Public') {
        $match=@($all | Where-Object Name -eq $name)
        $file=$null
        if ($match.Count -eq 1 -and $match[0].LogFileName -is [string]) {
            $path=[Environment]::ExpandEnvironmentVariables($match[0].LogFileName)
            if ($path -match '^[A-Za-z]:[\\/]' -and $path -notmatch '%[^%]+%') {
                try { $file=Resolve-LocalEvidencePath -Path $path -InputFile }
                catch { $file=$null }
            }
        }
        if ($file -and $known.ContainsKey($file)) {
            $known[$file].Profiles+=','+$name
            continue
        }
        $entry=[pscustomobject]@{Path=$file;Profiles=$name}
        $ordered.Add($entry)
        if ($file) { $known.Add($file,$entry) }
    }
    $ordered.ToArray()
}

function Get-DefenderFirewallEvidence([string[]]$Paths,[bool]$Live) {
    Initialize-DefenderDiagnosticLog
    $log=[DefenderEvidence.FirewallLog]::new()
    $remaining=64MB
    if ($Live) { $inputs=@(Get-DefenderFirewallProfiles) }
    else {
        if (-not $Paths -or $Paths.Count -gt 32) {throw 'Expected 1 to 32 firewall logs.'}
        $inputs=@(foreach ($path in $Paths) { [pscustomobject]@{Path=$path;Profiles=$null} })
    }
    foreach ($entry in $inputs) {
        if ($Live -and -not $entry.Path) { $log.Unavailable($entry.Profiles);continue }
        try { $inputFile=Read-DefenderFirewallBytes $entry.Path $remaining $Live }
        catch [IO.InvalidDataException] {
            if (-not $Live) {throw}
            $log.Limited($entry.Profiles)
            continue
        }
        catch {
            if (-not $Live) {throw}
            $log.Unavailable($entry.Profiles)
            continue
        }
        $remaining-=$inputFile.Size
        if ($Live) { $log.AddActive($inputFile.File,$entry.Profiles,$inputFile.Hash,$inputFile.Size,$inputFile.Text) }
        else { $log.Add($inputFile.File,$null,$inputFile.Hash,$inputFile.Size,$inputFile.Text) }
    }
    $log
}

function Import-MsDefenderFirewallLog {
    <#
    .SYNOPSIS
        Review saved Windows Firewall logs or read existing local profile logs.
    .DESCRIPTION
        Uses the recorded field names and clocks. Source files with the same
        digest count once. File access is read-only. No logging or policy setting
        is changed. Each active profile must refer to a local, regular file.
    .EXAMPLE
        Import-MsDefenderFirewallLog -Path .\pfirewall.log.old,.\pfirewall.log -OutputPath $out
    .EXAMPLE
        Import-MsDefenderFirewallLog -FromActiveProfiles -OutputPath $out
    #>
    [CmdletBinding(DefaultParameterSetName='Saved')]
    param(
        [Parameter(Mandatory,ParameterSetName='Saved')][ValidateCount(1,32)][string[]]$Path,
        [Parameter(Mandatory,ParameterSetName='Active')][switch]$FromActiveProfiles,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(ParameterSetName='Saved')][ValidateLength(1,255)][string]$SourceHost
    )
    $ErrorActionPreference='Stop'
    if ($PSCmdlet.ParameterSetName -eq 'Active' -and -not $FromActiveProfiles) {throw 'Use -FromActiveProfiles to read existing local logs.'}
    $dest=if ($FromActiveProfiles) { Resolve-ValidationOutput $OutputPath $script:RepositoryRoot }
          else { Resolve-LocalEvidencePath -Path $OutputPath }
    $log=Get-DefenderFirewallEvidence $Path ([bool]$FromActiveProfiles)
    if ($FromActiveProfiles) { $SourceHost=[Environment]::MachineName }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='Firewall';ComputerName=$SourceHost
            GeneratedAt=[datetime]::UtcNow.ToString('u')
            FirewallOrigin=if ($FromActiveProfiles) { 'Active profiles' } else { 'Saved logs' }
        }
        PerformanceImpactTable=@()
        FirewallLog=$log
    }
    $dest=if ($FromActiveProfiles) { Resolve-ValidationOutput $dest $script:RepositoryRoot }
          else { Resolve-LocalEvidencePath -Path $dest }
    Save-DefenderReport $report $dest 'DefenderPerf_Firewall' -Compact -PrivateOutput:$FromActiveProfiles
}

function Select-DefenderFirewallRows {
    param([object[]]$Rows,[string]$Action,[string]$Protocol,[string]$Direction,[string]$Address,
        [Nullable[int]]$Port,[Nullable[long]]$ProcessId,[Nullable[int]]$SourceId)
    foreach ($row in $Rows) {
        if ($Action -and $row.Action -ine $Action) {continue}
        if ($Protocol -and $row.Protocol -ine $Protocol) {continue}
        if ($Direction -and $row.Direction -ine $Direction) {continue}
        if ($null -ne $SourceId -and $row.SourceId -ne $SourceId) {continue}
        if ($null -ne $Port -and $row.SourcePort -ne $Port -and $row.DestinationPort -ne $Port) {continue}
        if ($null -ne $ProcessId -and $row.Pid -ne $ProcessId) {continue}
        if ($Address -and $row.SourceIp.IndexOf($Address,[StringComparison]::OrdinalIgnoreCase) -lt 0 -and
            $row.DestinationIp.IndexOf($Address,[StringComparison]::OrdinalIgnoreCase) -lt 0) {continue}
        $row
    }
}

function Get-MsDefenderFirewallEvent {
    <#
    .SYNOPSIS
        Filter the traffic rows in an existing local report.
    .DESCRIPTION
        Combine filters. Address is a literal substring of either recorded
        address. Port matches either port. Loss markers are never traffic.
    .EXAMPLE
        Get-MsDefenderFirewallEvent -ReportPath .\report.json -Action DROP -Direction RECEIVE
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [string]$Action,[string]$Protocol,[string]$Direction,[string]$Address,
        [ValidateRange(0,65535)][int]$Port,[ValidateRange(0,4294967295L)][long]$ProcessId,
        [ValidateRange(1,32)][int]$SourceId
    )
    $report=Read-DefenderReport (Resolve-LocalEvidencePath -Path $ReportPath -InputFile)
    if (-not (Get-Prop $report FirewallLog)) {throw 'Expected a report with firewall log evidence.'}
    $params=@{}
    foreach ($key in 'Action','Protocol','Direction','Address','Port','ProcessId','SourceId') {
        if ($PSBoundParameters.ContainsKey($key)) { $params[$key]=$PSBoundParameters[$key] }
    }
    Select-DefenderFirewallRows -Rows $report.FirewallLog.Rows @params
}
