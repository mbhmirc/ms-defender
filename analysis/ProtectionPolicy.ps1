# Saved XML is evidence from another machine. Never apply the settings or
# resolve an executable path, a DTD, a schema or an external resource.
function New-PolicyXmlSettings {
    $options=[Xml.XmlReaderSettings]::new()
    $options.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $options.XmlResolver=$null
    $options.MaxCharactersInDocument=4MB
    $options.IgnoreComments=$true
    $options.IgnoreWhitespace=$true
    $options
}

function Read-DefenderMitigationPolicy {
    param([string]$Path,[string]$SourceFile,[string]$SourceHash)
    $ErrorActionPreference='Stop'
    $file=Get-Item -LiteralPath $Path -Force
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 4MB) { throw 'Expected a mitigation policy file of at most 4 MiB.' }
    if (-not $SourceFile) { $SourceFile=$file.Name }
    $apps=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows=[Collections.Generic.List[object]]::new()
    $groups=@{}
    $unparsed=0
    $system=0
    $scope=$null
    $app=$null
    $root=$false
    $stream=$file.OpenRead()
    $reader=$null
    try {
        $digest=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        if ($SourceHash -and $SourceHash -ne $digest) { throw 'Mitigation policy digest mismatch.' }
        $stream.Position=0
        $reader=[Xml.XmlReader]::Create($stream,(New-PolicyXmlSettings))
        while ($reader.Read()) {
            if ($reader.Depth -gt 16) { throw 'Policy nesting exceeds the limit.' }
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
            if ($reader.NamespaceURI) { throw 'Unexpected policy namespace.' }
            $name=$reader.LocalName
            if ($reader.Depth -eq 0) {
                if ($name -cne 'MitigationPolicy') { throw 'Expected MitigationPolicy XML.' }
                $root=$true
                continue
            }
            if ($reader.Depth -eq 1) {
                $app=$null
                $scope=$null
                if ($name -ceq 'SystemConfig') { $system++;$scope='System' }
                elseif ($name -ceq 'AppConfig') {
                    $scope='Application'
                    $app=$reader.GetAttribute('Executable')
                    if ([string]::IsNullOrWhiteSpace($app) -or $app.Length -gt 2048) { throw 'Invalid application scope in mitigation policy.' }
                    [void]$apps.Add($app)
                } else { $unparsed++ }
                continue
            }
            if ($reader.Depth -ne 2 -or -not $scope -or $name -cnotmatch '^[A-Za-z][A-Za-z0-9_]{0,63}$' -or
                -not $reader.HasAttributes) { $unparsed++;continue }
            $line=([Xml.IXmlLineInfo]$reader).LineNumber
            while ($reader.MoveToNextAttribute()) {
                $setting=$reader.LocalName
                if ($reader.NamespaceURI -or $setting -cnotmatch '^[A-Za-z][A-Za-z0-9_]{0,63}$' -or $reader.Value -notmatch '^(true|false|0|1)$') {
                    $unparsed++;continue
                }
                if ($rows.Count -ge 20000) { throw 'Too many mitigation settings.' }
                $record=[pscustomobject]@{
                    Scope=$scope;Application=$app;Mitigation=$name;Setting=$setting;Value=($reader.Value -in '1','true')
                    Status='Reported';SourceFile=$SourceFile;SourceHash=$digest;Line=$line
                }
                $key=($scope,$app,$name,$setting) -join [char]0
                if (-not $groups.ContainsKey($key)) { $groups[$key]=[Collections.Generic.List[object]]::new() }
                $groups[$key].Add($record)
                $rows.Add($record)
            }
            [void]$reader.MoveToElement()
        }
        if (-not $root) { throw 'Expected a mitigation policy root.' }
    } finally {
        if ($reader) { $reader.Dispose() }
        $stream.Dispose()
    }
    $conflicts=0
    foreach ($set in $groups.Values) {
        if ($set.Count -lt 2) { continue }
        $status='Repeated'
        foreach ($row in $set) {
            if ($row.Value -ne $set[0].Value) { $status='Conflict';$conflicts++;break }
        }
        foreach ($row in $set) { $row.Status=$status }
    }
    [pscustomobject]@{
        SourceFile=$SourceFile;SourceHash=$digest;Applications=$apps.Count;SystemSections=$system
        Flags=$rows.Count;Conflicts=$conflicts;Unparsed=$unparsed;Settings=$rows.ToArray()
    }
}

. (Join-Path $PSScriptRoot 'DeviceControl.ps1')

function Import-MsDefenderPolicy {
    <#
    .SYNOPSIS
        Review saved protection policy offline. Does not load or apply policy
        to Windows. Application names are private and stay in the local report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('ExploitProtection','DeviceControl')][string]$Format,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$GroupPath,
        [string]$SourceHost
    )
    $ErrorActionPreference='Stop'
    $snapshot=[ordered]@{PolicyOnly=$true}
    if ($Format -eq 'DeviceControl') {
        $snapshot.DeviceControlPolicy=Read-DefenderDevicePolicy -Path $Path -GroupPath $GroupPath
        $primaryHash=$snapshot.DeviceControlPolicy.Sources[0].SourceHash
    } else {
        if ($GroupPath) { throw 'GroupPath is available only for DeviceControl.' }
        $snapshot.MitigationPolicy=Read-DefenderMitigationPolicy -Path $Path
        $primaryHash=$snapshot.MitigationPolicy.SourceHash
    }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='Diagnostics';ComputerName=$SourceHost
            GeneratedAt=[datetime]::UtcNow.ToString('u');SourceSha256=$primaryHash;PolicyFormat=$Format
        }
        PerformanceImpactTable=@()
        Endpoint=[pscustomobject]$snapshot
    }
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Policy'
}
