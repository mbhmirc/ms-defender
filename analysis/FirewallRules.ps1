# Join only data captured on the local Windows host. Reading a saved
# report never issues another NetSecurity query or resolves program paths.
function Get-DefenderFirewallRuleSchema {
    $text=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'FirewallRules.json'))
    # Windows PowerShell returns one array here. PowerShell 7 enumerates it.
    foreach ($definition in (ConvertFrom-Json -InputObject $text)) { $definition }
}

function Read-DefenderFirewallPolicyTable {
    [CmdletBinding()]
    param(
        [ValidateSet('ActiveStore','PersistentStore')][string]$Store,
        [ValidateSet('Rule','PortFilter','ApplicationFilter','AddressFilter','ServiceFilter','InterfaceFilter','InterfaceTypeFilter')][string]$Kind
    )
    $options=@{ PolicyStore=$Store;All=$true;ErrorAction='Stop' }
    if ($Kind -eq 'Rule' -and $Store -eq 'ActiveStore') { $options.TracePolicyStore=$true }
    & ('Get-NetFirewall'+$Kind) @options
}

function Get-DefenderFirewallPolicy {
    $schema=@(Get-DefenderFirewallRuleSchema)
    $remaining=16777216
    $lists='LocalPort','RemotePort','IcmpType','LocalAddress','RemoteAddress','EnforcementStatus','InterfaceAlias'
    $tables=@(foreach ($store in 'ActiveStore','PersistentStore') {
        foreach ($definition in $schema) {
            $at=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
            $watch=[diagnostics.stopwatch]::StartNew()
            $state='Captured'
            $entries=[Collections.Generic.List[object]]::new()
            $chars=[long]0
            try {
                $list=@(Read-DefenderFirewallPolicyTable -Store $store -Kind $definition.Kind | Select-Object -First 10001)
                if ($list.Count -gt 10000) { $state='Limit reached' }
                if ($state -eq 'Captured') {
                    foreach ($row in $list) {
                        $item=[ordered]@{}
                        foreach ($key in $definition.Fields) {
                            $p=$row.PSObject.Properties[$key]
                            $value=$null
                            if ($null -ne $p -and $null -ne $p.Value) {
                                if ($p.Value -is [array] -or $key -in $lists) {
                                    # Preserve boundaries and any literal quote or comma in
                                    # a name. A single named interface can contain commas.
                                    $parts=[Collections.Generic.List[string]]::new()
                                    foreach ($element in $p.Value) {
                                        $piece=[string]$element
                                        if ([string]::IsNullOrWhiteSpace($piece)) { $parts.Clear();break }
                                        if ($piece -match '[",]') { $piece='"'+$piece.Replace('"','""')+'"' }
                                        $parts.Add($piece)
                                    }
                                    $value=$parts -join ', '
                                } else { $value=[string]$p.Value }
                                if ([string]::IsNullOrWhiteSpace($value)) { $value=$null }
                                elseif ($value.Length -gt 4096 -or $value -match '[\x00-\x1f]') { $state='Unsupported';break }
                                else { $chars+=$value.Length }
                            }
                            $item[$key]=$value
                        }
                        if ($chars -gt $remaining) { $state='Limit reached' }
                        if ($state -ne 'Captured') {break}
                        $entries.Add([pscustomobject]$item)
                    }
                }
            } catch { $state='Unavailable' }
            $watch.Stop()
            if ($state -eq 'Captured') { $remaining-=$chars } else { $entries.Clear() }
            [pscustomobject]@{
                Store=$store;Kind=$definition.Kind;State=$state;ReadUtc=$at;ElapsedMs=$watch.ElapsedMilliseconds
                Count=$entries.Count;Rows=$entries.ToArray()
            }
        }
    })
    [pscustomobject]@{Tables=$tables}
}

function Get-DefenderFirewallRuleViews($Report) {
    Initialize-DefenderDiagnosticLog
    $definitions=@(Get-DefenderFirewallRuleSchema)
    [DefenderEvidence.FirewallRules]::Read($Report,$definitions)
}

function Select-DefenderFirewallRules {
    param([object[]]$Rows,[string]$Store,[string]$Search,[string]$Action,[string]$Direction,[string]$Enabled,
        [string]$Profile,[switch]$IncludeAnyProfile,[string]$Protocol,[string]$Coverage)
    foreach ($row in $Rows) {
        if ($Store -and $row.Store -ine $Store) {continue}
        if ($Action -and $row.Action -ine $Action) {continue}
        if ($Direction -and $row.Direction -ine $Direction) {continue}
        if ($Enabled -and $row.Enabled -ine $Enabled) {continue}
        if ($Profile -and -not ($IncludeAnyProfile -and $row.Profile -ieq 'Any') -and
            $Profile -notin ([string]$row.Profile -split '\s*,\s*')) {continue}
        if ($Protocol -and $row.Protocol -ine $Protocol) {continue}
        if ($Coverage -and $row.Coverage -ine $Coverage) {continue}
        if ($Search -and ([string]$row.DisplayName).IndexOf($Search,[StringComparison]::OrdinalIgnoreCase) -lt 0 -and
            ([string]$row.Program).IndexOf($Search,[StringComparison]::OrdinalIgnoreCase) -lt 0) {continue}
        $row
    }
}

function Get-MsDefenderFirewallRule {
    <#
    .SYNOPSIS
        Filter rules from a private diagnostics report with -IncludeFirewallRules.
    .DESCRIPTION
        Search uses literal text from display name or program. Profile matches
        explicitly listed profile names unless IncludeAnyProfile is requested.
        Both stores are returned by default. Each row describes a recorded rule. Packet decisions depend on more than these fields.
    .EXAMPLE
        Get-MsDefenderFirewallRule -ReportPath .\report.json -Store ActiveStore -Profile Private -IncludeAnyProfile
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [ValidateSet('ActiveStore','PersistentStore')][string]$Store,
        [string]$Search,[string]$Action,[string]$Direction,[ValidateSet('True','False','NotConfigured')][string]$Enabled,
        [ValidateSet('Private','Public','Domain','Any')][string]$Profile,[switch]$IncludeAnyProfile,
        [string]$Protocol,[ValidateSet('Complete','Partial')][string]$Coverage
    )
    $file=Resolve-LocalEvidencePath -Path $ReportPath -InputFile
    $report=Read-DefenderReport $file
    if (-not (Get-Prop $report FirewallPolicy)) {throw 'Use a diagnostics report that includes full firewall rules.'}
    $views=Get-DefenderFirewallRuleViews $report
    $params=@{}
    foreach ($name in 'Store','Search','Action','Direction','Enabled','Profile','IncludeAnyProfile','Protocol','Coverage') {
        if ($PSBoundParameters.ContainsKey($name)) { $params[$name]=$PSBoundParameters[$name] }
    }
    # Keep warnings out of the result stream. A failed rule table or an
    # unknown field required by a predicate can hide otherwise matching rows.
    $unknownStore=$false
    foreach ($t in $views.Sources) {
        if ($Store -and $Store -ine $t.Store) {continue}
        if ($t.Kind -eq 'Rule' -and $t.State -ne 'Captured') { $unknownStore=$true }
    }
    if ($unknownStore) { Write-Warning 'Incomplete search. A selected rule store could not be read.' }
    $unknown=0
    foreach ($r in $views.Rows) {
        if ($Store -and $Store -ine $r.Store) {continue}
        if ($Coverage -and $r.Coverage -ine $Coverage) {continue}
        $missing=$false
        $excluded=$false
        foreach ($field in 'Action','Direction','Enabled','Protocol') {
            if (-not $params[$field]) {continue}
            if ($null -eq $r[$field]) { $missing=$true }
            elseif ($r[$field] -ine $params[$field]) { $excluded=$true;break }
        }
        if ($excluded) {continue}
        if ($Profile) {
            if ($null -eq $r.Profile) { $missing=$true }
            elseif (-not ($IncludeAnyProfile -and $r.Profile -ieq 'Any') -and $Profile -notin ($r.Profile -split '\s*,\s*')) {continue}
        }
        if ($Search) {
            if (([string]$r.DisplayName).IndexOf($Search,[StringComparison]::OrdinalIgnoreCase) -lt 0 -and
                ([string]$r.Program).IndexOf($Search,[StringComparison]::OrdinalIgnoreCase) -lt 0) {
                if ($null -ne $r.DisplayName -and $null -ne $r.Program) {continue}
                $missing=$true
            }
        }
        if ($missing) { $unknown++ }
    }
    if ($unknown) { Write-Warning "Incomplete search. Required filter fields were unavailable for $unknown potentially matching rules." }
    # A generic dictionary exposes Count and Keys instead of rule properties
    # to Select-Object and Export-Csv in Windows PowerShell.
    foreach ($row in (Select-DefenderFirewallRules -Rows $views.Rows @params)) {
        $item=[ordered]@{}
        foreach ($field in $row.Keys) { $item[$field]=$row[$field] }
        [pscustomobject]$item
    }
}
