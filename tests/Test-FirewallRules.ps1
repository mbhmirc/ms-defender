#Requires -Version 5.1
# Two local policy-store fixtures. Every Windows provider call is replaced.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Confirm-Rules([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Firewall policy check failed for $Case"}
    $checks.Add($Case)
}
$sample=& (Get-Module MSDefender) {
    param($Output)
    $oldRoot=$script:RepositoryRoot
    try {
        $script:RepositoryRoot=Join-Path $Output 'restricted'
        $calls=[Collections.Generic.List[string]]::new()
        function Read-DefenderFirewallPolicyTable($Store,$Kind) {
            if ($Store -notin 'ActiveStore','PersistentStore') {throw 'Expected a local store'}
            $calls.Add("$Store/$Kind")
            $live=$Store -eq 'ActiveStore'
            if ($live -and $Kind -eq 'ServiceFilter') { throw 'Private failure text must stay out of reports' }
            $ids=if ($live) { 'idA','idb','idD','idE','idF','idG','idH','idH' } else { 'ida','idB','idC','idE','idF','idG' }
            if ($Kind -ne 'Rule') { [array]::Reverse($ids) }
            foreach ($id in $ids) {
                if ($Kind -ne 'Rule' -and $id -eq 'idH') {continue}
                if ($live -and $id -eq 'idE' -and $Kind -eq 'ApplicationFilter') {continue}
                $rule=[pscustomobject]@{
                    InstanceID=$id;Name=$id.ToUpperInvariant()
                    DisplayName=if ($id -eq 'idG') { '=example</script><script>window.injected=true</script>' } else { 'Client entry' }
                    DisplayGroup='Example'
                    Enabled=if ($id -eq 'idF') { 'False' } else { 'True' }
                    Direction=if ($id -eq 'idB') { 'Outbound' } else { 'Inbound' }
                    Action=if ($live -and $id -eq 'idA') { 'Block' } else { 'Allow' }
                    Profile=if ($id -eq 'idA') { 'Domain, Private' } else { 'Any' }
                    PrimaryStatus='OK';EnforcementStatus=@('Example','Example2')
                    EdgeTraversalPolicy='Block';PolicyStoreSource='Local fixture';PolicyStoreSourceType='Local';StatusCode='65536'
                    Protocol='TCP';LocalPort=if ($id -eq 'idB') { @('80','443') } else { 'Any' }
                    RemotePort=if ($id -eq 'idB' -and $live) { '53' } else { 'Any' }
                    Program=if ($id -eq 'idA') { 'C:\Apps\sample.exe' } else { 'Any' }
                    Package=$null;IcmpType='Any';DynamicTarget='Any'
                    LocalAddress='Any';RemoteAddress='192.0.2.0/24';Service='Any';InterfaceType='Any';InterfaceAlias='Any'
                }
                $rule
                if ($live -and $id -eq 'idF' -and $Kind -eq 'PortFilter') { $rule }
            }
            if ($Kind -eq 'InterfaceFilter') {
                [pscustomobject]@{InstanceID='not-a-rule';InterfaceAlias='extra'}
                [pscustomobject]@{InstanceID=$null;InterfaceAlias='orphan'}
            }
        }
        function Get-MpComputerStatus { @{RealTimeProtectionEnabled=$true} }
        function Get-MpPreference { @{} }
        function Get-DefenderEndpointEvidence {
            param($Status,$Preferences,[switch]$Detailed,$Limit,[switch]$FullFirewallPolicy)
            if (-not $FullFirewallPolicy) {throw 'Need single rule collection'}
            [pscustomobject]@{ASR=@();Detailed=$false}
        }
        $blocked=$false
        try { Export-MsDefenderDiagnostics -IncludeFirewallRules -OutputPath $script:RepositoryRoot|Out-Null }
        catch { $blocked=$true }
        if (-not $blocked -or $calls.Count -gt 0 -or [IO.Directory]::Exists($script:RepositoryRoot)) {throw 'Private output check must precede collection'}
        $captured=Export-MsDefenderDiagnostics -IncludeFirewallRules -OutputPath $Output
        [pscustomobject]@{Report=$captured;Calls=$calls.ToArray()}
    } finally { $script:RepositoryRoot=$oldRoot }
} $dir
Confirm-Rules ($sample.Calls.Count -eq 14 -and @($sample.Calls|Sort-Object -Unique).Count -eq 14) 'retrieve each table once per store'
$original=Get-Content -LiteralPath $sample.Report.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
$original.ReportMetadata.ComputerName='test-example'
$json=Join-Path $OutputRoot 'firewall-rules.json'
$html=Join-Path $OutputRoot 'firewall-rules.html'
$raw=$original|ConvertTo-Json -Compress -Depth 20
$raw|Out-File -LiteralPath $json -Encoding UTF8
Confirm-Rules ($raw -notmatch 'Private failure text|[\\/]restricted') 'omit raw errors'
$policy=$original.FirewallPolicy
Confirm-Rules ($policy.Tables.Count -eq 14 -and $original.ReportMetadata.FirewallRules -ceq 'Local stores') 'store manifest'
$view=& (Get-Module MSDefender) {
    param($Path)
    Get-DefenderFirewallRuleViews (Read-DefenderReport $Path)
} $json
Confirm-Rules ($view.Sources.Count -eq 14 -and $view.Rows.Count -eq 14) 'complete rule list and sources'
$active=@($view.Rows|Where-Object Store -eq 'ActiveStore')
$stored=@($view.Rows|Where-Object Store -eq 'PersistentStore')
Confirm-Rules ($active.Count -eq 8 -and $stored.Count -eq 6) 'stores never collapse'
Confirm-Rules ($active[0].Ordinal -eq 1 -and $active[0].Program -ceq 'C:\Apps\sample.exe' -and $active[0].Action -ceq 'Block') 'join by identity in arbitrary order'
Confirm-Rules ($active[1].LocalPort -ceq '80, 443' -and $active[1].RemotePort -ceq '53' -and $stored[1].RemotePort -ceq 'Any') 'port arrays, same id across stores'
Confirm-Rules ($active[0].ServiceStatus -ceq 'Unavailable' -and $null -eq $active[0].Service -and $active[0].Coverage -ceq 'Partial') 'no default condition on failure'
Confirm-Rules ($active[3].ApplicationStatus -ceq 'Missing' -and $null -eq $active[3].Program) 'missing application'
Confirm-Rules ($active[4].PortStatus -ceq 'Ambiguous' -and $null -eq $active[4].LocalPort) 'duplicate port'
Confirm-Rules ($active[6].RuleStatus -ceq 'Ambiguous' -and $active[7].RuleStatus -ceq 'Ambiguous') 'duplicate rule identities'
Confirm-Rules ($stored[0].Coverage -ceq 'Complete' -and $stored[0].RemoteAddress -ceq '192.0.2.0/24') 'complete rule and address condition'
$interfaces=@($view.Sources | Where-Object Kind -eq 'InterfaceFilter')
Confirm-Rules ($interfaces[0].MissingId -eq 1 -and $interfaces[0].Unmatched -eq 1 -and $interfaces[1].Unmatched -eq 1) 'unmatched and unidentified filters'
Confirm-Rules ($view.Comparisons.Count -eq 8) 'one pair per distinct id'
$alpha=$view.Comparisons | Where-Object InstanceId -eq 'ida'
$beta=$view.Comparisons | Where-Object InstanceId -eq 'idb'
Confirm-Rules ($alpha.Controls -ceq 'Action' -and $alpha.Coverage -ceq 'Partial') 'matched controls despite a missing condition'
Confirm-Rules ($beta.Conditions -ceq 'RemotePort' -and $beta.ActiveOrdinal -eq 2 -and $beta.PersistentOrdinal -eq 2) 'matching by id'
Confirm-Rules (@($view.Comparisons | Where-Object Relation -eq 'Active only').Count -eq 1) 'active only'
Confirm-Rules (@($view.Comparisons | Where-Object Relation -eq 'Persistent only').Count -eq 1) 'persistent only'
Confirm-Rules (@($view.Comparisons | Where-Object Relation -eq 'Ambiguous').Count -eq 1) 'ambiguous pair'
foreach ($case in @(@{},14),@(@{Store='ActiveStore'},8),@(@{Action='Block';Profile='Private'},1),
    @(@{Profile='Public'},0),@(@{Profile='Public';IncludeAnyProfile=$true},12),
    @(@{Enabled='False'},2),@(@{Direction='Outbound';Store='ActiveStore';Protocol='TCP'},1),
    @(@{Search='SAMPLE.EXE'},2),@(@{Search='*'},0),@(@{Search='entry';Coverage='Complete'},5)) {
    $filters=$case[0]
    $rows=@(Get-MsDefenderFirewallRule -ReportPath $json @filters)
    Confirm-Rules ($rows.Count -eq $case[1]) "filter $($checks.Count)"
}
$first=Get-MsDefenderFirewallRule -ReportPath $json -Store ActiveStore -Action Block|Select-Object -First 1
Confirm-Rules ($null -ne $first.PSObject.Properties['Program'] -and $null -ne $first.PSObject.Properties['PortStatus']) 'named PowerShell output columns'
Confirm-Rules ($first.InstanceId -ceq 'idA' -and @($first.PSObject.Properties).Count -eq 36) 'project joined fields as properties'
Export-MsDefenderDashboard -ReportPath $json -OutputPath $html -Force|Out-Null
Confirm-Rules (-not [IO.File]::ReadAllText($html).Contains('</script><script>window.injected')) 'safe embedded strings'
$blocked=$false
try {Export-MsDefenderDashboard -ReportPath $json -OutputPath (Join-Path $dir 'hidden.html') -Redact|Out-Null} catch {$blocked=$true}
Confirm-Rules $blocked 'endpoint-only reports remain private'
foreach ($fault in 'store','order','kind','count','bounds','time','unsupported','false-state','wrong-type','body','alias','policy','scope','copy','mixed','extra','marker','timestamp','array') {
    $changed=$raw|ConvertFrom-Json
    $data=$changed.FirewallPolicy
    $table=$data.Tables[0]
    switch ($fault) {
        'store' {$table.Store='Other'}
        'order' {$data.Tables[0]=$data.Tables[1]}
        'kind' {$data.Tables[8].Kind='ServiceFilter'}
        'count' {$table.Count=9}
        'bounds' {$table.ElapsedMs=-1}
        'time' {$table.ReadUtc='2025-02-29 12:34:12'}
        'unsupported' {$table.State='Complete'}
        'false-state' {$table.State='Unavailable'}
        'wrong-type' {$table.Rows[0].Profile=@('Private')}
        'body' {$table.Rows[0].Name='x'*4097}
        'alias' {$table.Rows[0].PSObject.Properties.Remove('InstanceId');$table.Rows[0]|Add-Member NoteProperty instanceid 'idA'}
        'policy' {$data|Add-Member NoteProperty Comparisons @()}
        'scope' {$changed.ReportMetadata.Kind='Firewall'}
        'copy' {$changed.Endpoint|Add-Member NoteProperty FirewallRules @()}
        'mixed' {$changed.Endpoint|Add-Member NoteProperty FirewallRulesTruncated $true}
        'extra' {$table.Rows[1]|Add-Member NoteProperty Coverage 'Complete'}
        'marker' {$changed.ReportMetadata.PSObject.Properties.Remove('FirewallRules')}
        'timestamp' {$table.ReadUtc='2025-10-10 26:00:00'}
        'array' {$data.Tables[1].Rows=$null}
    }
    $rejected=$false
    try { & (Get-Module MSDefender) {param($inputText) ConvertFrom-DefenderReportJson $inputText 'saved'} ($changed|ConvertTo-Json -Compress -Depth 20)|Out-Null }
    catch { if ($_.Exception.Message -like '*Invalid firewall policy*') {$rejected=$true} else { throw } }
    Confirm-Rules $rejected "reject forged table $fault"
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$book=Export-MsDefenderWorkbook -ReportPath $json -OutputPath (Join-Path $dir 'policy.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
function Read-RulePart([string]$Part) {
    $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
    try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
}
try {
    $tabs=@((Read-RulePart 'xl/workbook.xml').workbook.sheets.sheet.name)
    $sheets=@{FirewallRuleSources=14;FirewallRules=14;FirewallRulePairs=8}
    foreach ($name in $sheets.Keys) {
        $idx=[array]::IndexOf($tabs,$name)+1
        Confirm-Rules ($idx -gt 0) "include $name"
        $part=Read-RulePart "xl/worksheets/sheet$idx.xml"
        Confirm-Rules ($part.worksheet.sheetData.row.Count -eq $sheets[$name]+1) "record count in $name"
        Confirm-Rules ($null -eq $part.SelectSingleNode('//*[local-name()="f"]')) 'no executable cell'
        if ($name -eq 'FirewallRules') {
            Confirm-Rules ($part.DocumentElement.InnerText.Contains('80, 443') -and $part.DocumentElement.InnerText.Contains('=example')) 'retain program, text and ports'
        }
    }
} finally { $archive.Dispose() }
Write-Output "Firewall rule validation passed ($($checks.Count) checks)."
