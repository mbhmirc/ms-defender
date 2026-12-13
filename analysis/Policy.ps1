# Preserve the scope of each observation. A Defender setting may aggregate
# several writers. Its configuredBy label is not an individual rule owner.
function Get-ExclusionType([string]$Name,[string]$Key,[string]$Csp) {
    $labels=@($Csp,$Name)
    foreach ($label in $labels) {
        switch -Regex ($label) {
            '^(ExcludedPaths|ExclusionPath)$' { return 'Paths' }
            '^(ExcludedProcesses|ExclusionProcess)$' { return 'Processes' }
            '^(ExcludedExtensions|ExclusionExtension)$' { return 'Extensions' }
            '^(ExcludedIpAddresses|ExclusionIpAddress)$' { return 'IpAddresses' }
            '^AttackSurfaceReductionOnlyExclusions$' { return 'ASR only' }
        }
    }
    if ($Key -match '(^|\\)Exclusions$' -and $Name -in 'Paths','Processes','Extensions','IpAddresses') { return $Name }
}

function ConvertFrom-SupportSettings($Config) {
    $rows=[Collections.Generic.List[object]]::new()
    $evidence=[Collections.Generic.List[object]]::new()
    $lists=[Collections.Generic.List[string]]::new()
    $values=@{}
    $unsupported=0
    $unknown=0
    $wrapped=$Config.PSObject.Properties['settings']
    $items=if ($wrapped) { $Config.settings }
        else { foreach ($p in $Config.PSObject.Properties) { [pscustomobject]@{settingName=$p.Name;val=$p.Value} } }
    foreach ($cfg in $items) {
        $name=Get-Prop $cfg 'settingName'
        $key=Get-Prop $cfg 'key'
        $csp=Get-Prop $cfg 'mdmName'
        if ($name -isnot [string] -or -not $name) { $name=$csp }
        if (-not $name -and $key -is [string]) { $name=$key }
        if (-not $name) { $unsupported++;continue }
        $source=Get-Prop $cfg 'configuredBy'
        if ($source -isnot [string] -or [string]::IsNullOrWhiteSpace($source)) { $source='Unknown';$unknown++ }
        $type=Get-ExclusionType $name $key $csp
        $value=$null
        if ($cfg.PSObject.Properties['val']) { $value=$cfg.val }
        $display=$null
        if ($type) {
            $valid=0
            $unresolved=0
            foreach ($item in $value) {
                $entrySource=$null
                if ($item -is [string]) { $v=$item }
                else {
                    $v=Get-Prop $item 'value'
                    if (-not $v) { $v=Get-Prop $item 'path' }
                    if (-not $v) { $v=Get-Prop $item 'name' }
                    $entrySource=Get-Prop $item 'configuredBy'
                }
                if ($v -isnot [string] -or [string]::IsNullOrWhiteSpace($v)) { $unresolved++;continue }
                $valid++
                $evidence.Add([pscustomobject]@{Type=$type;Value=$v;ListSource=$source;EntrySource=$entrySource;Setting=$name})
            }
            if ($value -is [array] -and -not $unresolved) { $lists.Add($type) }
            $unsupported+=$unresolved
            $display="$valid readable, $unresolved unsupported"
            if ($null -eq $value) { $display='Unavailable' }
        } elseif ($value -is [array]) {
            $display="$($value.Count) items"
        } elseif ($value -is [ValueType] -or ($value -is [string] -and $value -match '^(true|false|-?[0-9]{1,14}|0x[0-9A-Fa-f]{1,16})$')) {
            $display=$value
            $values[$name]=$value
        } elseif ($null -ne $value) {
            # Avoid duplicating arbitrary free text, URLs, identifiers or tokens.
            $display='Value omitted'
        }
        $rows.Add([pscustomobject]@{Setting=$name;Key=$key;CSP=$csp;Source=$source;Value=$display;File='MPSupportEffectiveConfig.json'})
    }
    [pscustomobject]@{
        Settings=$rows.ToArray();Values=$values;Evidence=$evidence.ToArray();Lists=$lists.ToArray()
        Summary=[pscustomobject]@{
            Count=$rows.Count;WithoutSource=$unknown;Unsupported=$unsupported
            Sources=@($rows | Group-Object Source | ForEach-Object { [pscustomobject]@{Name=$_.Name;Count=$_.Count} })
        }
    }
}

function Get-SupportPolicyEvidence {
    param([string]$Root,$Settings,$Lists,$Highlights)
    $map=@{}
    $changes=[Collections.Generic.List[object]]::new()
    $events=0
    function Add-Observation($Type,$Value,[string]$Kind,[string]$Source,[string]$Location) {
        if ($Value -isnot [string] -or -not $Value.Trim()) { return }
        $v=$Value.Trim()
        if ($Type -eq 'Extensions') { $v=Format-ExtensionDisplay $v }
        $id="$Type|$v"
        if (-not $map.ContainsKey($id)) {
            $map[$id]=@{Type=$Type;Value=$v;Lists=@();Entries=@();Stores=@();History=@();Files=@()}
        }
        $r=$map[$id]
        if ($Source -and $Source -notin $r[$Kind]) { $r[$Kind]+=$Source }
        if ($Location -notin $r.Files) { $r.Files+=$Location }
    }
    foreach ($item in $Settings) {
        Add-Observation $item.Type $item.Value Lists $item.ListSource 'MPSupportEffectiveConfig.json'
        if ($item.EntrySource -is [string] -and $item.EntrySource.Trim()) {
            Add-Observation $item.Type $item.Value Entries $item.EntrySource 'MPSupportEffectiveConfig.json'
        }
    }
    foreach ($reg in (Get-ChildItem -LiteralPath $Root -File -Recurse -Filter 'MPRegistry.txt')) {
        $items=Get-DefenderCabExclusions (Read-NormalizedTextFile $reg.FullName)
        foreach ($item in $items.Evidence) { Add-Observation $item.Type $item.Value Stores $item.Source $reg.Name }
    }
    $mentions=Get-Prop $Highlights ExclusionMentions
    foreach ($k in 'Paths','Processes','Extensions') {
        foreach ($item in (Get-Prop $mentions $k)) { Add-Observation $k $item History 'MPLog mention' 'MPLog' }
    }
    foreach ($log in (Get-ChildItem -LiteralPath $Root -File -Recurse -Filter 'MPOperationalEvents.txt')) {
        $stamp=$null
        $active=$false
        foreach ($raw in [IO.File]::ReadLines($log.FullName)) {
            $line=$raw.Replace("`0",'').Trim()
            if ($line -match '^\*{12,}') { $stamp=$null;$active=$false;continue }
            if ($line -match '^(\d{1,4}[-/]\d{1,2}[-/]\d{1,4}[ T]\d{1,2}:\d\d:\d\d(?:\.\d+)?(?: [AP]M|Z)?)') {
                $stamp=$Matches[1];$active=$false
            }
            # IDs can appear in paths, versions or explanatory text. Accept only
            # an event field or the timestamped header used by MpSupportFiles.
            if ($line -match '^(?:Event\s*ID\s*[:=]\s*5007\b|5007$|\d{1,4}[-/]\d{1,2}[-/]\d{1,4}[ T].{0,100}\b5007\b)') {
                $active=$true;$events++
            }
            if (-not $active -or $line -notmatch '^(Old|New) Value:\s*(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(Policies\\)?Microsoft\\Windows Defender\\(.+)$') { continue }
            $side=$Matches[1]
            $source=if ($Matches[2]) { 'Policy registry' } else { 'Local registry' }
            $name=($Matches[3] -split '\s+=\s+',2)[0]
            if ($name -match '^Exclusions\\(Paths|Extensions|Processes|IpAddresses)\\(.+)$') {
                Add-Observation $Matches[1] $Matches[2] History "5007 $side value ($source)" $log.Name
                $name='Exclusions\'+$Matches[1]
            }
            if ($changes.Count -lt 1000) {
                $changes.Add([pscustomobject]@{Timestamp=$stamp;Setting=$name;Source=$source;Field=$side;File=$log.Name})
            }
        }
    }
    $evidence=@(foreach ($r in $map.Values) {
        $effective=if ($r.Lists.Count) { 'Listed' } elseif ($r.Type -in $Lists) { 'Not observed' } else { 'Unknown' }
        $assessment=if ($r.Entries.Count -gt 1) { 'Multiple entry labels' }
            elseif ($r.Entries.Count) { 'Entry label' }
            elseif ($r.Stores.Count -gt 1) { 'Multiple stores' }
            elseif ($r.Stores.Count) { 'Registry evidence' }
            elseif ($r.Lists.Count) { 'List only' }
            else { 'Historical only' }
        $sources=@($r.Entries + $r.Stores)
        if (-not $sources.Count -and $r.Lists.Count) { $sources=@('List - '+($r.Lists -join ', ')) }
        if (-not $sources.Count) { $sources=@('Unknown') }
        [pscustomobject]@{
            Type=$r.Type; Value=$r.Value; Sources=($sources -join ', '); Effective=$effective
            Assessment=$assessment; Locations=($r.Files -join ', ')
            ListConfiguredBy=($r.Lists -join ', '); EntryConfiguredBy=($r.Entries -join ', ')
            RegistryStores=($r.Stores -join ', '); HistoricalEvidence=($r.History -join ', ')
        }
    })
    [pscustomobject]@{
        Evidence=@($evidence | Sort-Object Type,Value)
        History=$changes.ToArray()
        Summary=[pscustomobject]@{ReportedEntries=$evidence.Count;ChangeEvents=$events;ChangeFieldsShown=$changes.Count
            HistoricalOnly=@($evidence | Where-Object Assessment -eq 'Historical only').Count
            MultipleStores=@($evidence | Where-Object Assessment -eq 'Multiple stores').Count}
    }
}
