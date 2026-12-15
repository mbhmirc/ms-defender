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

function ConvertFrom-SupportSettings($Config,[string]$SourceFile='MPSupportEffectiveConfig.json',[string]$SourceHash) {
    $rows=[Collections.Generic.List[object]]::new()
    $evidence=[Collections.Generic.List[object]]::new()
    $lists=[Collections.Generic.List[string]]::new()
    $values=@{}
    $groups=@{}
    $unsupported=0
    $unknown=0
    $original=[Collections.Generic.List[object]]::new()
    $records=[Collections.Generic.List[int]]::new()
    $inputCount=0
    $hasOrigins=$false
    $wrapped=$Config.PSObject.Properties['settings']
    $items=if ($wrapped) { $Config.settings }
        else { foreach ($p in $Config.PSObject.Properties) { [pscustomobject]@{settingName=$p.Name;val=$p.Value} } }
    foreach ($cfg in $items) {
        $inputCount++
        if ($null -eq $cfg) { $unsupported++;continue }
        # Direct property reads keep singleton arrays distinct from strings.
        $props=$cfg.PSObject.Properties
        $name=$null
        $key=$null
        $csp=$null
        if ($props['settingName']) { $name=$cfg.settingName }
        if ($props['key']) { $key=$cfg.key }
        if ($props['mdmName']) { $csp=$cfg.mdmName }
        $invalidScope=[bool](($props['key'] -and $key -isnot [string]) -or
            ($props['mdmName'] -and $csp -isnot [string]) -or
            ($props['settingName'] -and $name -isnot [string]))
        if ($key -isnot [string]) { $key=$null }
        if ($csp -isnot [string]) { $csp=$null }
        if ($name -isnot [string] -or -not $name) { $name=$csp }
        if (-not $name -and $key -is [string]) { $name=$key }
        if ($name -isnot [string] -or -not $name.Trim()) { $unsupported++;continue }
        if ($wrapped) {
            if (!$hasOrigins) {
                $hasOrigins=[bool]($props['org'] -or $props['pol'] -or $props['tr'] -or $props['impactedBy'] -or $props['mdmFlipValue'])
            }
            if ($inputCount -le 4096) {
                $original.Add($cfg)
                $records.Add($inputCount)
            }
        }
        $source=$null
        if ($props['configuredBy']) { $source=$cfg.configuredBy }
        if ($source -isnot [string] -or [string]::IsNullOrWhiteSpace($source)) { $source='Unknown';$unknown++ }
        $type=if (!$invalidScope) { Get-ExclusionType $name $key $csp }
        $value=$null
        if ($cfg.PSObject.Properties['val']) { $value=$cfg.val }
        $display=$null
        $scalar=$false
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
                $evidence.Add([pscustomobject]@{Type=$type;Value=$v;ListSource=$source;EntrySource=$entrySource;Setting=$name;File=$SourceFile})
            }
            if ($value -is [array] -and -not $unresolved) { $lists.Add($type) }
            $unsupported+=$unresolved
            $display="$valid readable, $unresolved unsupported"
            if ($null -eq $value) { $display='Unavailable' }
        } elseif ($value -is [array]) {
            $display="$($value.Count) items"
        } elseif ($value -is [bool] -or $value -is [int] -or $value -is [long] -or $value -is [decimal] -or
            ($value -is [double] -and -not [double]::IsInfinity($value) -and -not [double]::IsNaN($value)) -or
            ($value -is [string] -and $value -match '^(true|false|-?[0-9]{1,14}|0x[0-9A-Fa-f]{1,16})$')) {
            # DateTime is also a ValueType. A JSON timestamp must not bypass
            # the evidence allowlist on editions which convert ISO strings.
            if ($value -isnot [string] -and $value -isnot [bool] -and [math]::Abs([double]$value) -gt 9007199254740991.0) {
                $display='Value omitted'
            } else {
                $display=$value
                $scalar=$true
            }
        } elseif ($null -ne $value) {
            # Avoid duplicating arbitrary free text, URLs, identifiers or tokens.
            $display='Value omitted'
        }
        # A scalar summary has no key or CSP scope. Keep every observed row
        # and project a single value only if all reports of that name agree.
        if (-not $groups.ContainsKey($name)) {
            $groups[$name]=@{Scopes=@{};Conflict=$false;Invalid=$false;Items=[Collections.Generic.List[object]]::new()}
        }
        $group=$groups[$name]
        $scope=([string]$key).Length.ToString()+'#'+$key+'#'+$csp
        if ($invalidScope) { $group.Invalid=$true }
        $signature=if (!$scalar) { '-' }
            elseif ($value -is [string] -or $value -is [bool]) { $value.GetType().Name+'#'+[string]$value }
            else { 'Number#'+([double]$value).ToString('R',[cultureinfo]::InvariantCulture) }
        if ($group.Scopes.ContainsKey($scope) -and $group.Scopes[$scope] -cne $signature) { $group.Conflict=$true }
        $group.Scopes[$scope]=$signature
        if ($scalar) { $values[$name]=$value }
        $record=[pscustomobject]@{Setting=$name;Key=$key;CSP=$csp;Source=$source;Value=$display;File=$SourceFile;SourceHash=$SourceHash
            Projection=if ($scalar) {'Scalar'} else {'Detail only'}}
        if ($invalidScope) { $record|Add-Member NoteProperty ScopeInvalid $true }
        $group.Items.Add($record)
        $rows.Add($record)
    }
    $conflicts=0
    $multiple=0
    $invalid=0
    foreach ($name in $groups.Keys) {
        $group=$groups[$name]
        if ($group.Scopes.Count -gt 1) { $multiple++ }
        if ($group.Conflict) { $conflicts++ }
        if ($group.Invalid) { $invalid++ }
        if ($group.Invalid -or $group.Conflict -or $group.Scopes.Count -gt 1) {
            $values.Remove($name)
            foreach ($record in $group.Items) {
                $record.Projection=if ($group.Invalid) { 'Invalid scope' } elseif ($group.Conflict) { 'Conflict' } else { 'Multiple scopes' }
            }
        }
    }
    $origins=$null
    if ($hasOrigins -and $SourceHash) {
        Initialize-DefenderDiagnosticLog
        $origins=[DefenderEvidence.SettingOrigins]::Build(
            $original.ToArray(),$records.ToArray(),$rows.ToArray(),$inputCount,$SourceFile,$SourceHash)
    }
    [pscustomobject]@{
        Origins=$origins
        Settings=$rows.ToArray();Values=$values;Evidence=$evidence.ToArray();Lists=$lists.ToArray()
        Summary=[pscustomobject]@{
            Count=$rows.Count;WithoutSource=$unknown;Unsupported=$unsupported;Conflicts=$conflicts;MultipleScopes=$multiple;InvalidScopes=$invalid
            Sources=@($rows | Group-Object Source | ForEach-Object { [pscustomobject]@{Name=$_.Name;Count=$_.Count} })
        }
    }
}

function Get-SupportPolicyEvidence {
    param([object[]]$CabFiles,$Settings,$Lists,$Highlights)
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
        Add-Observation $item.Type $item.Value Lists $item.ListSource $item.File
        if ($item.EntrySource -is [string] -and $item.EntrySource.Trim()) {
            Add-Observation $item.Type $item.Value Entries $item.EntrySource $item.File
        }
    }
    foreach ($reg in ($CabFiles | Where-Object Name -eq 'MPRegistry.txt')) {
        $items=Get-DefenderCabExclusions (Read-NormalizedTextFile $reg.FullName)
        foreach ($item in $items.Evidence) { Add-Observation $item.Type $item.Value Stores $item.Source $reg.SourceMember }
    }
    $mentions=Get-Prop $Highlights ExclusionMentions
    foreach ($k in 'Paths','Processes','Extensions') {
        foreach ($item in (Get-Prop $mentions $k)) { Add-Observation $k $item History 'MPLog mention' 'MPLog' }
    }
    foreach ($log in ($CabFiles | Where-Object Name -eq 'MPOperationalEvents.txt')) {
        $stamp=$null
        $active=$false
        $logReader=Open-DefenderText $log.FullName
        try {
            while ($null -ne ($raw=$logReader.ReadLine())) {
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
                    Add-Observation $Matches[1] $Matches[2] History "5007 $side value ($source)" $log.SourceMember
                    $name='Exclusions\'+$Matches[1]
                }
                if ($changes.Count -lt 1000) {
                    $changes.Add([pscustomobject]@{Timestamp=$stamp;Setting=$name;Source=$source;Field=$side;File=$log.SourceMember})
                }
            }
        } finally { $logReader.Dispose() }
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
