# Preserve the scope of each observation. A Defender setting may aggregate
# several writers. Its configuredBy label is not an individual rule owner.
function Get-ExclusionType([string]$Name,[string]$Key,[string]$Csp) {
    $labels=@($Csp,$Name)
    foreach ($label in $labels) {
        switch -Regex ($label) {
            '^(ExcludedPaths|ExclusionPath)\z' { return 'Paths' }
            '^(ExcludedProcesses|ExclusionProcess)\z' { return 'Processes' }
            '^(ExcludedExtensions|ExclusionExtension)\z' { return 'Extensions' }
            '^(ExcludedIpAddresses|ExclusionIpAddress)\z' { return 'IpAddresses' }
            '^AttackSurfaceReductionOnlyExclusions\z' { return 'ASR only' }
        }
    }
    if ($Key -match '(^|\\)Exclusions\z' -and $Name -in 'Paths','Processes','Extensions','IpAddresses') {
        return Get-ExclusionCategory $Name
    }
}

function New-ExclusionTrail {
    [pscustomobject]@{
        Format='ExclusionTrail/1';Limited=$false;EntryCount=0;Observations=0
        PolicyItems=0;PolicyUnmatched=0;PolicyUnreadable=0
        Lists=[Collections.Generic.List[object]]::new()
        Rows=[Collections.Generic.List[object]]::new()
    }
}

# Never expose a partial set of positions as the complete chain of evidence.
function Limit-ExclusionTrail($Trail) {
    $Trail.Limited=$true
    $Trail.Rows.Clear()
    $Trail.Lists.Clear()
    $Trail.Observations=$Trail.PolicyItems=$Trail.PolicyUnmatched=$Trail.PolicyUnreadable=0
}

function Add-ExclusionLocation($Trail,$Type,$Value,$Kind,$File,$Hash,$Line,$Store,$SettingIndex,$ItemIndex,$PolicyIndex,$ChangeIndex,$EntryLabel) {
    if (!$Trail -or $Trail.Limited) { return }
    if ($Trail.Rows.Count -ge 20000) { Limit-ExclusionTrail $Trail;return }
    if ($Type -eq 'Extensions') { $Value=Format-ExtensionDisplay $Value }
    if (!$Value) { return }
    $Trail.Observations++
    # Replace the temporary key with a one-based reference after sorting.
    $Trail.Rows.Add([pscustomobject]@{
        EntryIndex="$Type|$($Value.Trim())";Type=$Type;Kind=$Kind
        SourceFile=$File;SourceHash=$Hash;Line=$Line;Store=$Store
        SettingIndex=$SettingIndex;ItemIndex=$ItemIndex;PolicyIndex=$PolicyIndex;ChangeIndex=$ChangeIndex;EntryLabel=$EntryLabel
    })
}

function Read-ExclusionItem($Item,$Type) {
    $value=$null
    if ($Item -is [string]) { $value=$Item }
    elseif ($null -ne $Item) {
        foreach ($field in 'value','path','name') {
            $p=$Item.PSObject.Properties[$field]
            if (!$p) { continue }
            if ($p -isnot [System.Management.Automation.PSNoteProperty] -or $p.Value -isnot [string]) { return }
            if ($null -ne $value -and ![string]::Equals($value,$p.Value,[StringComparison]::OrdinalIgnoreCase)) { return }
            $value=$p.Value
        }
    }
    if ([string]::IsNullOrWhiteSpace($value) -or $value -match '[\r\n\x00]') { return }
    if ($Type -eq 'Extensions') { return Format-ExtensionDisplay $value }
    $value.Trim()
}

function Add-ExclusionPolicies($Trail,$Config,$Type,$Members,$Setting,$File,$Hash) {
    if (!$Trail -or $Trail.Limited) { return }
    $field=$Config.PSObject.Properties['pol']
    if (!$field -or $field.Name -cne 'pol' -or $field.Value -isnot [array]) { return }
    $position=0
    foreach ($policy in $field.Value) {
        $position++
        if ($null -eq $policy) { continue }
        $list=$policy.PSObject.Properties['val']
        if (!$list -or $list.Name -cne 'val' -or $list.Value -isnot [array]) { continue }
        if ($Trail.Limited) { return }
        if ($Trail.Lists.Count -ge 12000 -or $list.Value.Length -gt (100000-$Trail.PolicyItems)) { Limit-ExclusionTrail $Trail;return }
        $counts=[pscustomobject]@{
            SettingIndex=$Setting;PolicyIndex=$position;Items=$list.Value.Length;Matched=0;Unmatched=0;Unreadable=0
        }
        $Trail.Lists.Add($counts)
        $itemIndex=0
        foreach ($item in $list.Value) {
            if ($Trail.Limited) { return }
            $itemIndex++
            $Trail.PolicyItems++
            $v=Read-ExclusionItem $item $Type
            if (!$v) { $counts.Unreadable++;$Trail.PolicyUnreadable++;continue }
            # Count an unrepresented slot without copying its contents.
            if (!$Members.Contains($v)) { $counts.Unmatched++;$Trail.PolicyUnmatched++;continue }
            $counts.Matched++
            Add-ExclusionLocation $Trail $Type $v 'Policy overlap' $File $Hash $null $null $Setting $itemIndex $position
        }
    }
}

function ConvertFrom-SupportSettings($Config,[string]$SourceFile='MPSupportEffectiveConfig.json',[string]$SourceHash,$Trail) {
    $incomplete=@{}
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
        $type=Get-ExclusionType $name $key $csp
        if ($type -and $invalidScope) { $incomplete[$type]=$true;$type=$null }
        $value=$null
        if ($cfg.PSObject.Properties['val']) { $value=$cfg.val }
        $display=$null
        $scalar=$false
        if ($type) {
            if ($wrapped) { $hasOrigins=$true }
            $valid=0
            $unresolved=0
            $members=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            if ($value -is [array]) {
                foreach ($item in $value) {
                    $v=Read-ExclusionItem $item $type
                    if (!$v) { $unresolved++;continue }
                    $entrySource=$null
                    $label=$item.PSObject.Properties['configuredBy']
                    if ($label -and $label.Value -is [string] -and $label.Value.Trim() -and
                            $label.Value.Length -le 256 -and $label.Value -notmatch '[\r\n\x00]') { $entrySource=$label.Value }
                    $valid++
                    [void]$members.Add($v)
                    $evidence.Add([pscustomobject]@{Type=$type;Value=$v;ListSource=$source;EntrySource=$entrySource;Setting=$name;File=$SourceFile})
                    Add-ExclusionLocation $Trail $type $v 'Effective list' $SourceFile $SourceHash $null $null ($rows.Count+1) ($valid+$unresolved) -EntryLabel $entrySource
                }
                $display="$valid readable, $unresolved unsupported"
                if (!$unresolved) { $lists.Add($type) }
            } else {
                $display='Unavailable'
                $unresolved=1
            }
            if ($unresolved) { $incomplete[$type]=$true }
            $unsupported+=$unresolved
            if ($wrapped) { Add-ExclusionPolicies $Trail $cfg $type $members ($rows.Count+1) $SourceFile $SourceHash }
        } elseif ($value -is [array]) {
            $display="$($value.Count) items"
        } elseif ($value -is [bool] -or $value -is [int] -or $value -is [long] -or $value -is [decimal] -or
            ($value -is [double] -and -not [double]::IsInfinity($value) -and -not [double]::IsNaN($value)) -or
            ($value -is [string] -and $value -match '^(true|false|-?[0-9]{1,14}|0x[0-9A-Fa-f]{1,16})\z')) {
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
    if ($Trail -and $origins -and $origins.Limited) { Limit-ExclusionTrail $Trail }
    [pscustomobject]@{
        Origins=$origins
        Settings=$rows.ToArray();Values=$values;Evidence=$evidence.ToArray();Lists=@($lists | Where-Object { !$incomplete[$_] })
        Summary=[pscustomobject]@{
            Count=$rows.Count;WithoutSource=$unknown;Unsupported=$unsupported;Conflicts=$conflicts;MultipleScopes=$multiple;InvalidScopes=$invalid
            Sources=@($rows | Group-Object Source | ForEach-Object { [pscustomobject]@{Name=$_.Name;Count=$_.Count} })
        }
    }
}

function Get-SupportPolicyEvidence {
    param([object[]]$CabFiles,$Settings,$Lists,$Highlights,$Trail)
    $map=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $changes=[Collections.Generic.List[object]]::new()
    $events=0
    function Add-Observation($Type,$Value,[string]$Kind,[string]$Source,[string]$Location) {
        if ($Value -isnot [string] -or -not $Value.Trim()) { return }
        $v=$Value.Trim()
        if ($Type -eq 'Extensions') { $v=Format-ExtensionDisplay $v }
        if (!$v) { return }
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
    $mentions=Get-Prop $Highlights ExclusionMentions
    foreach ($k in 'Paths','Processes','Extensions') {
        foreach ($item in (Get-Prop $mentions $k)) { Add-Observation $k $item History 'MPLog mention' 'MPLog' }
    }
    foreach ($reg in ($CabFiles | Where-Object Name -eq 'MPRegistry.txt')) {
        $items=Get-DefenderCabExclusions (Read-NormalizedTextFile $reg.FullName)
        foreach ($item in $items.Evidence) {
            Add-Observation $item.Type $item.Value Stores $item.Source $reg.SourceMember
            Add-ExclusionLocation $Trail $item.Type $item.Value 'Registry value' $reg.SourceMember $reg.MemberHash $item.Line $item.Source
        }
    }
    foreach ($log in ($CabFiles | Where-Object Name -eq 'MPOperationalEvents.txt')) {
        $stamp=$null
        $active=$false
        $lineNo=0
        $date='^(\d{1,4}[-/]\d{1,2}[-/]\d{1,4}[ T]\d{1,2}:\d\d:\d\d(?:\.\d{1,7})?(?: [AP]M|Z)?)'
        $logReader=Open-DefenderText $log.FullName
        try {
            while ($null -ne ($raw=$logReader.ReadLine())) {
                $lineNo++
                $line=$raw.Replace("`0",'').Trim()
                if ($line -match '^\*{12,}') { $stamp=$null;$active=$false;continue }
                # A new record always ends the last one. IDs in messages or
                # another provider's events do not identify a Defender change.
                if ($line -match $date) {
                    $stamp=$Matches[1];$active=$false
                    $line=$line.Substring($stamp.Length)
                    if ($line -match '^\tMicrosoft-Windows-Windows Defender\t[^\t]*\t[^\t]*\t[^\t]*\t5007\t') {
                        $active=$true;$events++;continue
                    }
                    if ($line -match '^\t') {continue}
                    $line=$line.TrimStart()
                }
                if ($line -match '^(?:Event\s*ID\s*[:=]\s*(\d+)\b|(\d+)$)') {
                    $active=($Matches[1] -eq '5007' -or $Matches[2] -eq '5007')
                    if ($active) { $events++ }
                    continue
                }
                if (-not $active -or $line -notmatch '^(Old|New) Value:\s*(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(Policies\\)?Microsoft\\Windows Defender\\(.+)$') { continue }
                $side=if ($Matches[1] -eq 'Old') {'Old'} else {'New'}
                $source=if ($Matches[2]) { 'Policy registry' } else { 'Local registry' }
                $name=($Matches[3] -split '\s+=\s+',2)[0]
                if ($name -match '^Exclusions\\(Paths|Extensions|Processes|IpAddresses)\\(.+)$') {
                    $category=Get-ExclusionCategory $Matches[1]
                    Add-Observation $category $Matches[2] History "5007 $side value ($source)" $log.SourceMember
                    $changeIndex=if ($changes.Count -lt 1000) { $changes.Count+1 }
                    Add-ExclusionLocation $Trail $category $Matches[2] ('5007 '+$side.ToLowerInvariant()) $log.SourceMember $log.MemberHash $lineNo $source -ChangeIndex $changeIndex
                    $name='Exclusions\'+$category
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
    $sorted=@($evidence | Sort-Object Type,Value)
    if ($Trail) {
        $Trail.EntryCount=$sorted.Count
        if (!$Trail.Limited) {
            $index=[Collections.Generic.Dictionary[string,int]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($r in $sorted) { $index.Add("$($r.Type)|$($r.Value)",$index.Count+1) }
            foreach ($ref in $Trail.Rows) {
                $ref.EntryIndex=$index[$ref.EntryIndex]
                $ref.Type=$sorted[$ref.EntryIndex-1].Type
            }
            $Trail.Rows=$Trail.Rows.ToArray()
            $Trail.Lists=$Trail.Lists.ToArray()
        }
    }
    [pscustomobject]@{
        Evidence=$sorted
        History=$changes.ToArray()
        Summary=[pscustomobject]@{ReportedEntries=$evidence.Count;ChangeEvents=$events;ChangeFieldsShown=$changes.Count
            HistoricalOnly=@($evidence | Where-Object Assessment -eq 'Historical only').Count
            MultipleStores=@($evidence | Where-Object Assessment -eq 'Multiple stores').Count}
    }
}
