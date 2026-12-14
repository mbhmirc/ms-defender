# Declarative section and identity definitions are also embedded in the offline
# dashboard. Compare observed configuration independently from archive metadata.
function Get-ConfigurationSection($Report,[string]$Path) {
    $section=$Report
    foreach ($name in $Path.Split('.')) {
        if ($null -eq $section) {return}
        if ($section -is [Collections.IDictionary]) { $section=$section[$name] }
        elseif ($section.PSObject.Properties[$name]) { $section=$section.$name }
        else { return }
    }
    return ,$section
}

function Get-ExclusionListSource($Report,[string]$Key) {
    $sources=Get-ConfigurationSection $Report 'ExclusionDiscovery.ListSources'
    if ($null -ne $sources) { $source=Get-ConfigurationSection $sources $Key }
    else { $source=Get-ConfigurationSection $Report 'ExclusionDiscovery.Source' }
    if ($source -isnot [string]) { return $null }
    $source=$source.Trim()
    if ($null -eq $sources) {
        # Older CAB fallbacks projected empty arrays even for missing keys.
        # They did not identify an independent source for the IP list.
        if ($Key -eq 'IpAddresses' -and $source -ne 'Get-MpPreference') { return $null }
        if ($source -eq 'CAB-MpRegistry.txt' -and -not (Get-Prop (Get-Prop $Report ExclusionDiscovery) $Key)) { return $null }
    }
    if (-not $source -or $source -in 'none','CAB-MPLog','Hidden','Unknown','Unavailable','Redacted','Not reported') { return $null }
    $source
}

function Get-ComparableExclusions($Report,[string]$Key) {
    if ((Get-Prop (Get-Prop $Report ReportMetadata) Redacted) -or -not (Get-ExclusionListSource $Report $Key)) { return }
    $list=Get-ConfigurationSection $Report "ExclusionDiscovery.$Key"
    if ($list -isnot [array]) { return }
    foreach ($item in $list) {
        if ($item -isnot [string] -or -not $item.Trim() -or
            ($Key -eq 'Extensions' -and -not $item.Trim().TrimStart('.'))) { return }
    }
    return ,$list
}

function Get-ConfigurationSource($Item,[string]$Area) {
    if ($Area -eq 'CAB settings') {
        $label=Get-Prop $Item Source
        if ($label -is [string] -and $label.Trim() -and $label.Trim() -ne 'Unknown') { return $label.Trim() }
    }
    if ($Area -eq 'Exclusion origins') {
        $parts=@(foreach ($p in 'ListConfiguredBy','EntryConfiguredBy','RegistryStores') {
            $s=Get-Prop $Item $p
            if ($s -isnot [string] -or -not $s.Trim() -or $s.Trim() -eq 'Unknown') {continue}
            $kind=switch ($p) { ListConfiguredBy {'List'} EntryConfiguredBy {'Entry'} RegistryStores {'Registry'} }
            "$kind - $($s.Trim())"
        })
        if ($parts.Count) {return ($parts -join ' | ')}
    }
}

# A single rules file says nothing about group presence. A descriptor can
# legitimately have multiple values. Compare members by ID, never by file order.
function Get-DeviceConfigurationRows($Policy,$Section) {
    if ((Get-Prop $Section RequiresModel) -and (Get-Prop $Policy AccessModel) -ne 1) {return}
    $part=$Section.Part
    $owner=if ($part -in 'Groups','Descriptors') {'Groups'} else {'Rules'}
    $collected=Get-Prop $Policy ($owner+'Collected')
    $parents=Get-ConfigurationSection $Policy $owner
    $members=Get-ConfigurationSection $Policy $part
    if ($members -isnot [array] -or $parents -isnot [array] -or $collected -eq $false -or
        ($null -eq $collected -and -not $parents.Count)) { return }
    if ($part -eq 'Descriptors') { return ,$members }
    $lists=@(Get-Prop $Section Lists)
    $rows=[Collections.Generic.List[object]]::new()
    foreach ($member in $members) {
        foreach ($field in $Section.Fields) {
            $value=Get-ConfigurationSection $member $field
            if ($field -in $lists) {
                if ($value -isnot [array] -or @($value|Where-Object {$_ -isnot [string]}).Count) { $value=$null }
                elseif ($value.Count) { $value=(@($value|Sort-Object -Unique) -join ', ') }
                else { $value='No references' }
            } elseif ($null -eq $value -or ($value -is [string] -and $value -eq '')) { continue }
            $row=@{Setting=$field;Value=$value}
            foreach ($key in $Section.Keys) { $row[$key]=Get-Prop $member $key }
            $rows.Add($row)
        }
    }
    return ,$rows.ToArray()
}

function Get-ConfigurationIndex($Report,$Section) {
    $name=Get-Prop $Section Name
    $field=Get-Prop $Section Field
    $include=Get-Prop $Section Include
    $alternate=Get-Prop $Section Fallback
    $area=$Section.Area
    $data=Get-ConfigurationSection $Report $Section.Path
    if ($null -eq $data -and $alternate) { $data=Get-ConfigurationSection $Report $alternate }
    if ($null -ne $data -and (Get-Prop $Section Part)) { $data=Get-DeviceConfigurationRows $data $Section }
    if ($null -eq $data -or ((Get-Prop $Section Detailed) -and (Get-Prop (Get-Prop $Report Endpoint) Detailed) -eq $false)) {return}
    if ($name) {
        if ($data -isnot [array]) { return }
        $statePath=Get-Prop $Section StatePath
        if ($statePath) {
            $state=Get-ConfigurationSection $Report $statePath
            if ($state -ne 'Aligned' -and ($null -ne $state -or ($area -eq 'Rule exceptions' -and -not $data.Count))) { return }
        }
    } else {
        $data=@(if ($data -is [Collections.IDictionary]) {
            foreach ($k in $data.Keys) { [pscustomobject]@{Setting=$k;Value=$data[$k]} }
        } elseif ($data -is [pscustomobject]) {
            foreach ($p in $data.PSObject.Properties) { [pscustomobject]@{Setting=$p.Name;Value=$p.Value} }
        })
    }
    $values=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $data) {
        if ($null -eq $item) {continue}
        if ($area -eq 'Exclusion origins' -and (Get-Prop $item Assessment) -eq 'Historical only') {continue}
        if (-not $name) {
            $label=$item.Setting
            if ($include -and $label -notin $include) {continue}
            $raw=$item.Value
            $parts=@()
        } else {
            $label=if ($name -eq '@') { $item } else { Get-Prop $item $name }
            $raw=if ($field) { Get-ConfigurationSection $item $field } else { 'Reported' }
            $parts=@(foreach ($key in $Section.Keys) { [string](Get-Prop $item $key) })
        }
        if ($label -isnot [string] -or -not $label.Trim()) {continue}
        $label=$label.Trim()
        $id="$($label.Length)#$label"
        foreach ($part in $parts) { $id+="$($part.Length)#$part" }
        if (-not $values.ContainsKey($id)) {
            $values[$id]=[pscustomobject]@{
                Setting=$label;Key=(@($parts|Where-Object {$_}) -join ' / ')
                Values=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                Sources=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                Omitted=$false
            }
        }
        $entry=$values[$id]
        $source=Get-ConfigurationSource $item $area
        if ($source) { [void]$entry.Sources.Add($source) }
        # A summary count, omitted text or a non-scalar cannot prove equality.
        if ($null -eq $raw -or $raw -is [array] -or $raw -is [pscustomobject] -or $raw -is [Collections.IDictionary] -or
            ($raw -is [string] -and ($raw -match '^(?:Unknown|Unavailable|Value omitted|\d+ items|\d+ readable, \d+ unsupported)?$' -or
                ($area -eq 'CAB settings' -and $raw -notmatch '^(true|false|-?[0-9]{1,14}|0x[0-9a-f]{1,16})$')))) {
            $entry.Omitted=$true
        } else {
            $encoded=ConvertTo-Json -InputObject $raw -Compress
            # Match JSON.stringify for text. Consume escaped backslashes in pairs
            # so a literal path component like \u0026 cannot turn into an ampersand.
            if ($raw -is [string] -and $encoded.Contains('\u')) {
                $encoded=[regex]::Replace($encoded,'\\\\|\\u(002[67]|003[cCeE]|0085|202[89])',{
                    param($m)
                    if ($m.Groups[1].Success) {return [char][Convert]::ToInt32($m.Groups[1].Value,16)}
                    return $m.Value
                })
            }
            [void]$entry.Values.Add($encoded)
        }
    }
    return $values
}

function Get-DefenderConfigurationReview($Baseline,$Current) {
    $coverage=[Collections.Generic.List[object]]::new()
    $changes=[Collections.Generic.List[object]]::new()
    $rules=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Configuration.json') -Raw -Encoding UTF8|ConvertFrom-Json
    if ((Get-Prop (Get-Prop $Baseline ReportMetadata) Redacted) -or (Get-Prop (Get-Prop $Current ReportMetadata) Redacted)) { $rules=@() }
    function Format-ObservedSet($Set) {
        if ($Set.Count -eq 0) {return $null}
        $v=[string[]]@($Set)
        [array]::Sort($v,[StringComparer]::Ordinal)
        $v -join ' / '
    }
    foreach ($spec in $rules) {
        $left=Get-ConfigurationIndex $Baseline $spec
        $right=Get-ConfigurationIndex $Current $spec
        if ($null -eq $left -and $null -eq $right) {continue}
        $status=if ($null -eq $left) {'Current only'} elseif ($null -eq $right) {'Baseline only'} else {'Both'}
        $shared=0
        $unknown=0
        $start=$changes.Count
        if ($status -eq 'Both') {
            $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $ids.UnionWith($left.Keys)
            $ids.UnionWith($right.Keys)
            foreach ($id in $ids) {
                $a=$left[$id]
                $b=$right[$id]
                $item=if ($a) {$a} else {$b}
                $state=$null
                if (-not $a) { $state='Current only' }
                elseif (-not $b) { $state='Baseline only' }
                else {
                    $shared++
                    $conflict=($a.Values.Count -gt 1 -or $b.Values.Count -gt 1) -and -not (Get-Prop $spec Multiple)
                    $unknownValue=$a.Omitted -or $b.Omitted
                    if ($conflict -or $unknownValue) { $unknown++ }
                    $valueChanged=-not $a.Values.SetEquals($b.Values) -or $a.Omitted -ne $b.Omitted
                    $sourceChanged=-not $a.Sources.SetEquals($b.Sources)
                    if (-not ($valueChanged -or $sourceChanged)) {continue}
                    $state=if ($conflict) { 'Conflicting observations' }
                        elseif ($valueChanged -and $unknownValue) { 'Value coverage changed' }
                        elseif ($sourceChanged -and $valueChanged -and $a.Sources.Count -and $b.Sources.Count) { 'Value and source changed' }
                        elseif ($valueChanged) { 'Value changed' }
                        elseif (-not $a.Sources.Count -or -not $b.Sources.Count) { 'Source coverage changed' }
                        else { 'Source label changed' }
                }
                $changes.Add([pscustomobject]@{
                    Area=$spec.Area;Setting=$item.Setting;Key=$item.Key;State=$state
                    Baseline=if ($a) {Format-ObservedSet $a.Values} else { $null }
                    Current=if ($b) {Format-ObservedSet $b.Values} else { $null }
                    BaselineSource=if ($a) {Format-ObservedSet $a.Sources} else { $null }
                    CurrentSource=if ($b) {Format-ObservedSet $b.Sources} else { $null }
                })
            }
        }
        $coverage.Add([pscustomobject]@{
            Area=$spec.Area;Status=$status
            Baseline=if ($null -ne $left) {$left.Count} else { $null }
            Current=if ($null -ne $right) {$right.Count} else { $null }
            Shared=$shared;Unresolved=$unknown;Differences=$changes.Count-$start
        })
    }
    [pscustomobject]@{Coverage=$coverage.ToArray();Changes=@($changes|Sort-Object Area,Setting,Key)}
}

# Count multiplicity across samples without copying raw log lines or file
# inventories into the comparison. Encode boundaries and types in each key.
function Compare-DefenderEvidenceSets($Baseline,$Current,$Rules) {
    if ((Get-Prop (Get-Prop $Baseline ReportMetadata) Redacted) -or (Get-Prop (Get-Prop $Current ReportMetadata) Redacted)) {return}
    foreach ($rule in $Rules) {
        $path='CABIntelligence.'+$rule.Path
        $before=Get-ConfigurationSection $Baseline $path
        $after=Get-ConfigurationSection $Current $path
        $hasLeft=$before -is [array]
        $hasRight=$after -is [array]
        if (-not ($hasLeft -or $hasRight)) {continue}
        $status=if (-not $hasLeft) {'Current only'} elseif (-not $hasRight) {'Baseline only'} else {'Both'}
        $shared=$null
        if ($status -eq 'Both') {
            $shared=0
            $counts=[Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
            $builder=[Text.StringBuilder]::new()
            foreach ($side in 0,1) {
                if ($side) {$rows=$after} else {$rows=$before}
                foreach ($row in $rows) {
                    if ($null -eq $row) {continue}
                    [void]$builder.Clear()
                    foreach ($name in $rule.Fields) {
                        $v=$null
                        if ($name -eq '@') {$v=$row}
                        elseif ($row.PSObject.Properties[$name]) {$v=$row.$name}
                        if ($null -eq $v) { [void]$builder.Append('-');continue }
                        $t=if ($v -is [string]) {'s'} elseif ($v -is [bool]) {'b'} else {'n'}
                        $value=[string]$v
                        [void]$builder.Append($t).Append($value.Length).Append('#').Append($value)
                    }
                    $key=$builder.ToString()
                    if (-not $side) {
                        if ($counts.ContainsKey($key)) { $counts[$key]++ } else { $counts[$key]=1 }
                    } elseif ($counts.ContainsKey($key) -and $counts[$key] -gt 0) {
                        $shared++
                        $counts[$key]--
                    }
                }
            }
        }
        [pscustomobject]@{
            Path=$rule.Path;Title=$rule.Title;Status=$status
            Baseline=if ($hasLeft) {$before.Count} else {$null}
            Current=if ($hasRight) {$after.Count} else {$null}
            Shared=$shared
            BaselineOnly=if ($null -ne $shared) {$before.Count-$shared} else {$null}
            CurrentOnly=if ($null -ne $shared) {$after.Count-$shared} else {$null}
        }
    }
}
