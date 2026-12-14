# On PowerShell 7 before -DateKind, ConvertFrom-Json interprets even
# network names as dates. Recover their literal strings from the original
# JSON only when such a conversion occurred.
function Restore-DevicePolicyText([string]$Text,[string]$Section,$Policy) {
    $document=$null
    try {
        foreach ($part in 'Sources','Groups','Descriptors','Rules','Entries','Conditions') {
            $rows=$Policy.$part
            for ($i=0;$i -lt $rows.Count;$i++) {
                foreach ($field in $rows[$i].PSObject.Properties) {
                    if ($field.Value -isnot [datetime]) {continue}
                    if (-not $document) {
                        $document=[System.Text.Json.JsonDocument]::Parse($Text)
                        $node=$document.RootElement.GetProperty($Section).GetProperty('DeviceControlPolicy')
                    }
                    $field.Value=$node.GetProperty($part)[$i].GetProperty($field.Name).GetString()
                }
            }
        }
    } finally { if ($document) { $document.Dispose() } }
}

# Saved policy graphs must preserve row relationships, order, masks and
# source bindings before an interactive projection can rely on them.
function Assert-DevicePolicyEvidence($Policy,$Report,[bool]$FromArchive) {
    Set-StrictMode -Version Latest
    $ErrorActionPreference='Stop'
    function Test-PolicyCount($Value,[long]$Limit=100000) {
        ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0 -and $Value -le $Limit
    }
    function Confirm-PolicyKey($Value) {
        if ($Value -isnot [string] -or $Value -cnotmatch '\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z' -or
            $Value -eq '00000000-0000-0000-0000-000000000000') {throw 'Expected one canonical identifier.'}
    }
    function Confirm-PolicyStrings($Row,$Fields) {
        foreach ($field in $Fields) {
            $s=$Row.$field
            if ($null -ne $s -and ($s -isnot [string] -or $s.Length -gt 2048)) {throw 'Expected policy text.'}
        }
    }
    function Confirm-PolicyIds($Values) {
        if ($Values -isnot [array] -or $Values.Count -gt 100000) {throw 'Expected identifiers.'}
        foreach ($value in $Values) {
            Confirm-PolicyKey $value
        }
    }
    function Confirm-PolicyLink($Row,$Parent) {
        if ($Row.SourceFile -isnot [string] -or $Row.SourceHash -isnot [string] -or
            $Row.SourceHash -cnotmatch '\A[0-9A-F]{64}\z' -or -not $sources.ContainsKey($Row.SourceHash) -or
            -not [object]::Equals($sources[$Row.SourceHash],$Row.SourceFile) -or
            ($Parent -and $Parent.SourceHash -cne $Row.SourceHash)) {throw 'Invalid source link.'}
    }
    if (-not (Test-PolicyCount $Policy.AccessModel 1) -or $Policy.AccessModel -ne 1 -or
        -not (Test-PolicyCount $Policy.Unparsed) -or -not (Test-PolicyCount $Policy.MissingGroups) -or
        $Policy.GroupsCollected -isnot [bool] -or $Policy.RulesCollected -isnot [bool]) {throw 'Unexpected policy model.'}
    foreach ($part in 'Sources','Groups','Descriptors','Rules','Entries','Conditions') {
        $rows=$Policy.$part
        if ($rows -isnot [array] -or $rows.Count -gt 100000) {throw 'Unexpected policy data.'}
    }
    if (-not ($Policy.Groups.Count+$Policy.Rules.Count) -or -not $Policy.Sources.Count -or $Policy.Sources.Count -gt 2 -or
        ($Policy.Groups.Count -and -not $Policy.GroupsCollected) -or ($Policy.Rules.Count -and -not $Policy.RulesCollected) -or
        $Policy.Descriptors.Count -gt 10000 -or $Policy.Conditions.Count -gt 10000) {throw 'Missing policy coverage.'}
    $modes='MatchAll','MatchAny','MatchExcludeAll','MatchExcludeAny'
    $sources=@{}
    $default=$null
    $conflict=$false
    $hasGroups=$false
    $hasRules=$false
    foreach ($source in $Policy.Sources) {
        if ($source.SourceHash -isnot [string] -or $source.SourceHash -cnotmatch '\A[0-9A-F]{64}\z' -or
            $source.SourceFile -isnot [string] -or -not $source.SourceFile -or
            -not (Test-PolicyCount $source.Documents 2) -or -not $source.Documents -or
            -not (Test-PolicyCount $source.DecodingLayers 2) -or $source.DefaultConflict -isnot [bool]) {throw 'Invalid policy source.'}
        if ($source.GroupDocument -isnot [bool] -or $source.RuleDocument -isnot [bool] -or
            $source.Documents -ne ([int]$source.GroupDocument+[int]$source.RuleDocument) -or
            -not (Test-PolicyCount $source.GroupCount) -or -not (Test-PolicyCount $source.RuleCount) -or
            (-not $source.GroupDocument -and $source.GroupCount) -or (-not $source.RuleDocument -and $source.RuleCount) -or
            @($Policy.Groups | Where-Object SourceHash -CEQ $source.SourceHash).Count -ne $source.GroupCount -or
            @($Policy.Rules | Where-Object SourceHash -CEQ $source.SourceHash).Count -ne $source.RuleCount) {throw 'Inconsistent source coverage.'}
        $hasGroups=$hasGroups -or $source.GroupDocument
        $hasRules=$hasRules -or $source.RuleDocument
        $sources.Add($source.SourceHash,$source.SourceFile)
        if ($null -ne $source.ReportedDefault) {
            if ($source.DefaultConflict -or $source.ReportedDefault -isnot [string] -or
                $source.ReportedDefault -cnotin 'DefaultAllow','DefaultDeny') {throw 'Invalid default statement.'}
            if ($default -and $default -cne $source.ReportedDefault) { $conflict=$true }
            $default=$source.ReportedDefault
        }
        if ($source.DefaultConflict) { $conflict=$true }
        if ($FromArchive) {
            $matching=@($Report.CABIntelligence.Manifest.Files | Where-Object { $_.File -ceq $source.SourceFile -and $_.Sha256 -ceq $source.SourceHash })
            if ($matching.Count -ne 1) {throw 'Missing policy member.'}
        }
    }
    if (-not $FromArchive -and -not [object]::Equals($Report.ReportMetadata.SourceSha256,$Policy.Sources[0].SourceHash)) {throw 'Invalid primary source.'}
    if ($hasGroups -ne $Policy.GroupsCollected -or $hasRules -ne $Policy.RulesCollected) {throw 'Unexpected document coverage.'}
    if ($conflict) { $default=$null }
    if (-not [object]::Equals($default,$Policy.DefaultEnforcement)) {throw 'Contradictory defaults.'}
    $unparsed=[int]$conflict
    $groups=@{}
    $described=@{}
    foreach ($g in $Policy.Groups) {
        Confirm-PolicyKey $g.GroupId
        Confirm-PolicyStrings $g @('Name','MatchType')
        Confirm-PolicyLink $g $null
        if ($g.Supported -isnot [bool] -or -not (Test-PolicyCount $g.Properties 10000) -or $g.Type -isnot [string] -or $g.Type.Length -gt 2048 -or
            ($g.Supported -and (-not $g.Properties -or $g.MatchType -cnotin $modes))) {throw 'Invalid group.'}
        if (-not $g.Supported) { $unparsed++ }
        $groups.Add($g.GroupId,$g)
        $described.Add($g.GroupId,0)
    }
    foreach ($p in $Policy.Descriptors) {
        Confirm-PolicyKey $p.GroupId
        $g=$groups[$p.GroupId]
        if (-not $g -or -not [object]::Equals($p.Group,$g.Name) -or $p.Supported -isnot [bool] -or
            $p.Property -isnot [string] -or ($p.Supported -and ($p.Value -isnot [string] -or $p.Value.Length -gt 1024 -or
            -not (Test-DevicePolicyDescriptor $g.Type $p.Property $p.Value))) -or
            (-not $p.Supported -and ($g.Supported -or $null -ne $p.Value))) {throw 'Invalid descriptor.'}
        $described[$p.GroupId]++
    }
    foreach ($g in $Policy.Groups) {
        if ($described[$g.GroupId] -ne $g.Properties) {throw 'Descriptor count differs.'}
    }
    $rules=@{}
    $missing=@{}
    $paramsByRule=@{}
    foreach ($r in $Policy.Rules) {
        Confirm-PolicyKey $r.RuleId
        Confirm-PolicyStrings $r @('Name')
        Confirm-PolicyLink $r $null
        if (-not (Test-PolicyCount $r.Entries) -or $r.ScopeKnown -isnot [bool] -or
            ($r.ScopeKnown -and -not $r.Included.Count)) {throw 'Invalid rule.'}
        if (-not $r.ScopeKnown) { $unparsed++ }
        foreach ($list in 'Included','Excluded','Parameters','Unresolved') { Confirm-PolicyIds $r.$list }
        foreach ($ref in ($r.Included+$r.Excluded)) {
            if ($r.ScopeKnown -and $groups.ContainsKey($ref) -and $groups[$ref].Type -cne 'Device') {throw 'Invalid group type in rule scope.'}
        }
        $absent=@(($r.Included+$r.Excluded+$r.Parameters) | Where-Object { -not $groups.ContainsKey($_) } | Sort-Object -Unique)
        if (($absent -join ',') -cne ($r.Unresolved -join ',')) {throw 'Unresolved groups differ.'}
        foreach ($ref in $absent) { $missing[$ref]=$true }
        $rules.Add($r.RuleId,$r)
        $paramsByRule.Add($r.RuleId,[Collections.Generic.HashSet[string]]::new())
    }
    if ($missing.Count -ne $Policy.MissingGroups) {throw 'Missing group count differs.'}
    $rights='Disk read','Disk write','Disk execute','File read','File write','File execute','Print'
    $entries=@{}
    $conditions=@{}
    $index=0
    foreach ($r in $Policy.Rules) {
        for ($order=1;$order -le $r.Entries;$order++) {
            $e=$Policy.Entries[$index++]
            Confirm-PolicyLink $e $r
            Confirm-PolicyKey $e.EntryId
            Confirm-PolicyKey $e.RuleId
            Confirm-PolicyStrings $e @('Action','Sid','ComputerSid','Options','ConditionMode')
            Confirm-PolicyIds $e.ParameterGroups
            if ($e.RuleId -cne $r.RuleId -or -not [object]::Equals($e.Rule,$r.Name) -or
                -not (Test-PolicyCount $e.Order) -or $e.Order -ne $order -or $e.EntryKnown -isnot [bool] -or
                $e.Restricted -isnot [bool] -or -not (Test-PolicyCount $e.ConditionCount 10000)) {throw 'Invalid entry.'}
            if (-not (Test-PolicyCount $e.AccessMask 4294967295) -or -not (Test-PolicyCount $e.UnknownBits 4294967295) -or
                ($e.AccessMask -band (-bnot 127L)) -ne $e.UnknownBits -or $e.Operations -isnot [array]) {throw 'Invalid mask.'}
            $ops=@(for ($i=0;$i -lt 7;$i++) { if ($e.AccessMask -band (1 -shl $i)) { $rights[$i] } })
            if ($ops.Count -ne $e.Operations.Count) {throw 'Invalid rights count.'}
            for ($n=0;$n -lt $ops.Count;$n++) {
                if (-not [object]::Equals($ops[$n],$e.Operations[$n])) {throw 'Invalid right.'}
            }
            if ($e.EntryKnown) {
                if (-not $e.AccessMask -or $e.UnknownBits -or $e.Action -cnotin 'Allow','Deny','AuditAllowed','AuditDenied' -or
                    ($e.ConditionCount -and $e.ConditionMode -cnotin $modes) -or (-not $e.ConditionCount -and $null -ne $e.ConditionMode) -or
                    $e.Restricted -ne [bool]($e.Sid -or $e.ComputerSid -or $e.ConditionCount)) {throw 'Invalid action or condition.'}
                if ($null -ne $e.Options) {
                    $valid=switch ($e.Action) { AuditAllowed { '0','1','2' } AuditDenied { '0','1','2','3' } default { '0','4' } }
                    if ($e.Options -isnot [string] -or $e.Options -notin $valid) {throw 'Unknown entry option.'}
                }
                foreach ($id in $e.Sid,$e.ComputerSid) {
                    if ($null -ne $id -and -not (Test-DeviceIdentity $id)) {throw 'Invalid identity.'}
                }
            } else { $unparsed++ }
            $entries.Add($e.EntryId,$e)
            $conditions.Add($e.EntryId,[Collections.Generic.List[string]]::new())
            foreach ($ref in $e.ParameterGroups) { [void]$paramsByRule[$e.RuleId].Add($ref) }
        }
        if ($r.Parameters.Count -ne $paramsByRule[$r.RuleId].Count -or
            -not $paramsByRule[$r.RuleId].SetEquals([string[]]$r.Parameters)) {throw 'Parameter group set differs.'}
    }
    if ($index -ne $Policy.Entries.Count -or $unparsed -ne $Policy.Unparsed) {throw 'Entry or coverage count differs.'}
    $index=0
    foreach ($e in $Policy.Entries) {
        for ($order=1;$order -le $e.ConditionCount;$order++) {
            $c=$Policy.Conditions[$index++]
            Confirm-PolicyLink $c $e
            Confirm-PolicyKey $c.RuleId
            Confirm-PolicyKey $c.EntryId
            Confirm-PolicyStrings $c @('Type','MatchType')
            Confirm-PolicyIds $c.GroupIds
            if ($c.RuleId -cne $e.RuleId -or $c.EntryId -cne $e.EntryId -or -not (Test-PolicyCount $c.Order) -or
                $c.Order -ne $order -or $c.Supported -isnot [bool] -or ($e.EntryKnown -and -not $c.Supported) -or
                ($c.Supported -and ($c.Type -cnotin 'Network','File','VPNConnection','PrintJob' -or
                $c.MatchType -cnotin $modes -or -not $c.GroupIds.Count))) {throw 'Invalid parameter condition.'}
            foreach ($ref in $c.GroupIds) {
                if ($c.Supported -and $groups.ContainsKey($ref) -and $groups[$ref].Type -cne $c.Type) {throw 'Invalid parameter group type.'}
                $conditions[$e.EntryId].Add($ref)
            }
        }
        if (($e.ParameterGroups -join ',') -cne ($conditions[$e.EntryId] -join ',')) {throw 'Entry conditions differ.'}
    }
    if ($index -ne $Policy.Conditions.Count) {throw 'Unexpected condition count.'}
}
