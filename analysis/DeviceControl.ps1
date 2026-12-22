# Windows Device Control. Project policy statements and their original order
# without consulting the reviewing host, mounted devices, AD or Entra ID.
function Get-DevicePolicyDocument([string]$Xml) {
    if ($Xml.Length -gt 4MB) { throw 'Device policy XML exceeds 4 MiB.' }
    $options=New-PolicyXmlSettings
    $doc=[Xml.XmlDocument]::new()
    $doc.XmlResolver=$null
    # Bound depth and count before constructing a DOM for structural queries.
    for ($pass=0;$pass -lt 2;$pass++) {
        $inputText=[IO.StringReader]::new($Xml)
        $reader=[Xml.XmlReader]::Create($inputText,$options)
        try {
            if ($pass) { $doc.Load($reader) }
            else {
                $count=0
                while ($reader.Read()) {
                    if ($reader.Depth -gt 16 -or ++$count -gt 100000) { throw 'Device policy XML exceeds structural limits.' }
                    if ($reader.NamespaceURI) { throw 'Unexpected policy namespace.' }
                }
            }
        } finally { $reader.Dispose();$inputText.Dispose() }
    }
    $doc.DocumentElement
}

function Read-DevicePolicySource([string]$Path,[string]$SourceFile,[string]$SourceHash) {
    $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 32MB) { throw 'Expected a policy file or log of at most 32 MiB.' }
    $stream=$file.OpenRead()
    try {
        $hash=(Get-FileHash -InputStream $stream -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($SourceHash -and $SourceHash -ne $hash) { throw 'Device policy source digest mismatch.' }
        $stream.Position=0
        $raw=Read-DefenderBoundedText $stream 32MB
    } finally { $stream.Dispose() }
    $parts=[Collections.Generic.List[object]]::new()
    $depth=0
    $defaults=@()
    $ambiguousDefault=$false
    if ($file.Extension -eq '.xml') {
        $parts.Add((Get-DevicePolicyDocument $raw))
    } else {
        # Only unwrap the outer log encoding. Stop before decoding legitimate
        # XML text such as &amp; and escaped user-visible rule names.
        while ($depth -lt 2 -and $raw -notmatch '<(?:PolicyGroups|PolicyRules|Groups|Rules)\b' -and
            $raw -match '&(?:amp;)?lt;(?:PolicyGroups|PolicyRules|Groups|Rules)\b') {
            $raw=[Net.WebUtility]::HtmlDecode($raw)
            $depth++
        }
        if ($raw -match '<!DOCTYPE|<!ENTITY|&(?:amp;)?lt;(?:PolicyGroups|PolicyRules|Groups|Rules)\b') { throw 'Unsupported or ambiguous device policy encoding.' }
        $outside=[Text.StringBuilder]::new()
        $pattern=[regex]'<(PolicyGroups|PolicyRules|Groups|Rules)(?=[\s/>]|$)(\s*/>)?'
        $pos=0
        $seen=@{}
        $blocks=0
        while ($pos -lt $raw.Length) {
            $match=$pattern.Match($raw,$pos)
            if (-not $match.Success) { break }
            $name=$match.Groups[1].Value
            $last='</'+$name+'>'
            if ($match.Groups[2].Success) { $last=$match.Value;$end=$match.Index }
            else { $end=$raw.IndexOf($last,$match.Index,[StringComparison]::Ordinal) }
            if ($end -lt 0 -or $end-$match.Index -gt 4MB -or ++$blocks -gt 100) { throw 'Incomplete or excessive device policy fragments.' }
            [void]$outside.Append($raw,$pos,($match.Index-$pos)).Append(' [policy XML] ')
            $pos=$end+$last.Length
            $block=$raw.Substring($match.Index,$pos-$match.Index)
            $key=if ($name -in 'PolicyRules','Rules') { 'Rules' } else { 'Groups' }
            if ($seen.ContainsKey($key)) {
                if ($seen[$key] -cne $block) { throw 'Multiple device policy snapshots. Import each snapshot separately.' }
                continue
            }
            $seen[$key]=$block
            $parts.Add((Get-DevicePolicyDocument $block))
        }
        [void]$outside.Append($raw,$pos,($raw.Length-$pos))
        # Only a standalone statement outside XML can supply the fallback.
        # Neither text in a policy name nor an incomplete default is evidence.
        $settings=[Collections.Generic.HashSet[string]]::new()
        foreach ($item in [regex]::Matches($outside.ToString(),'(?im)^[ \t]*Default[ \t]*Enforcement[ \t]*[:=][ \t]*([^\r\n]*)')) {
            switch ($item.Groups[1].Value.Trim()) {
                'DefaultAllow' { [void]$settings.Add('DefaultAllow') }
                'DefaultDeny' { [void]$settings.Add('DefaultDeny') }
                default { $ambiguousDefault=$true }
            }
        }
        $defaults=@($settings)
        if ($defaults.Count -gt 1) { $ambiguousDefault=$true }
    }
    if (-not $parts.Count) { throw 'No supported device policy XML found.' }
    $source=[pscustomobject]@{
        SourceFile=if ($SourceFile) { $SourceFile } else { $file.Name }
        SourceHash=$hash;DecodingLayers=$depth;Documents=$parts.Count
        ReportedDefault=if ($defaults.Count -eq 1 -and -not $ambiguousDefault) { $defaults[0] } else { $null }
        DefaultConflict=$ambiguousDefault
        GroupDocument=$false;RuleDocument=$false;GroupCount=0;RuleCount=0
    }
    [pscustomobject]@{Source=$source;Parts=$parts.ToArray();Defaults=$defaults}
}

function Get-DevicePolicyId([string]$Text) {
    $id=[guid]::Empty
    if ($Text.Trim() -notmatch '^(?:\{[0-9a-f-]{36}\}|[0-9a-f-]{36})$' -or
        -not [guid]::TryParse($Text.Trim(),[ref]$id) -or $id -eq [guid]::Empty) { throw 'Invalid policy identifier.' }
    $id.ToString('D')
}

function Get-DevicePolicyField($Node,[string]$Name) {
    $items=$Node.SelectNodes($Name)
    if ($items.Count -gt 1) { throw 'Repeated device policy field.' }
    if ($items.Count -eq 1) {
        if ($items[0].SelectSingleNode('*') -or $items[0].InnerText.Length -gt 2048) { throw 'Invalid device policy field.' }
        return $items[0].InnerText.Trim()
    }
    # On Windows PowerShell, an empty pipeline in a property serializes as
    # {}. An explicit null preserves the distinction from a present field.
    return $null
}

function Get-DevicePolicyReference($Node) {
    if ($Node.SelectSingleNode('*|@*')) { throw 'Invalid policy group reference.' }
    Get-DevicePolicyId ($Node.InnerText.Trim() -replace '^\{\s*(.*?)\s*\}$','{$1}')
}

function Test-DevicePolicyDescriptor([string]$Kind,[string]$Property,[string]$Value) {
    if (-not $Value -or $Value -match '[\x00-\x1f]') { return $false }
    $fields=switch -CaseSensitive ($Kind) {
        Device { 'PrimaryId','VID_PID','InstancePathId','SerialNumberId','DeviceId','HardwareId','FriendlyNameId','BusId','PrinterConnectionId','VID','PID','DeviceEncryptionStateId' }
        File { 'PathId' }
        Network { 'NameId','NetworkCategoryId','NetworkDomainId' }
        VPNConnection { 'NameId','VPNConnectionStatusId','VPNServerAddressId','VPNDnsSuffixId' }
        PrintJob { 'PrintOutputFileNameId','PrintDocumentNameId' }
    }
    if ($Property -cnotin $fields) { return $false }
    switch ($Property) {
        'PrimaryId' { return $Value -in 'RemovableMediaDevices','CdRomDevices','WpdDevices','PrinterDevices' }
        'PrinterConnectionId' { return $Value -in 'USB','Network','Corporate','Universal','File','Custom','Local' }
        'NetworkCategoryId' { return $Value -in 'Public','Private','DomainAuthenticated' }
        'NetworkDomainId' { return $Value -in 'NonDomain','Domain','DomainAuthenticated' }
        'VPNConnectionStatusId' { return $Value -in 'Connected','Disconnected' }
        'DeviceEncryptionStateId' { return $Value -in 'Plain','BitlockerEncrypted' }
        'VID' { return $Value -match '^[A-F0-9]{4}$' }
        'PID' { return $Value -match '^[A-F0-9]{4}$' }
        'VID_PID' {
            # An omitted half is explicitly unrestricted. Never turn a typo
            # such as 075_1234 into an exhaustive no-match.
            if ($Value -eq '_' -or $Value -notmatch '^[A-F0-9*]*_[A-F0-9*]*$') {return $false}
            foreach ($half in $Value.Split('_')) {
                if ($half -and ($half.Replace('*','').Length -gt 4 -or ($half.Length -ne 4 -and -not $half.Contains('*')))) {return $false}
            }
        }
    }
    if ($Value.Contains('?')) {return $false}
    if ($Value.Contains('*') -and $Property -notin 'VID_PID','InstancePathId','HardwareId','DeviceId','SerialNumberId','PathId',
        'NameId','VPNServerAddressId','VPNDnsSuffixId','PrintOutputFileNameId','PrintDocumentNameId') {return $false}
    return $true
}

function Test-DeviceIdentity($Value) {
    if ($Value -isnot [string]) {return $false}
    if ($Value -match '\A[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z') {
        return $Value -ne '00000000-0000-0000-0000-000000000000'
    }
    # SID authority is 48 bits. Each subauthority is 32 bits.
    if ($Value -notmatch '\AS-1-(0|[1-9][0-9]{0,14})(?:-(?:0|[1-9][0-9]{0,9})){1,15}\z') {return $false}
    $parts=$Value.Split('-')
    if ([long]$parts[2] -gt 281474976710655L) {return $false}
    for ($i=3;$i -lt $parts.Length;$i++) { if ([long]$parts[$i] -gt 4294967295L) {return $false} }
    return $true
}

function Get-DeviceConditionMode($Node) {
    $mode=$Node.GetAttribute('MatchType')
    if (-not $Node.HasAttribute('MatchType') -and $Node.SelectNodes('*').Count -eq 1) {return 'MatchAny'}
    if ($mode -cin 'MatchAll','MatchAny','MatchExcludeAll','MatchExcludeAny') {return $mode}
    return $null
}

function Read-DefenderDevicePolicy {
    param([string]$Path,[string]$GroupPath,[string]$SourceFile,[string]$SourceHash)
    $ErrorActionPreference='Stop'
    $sources=@(
        Read-DevicePolicySource $Path $SourceFile $SourceHash
        if ($GroupPath) { Read-DevicePolicySource $GroupPath }
    )
    $groupMap=@{}
    $ruleMap=@{}
    $entryMap=@{}
    $referenced=@{}
    $groups=[Collections.Generic.List[object]]::new()
    $descriptors=[Collections.Generic.List[object]]::new()
    $rules=[Collections.Generic.List[object]]::new()
    $entries=[Collections.Generic.List[object]]::new()
    $conditions=[Collections.Generic.List[object]]::new()
    $rights='Disk read','Disk write','Disk execute','File read','File write','File execute','Print'
    $groupsCollected=$false
    $rulesCollected=$false
    $unparsed=0
    foreach ($data in $sources) {
        $src=$data.Source
        foreach ($node in $data.Parts) {
            if ($node.LocalName -cnotin 'Groups','PolicyGroups','Group','PolicyRules','PolicyRule','Rules','Rule') { throw 'Expected Windows device control XML.' }
            if ($node.LocalName -cin 'Groups','PolicyGroups','Group') { $groupsCollected=$true;$src.GroupDocument=$true }
            else { $rulesCollected=$true;$src.RuleDocument=$true }
            $single=$node.LocalName -cin 'Group','PolicyRule','Rule'
            if (-not $single -and $node.SelectSingleNode('@*|text()[normalize-space()]')) {throw 'Unexpected policy container fields.'}
            $members=if ($single) { ,$node } else { $node.SelectNodes('*') }
            foreach ($member in $members) {
                $id=Get-DevicePolicyId ($member.GetAttribute('Id'))
                $name=Get-DevicePolicyField $member 'Name'
                if ($member.LocalName -ceq 'Group' -and $node.LocalName -cnotin 'PolicyRules','Rules') {
                    if ($groupMap.ContainsKey($id)) { throw 'Duplicate device group identifier.' }
                    $src.GroupCount++
                    $type=$member.GetAttribute('Type')
                    if (-not $type) { $type='Device' }
                    $groupMap[$id]=$type
                    $mode=Get-DevicePolicyField $member 'MatchType'
                    $modeAttr=$member.GetAttribute('MatchType')
                    if ($type.Length -gt 2048 -or $modeAttr.Length -gt 2048) {throw 'Device group attribute limit reached.'}
                    if ($mode -and $modeAttr -and $mode -ne $modeAttr) { throw 'Conflicting group match modes.' }
                    if (-not $mode) { $mode=$modeAttr }
                    $props=$member.SelectNodes('DescriptorIdList/*')
                    $known=$mode -cin 'MatchAny','MatchAll','MatchExcludeAny','MatchExcludeAll' -and $props.Count -gt 0
                    if ($member.SelectNodes('DescriptorIdList').Count -ne 1 -or
                        $member.SelectSingleNode('*[not(self::Name or self::MatchType or self::DescriptorIdList)]|@*[name()!="Id" and name()!="Type" and name()!="MatchType"]|*/@*|text()[normalize-space()]|DescriptorIdList/text()[normalize-space()]')) { $known=$false }
                    foreach ($prop in $props) {
                        $v=$prop.InnerText.Trim()
                        if ($v.Length -gt 1024 -or $descriptors.Count -ge 10000) { throw 'Device descriptor limit reached.' }
                        $ok=-not $prop.SelectSingleNode('*|@*') -and (Test-DevicePolicyDescriptor $type $prop.LocalName $v)
                        if (-not $ok) { $known=$false }
                        $descriptors.Add([pscustomobject]@{
                            GroupId=$id;Group=$name;Property=$prop.LocalName
                            Value=if ($ok) { $v } else { $null };Supported=$ok
                        })
                    }
                    if (-not $known) { $unparsed++ }
                    $groups.Add([pscustomobject]@{
                        GroupId=$id;Name=$name;Type=$type;MatchType=$mode;Properties=$props.Count;Supported=$known
                        SourceFile=$src.SourceFile;SourceHash=$src.SourceHash
                    })
                    continue
                }
                if ($member.LocalName -cnotin 'PolicyRule','Rule' -or $node.LocalName -cin 'Groups','PolicyGroups') { throw 'Unexpected device policy element.' }
                if ($ruleMap.ContainsKey($id)) { throw 'Duplicate device rule identifier.' }
                $ruleMap[$id]=$true
                $src.RuleCount++
                $include=@(foreach ($g in $member.SelectNodes('IncludedIdList/GroupId')) { Get-DevicePolicyReference $g })
                $exclude=@(foreach ($g in $member.SelectNodes('ExcludedIdList/GroupId')) { Get-DevicePolicyReference $g })
                $scopeKnown=$include.Count -gt 0 -and $member.SelectNodes('IncludedIdList').Count -eq 1 -and $member.SelectNodes('ExcludedIdList').Count -le 1 -and
                    -not $member.SelectSingleNode('IncludedIdList/*[not(self::GroupId)]|ExcludedIdList/*[not(self::GroupId)]|*[not(self::Name or self::IncludedIdList or self::ExcludedIdList or self::Entry)]|@*[name()!="Id"]|*[not(self::Entry)]/@*|text()[normalize-space()]|IncludedIdList/text()[normalize-space()]|ExcludedIdList/text()[normalize-space()]')
                if (-not $scopeKnown) { $unparsed++ }
                $parameters=[Collections.Generic.HashSet[string]]::new()
                $order=0
                foreach ($entry in $member.SelectNodes('Entry')) {
                    $key=Get-DevicePolicyId ($entry.GetAttribute('Id'))
                    if ($entryMap.ContainsKey($key)) { throw 'Duplicate policy entry identifier.' }
                    $action=Get-DevicePolicyField $entry Type
                    $mask=Get-DevicePolicyField $entry AccessMask
                    if ($mask -notmatch '^\d{1,10}$' -or [long]$mask -gt 4294967295L) { throw 'Invalid device access mask.' }
                    $mask=[long]$mask
                    $bits=$mask -band (-bnot 127L)
                    $operations=@(for ($i=0;$i -lt $rights.Count;$i++) { if ($mask -band (1 -shl $i)) { $rights[$i] } })
                    $sid=Get-DevicePolicyField $entry Sid
                    $computer=Get-DevicePolicyField $entry ComputerSid
                    $options=Get-DevicePolicyField $entry Options
                    $refs=@(foreach ($g in $entry.SelectNodes('Parameters//GroupId')) { Get-DevicePolicyReference $g })
                    foreach ($ref in $refs) { [void]$parameters.Add($ref) }
                    $unknown=$entry.SelectSingleNode('*[not(self::Type or self::AccessMask or self::Options or self::Sid or self::ComputerSid or self::Parameters)]|@*[name()!="Id"]|*[not(self::Parameters)]/@*|text()[normalize-space()]')
                    $known=$action -cin 'Allow','Deny','AuditDenied','AuditAllowed' -and -not ($bits -or -not $mask -or $unknown)
                    # On Allow, 8 keeps file evidence and 16 records file information.
                    if ($entry.SelectSingleNode('Options') -and
                        (($action -ceq 'Allow' -and $options -notin '0','4','8','16') -or
                        ($action -ceq 'Deny' -and $options -notin '0','4') -or
                        ($action -ceq 'AuditAllowed' -and $options -notin '0','1','2') -or
                        ($action -ceq 'AuditDenied' -and $options -notin '0','1','2','3'))) { $known=$false }
                    foreach ($identity in $entry.SelectNodes('Sid|ComputerSid')) {
                        if (-not (Test-DeviceIdentity $identity.InnerText.Trim())) { $known=$false }
                    }
                    $blocks=$entry.SelectNodes('Parameters')
                    $conditionMode=$null
                    $conditionCount=0
                    if ($blocks.Count) {
                        $conditionMode=Get-DeviceConditionMode $blocks[0]
                        if ($blocks.Count -ne 1 -or -not $conditionMode -or $blocks[0].SelectSingleNode('@*[name()!="MatchType"]|text()[normalize-space()]')) { $known=$false }
                        foreach ($part in $entry.SelectNodes('Parameters/*')) {
                            $kind=$part.LocalName
                            $connector=Get-DeviceConditionMode $part
                            $ids=@(foreach ($g in $part.SelectNodes('descendant-or-self::GroupId')) { Get-DevicePolicyReference $g })
                            $ok=$kind -cin 'File','PrintJob','Network','VPNConnection' -and $connector -and $ids.Count -gt 0 -and
                                -not $part.SelectSingleNode('@*[name()!="MatchType"]|*[not(self::GroupId)]|text()[normalize-space()]')
                            if (-not $ok) { $known=$false }
                            $conditionCount++
                            if ($conditions.Count -ge 10000) {throw 'Device condition limit reached.'}
                            $conditions.Add([pscustomobject]@{
                                RuleId=$id;EntryId=$key;Order=$conditionCount;Type=$kind;MatchType=$connector
                                GroupIds=$ids;Supported=$ok;SourceFile=$src.SourceFile;SourceHash=$src.SourceHash
                            })
                        }
                        if (-not $conditionCount) { $known=$false }
                    }
                    if (-not $known) { $unparsed++ }
                    $order++
                    $entries.Add([pscustomobject]@{
                        RuleId=$id;Rule=$name;EntryId=$key;Order=$order;Action=$action;AccessMask=$mask
                        Operations=$operations;UnknownBits=$bits;Options=$options;Sid=$sid;ComputerSid=$computer
                        EntryKnown=$known;ConditionMode=$conditionMode;ConditionCount=$conditionCount
                        ParameterGroups=$refs;Restricted=[bool]($sid -or $computer -or $entry.SelectSingleNode('Parameters') -or $unknown)
                        SourceFile=$src.SourceFile;SourceHash=$src.SourceHash
                    })
                    $entryMap[$key]=$entries[$entries.Count-1]
                }
                $allRefs=@($include)+@($exclude)+@($parameters)
                foreach ($ref in $allRefs) { $referenced[$ref]=$true }
                $rules.Add([pscustomobject]@{
                    RuleId=$id;Name=$name;Included=$include;Excluded=$exclude;Parameters=[string[]]$parameters;Entries=$order
                    ScopeKnown=$scopeKnown;Unresolved=@();SourceFile=$src.SourceFile;SourceHash=$src.SourceHash
                })
            }
        }
    }
    if (-not ($groups.Count+$rules.Count)) { throw 'No device control rules or groups found.' }
    # Resolve kinds only after all XML documents have been collected.
    foreach ($condition in $conditions) {
        foreach ($ref in $condition.GroupIds) {
            if ($groupMap.ContainsKey($ref) -and $groupMap[$ref] -cne $condition.Type) {
                $condition.Supported=$false
                $owner=$entryMap[$condition.EntryId]
                if ($owner.EntryKnown) { $owner.EntryKnown=$false;$unparsed++ }
            }
        }
    }
    foreach ($rule in $rules) {
        foreach ($ref in ($rule.Included+$rule.Excluded)) {
            if ($rule.ScopeKnown -and $groupMap.ContainsKey($ref) -and $groupMap[$ref] -cne 'Device') {
                $rule.ScopeKnown=$false;$unparsed++
            }
        }
        $rule.Unresolved=@(($rule.Included+$rule.Excluded+$rule.Parameters) | Where-Object { -not $groupMap.ContainsKey($_) } | Sort-Object -Unique)
    }
    $defaults=@(@(foreach ($s in $sources) { $s.Defaults }) | Sort-Object -Unique)
    if ($defaults.Count -gt 1 -or @($sources|Where-Object {$_.Source.DefaultConflict}).Count) { $unparsed++;$defaults=@() }
    [pscustomobject]@{
        Sources=@($sources | ForEach-Object Source);Groups=$groups.ToArray();Descriptors=$descriptors.ToArray()
        AccessModel=1;Rules=$rules.ToArray();Entries=$entries.ToArray();Conditions=$conditions.ToArray();Unparsed=$unparsed
        GroupsCollected=$groupsCollected;RulesCollected=$rulesCollected
        MissingGroups=@($referenced.Keys | Where-Object { -not $groupMap.ContainsKey($_) }).Count
        DefaultEnforcement=if ($defaults.Count -eq 1) { $defaults[0] } else { $null }
    }
}
