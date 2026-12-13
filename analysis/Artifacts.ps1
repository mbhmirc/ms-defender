# Summaries for optional Client Analyzer scenarios. No bundled code is run.
function Get-AnalyzerScenario([string]$Path) {
    switch -Regex ($Path) {
        '(^|/)(WindowsUpdate(\.\d{8}\.\d{6}\.\d{3}\.\d{1,5})?|UpdateSessionOrchestration|NotificationUxBroker)\.etl$' { 'Windows Update';break }
        '(\bDLP/|dlpdiagnos|dlppol|nodlp|dlptrace|FileEAs)' { 'Endpoint DLP';break }
        '(^|/)(PerfReport\.txt|merged\.etl)$' { 'Antivirus performance';break }
        'CfaDiags' { 'Controlled folder access';break }
        '(\.m?dmp$|WerRegBackup)' { 'Memory diagnostics';break }
        '(\.pml$|Procmon.*csv$|Psr\.zip)' { 'Process activity';break }
        '(\.blg$|perfcounter|perfmon)' { 'Performance counters';break }
        '(\bNetTraces/|NetTrace|NetStat|\.pcap(ng)?$|\.npcap|netsh|pfirewall|wfp|Firewall)' { 'Networking';break }
        '(certvalidate|certsigner|issuerinfo|windowsproxy|urlcheck|SCHANNEL|SSL_0001|EnabledCiphers|endpoints\.txt)' { 'Connectivity and TLS';break }
        '(MDM|MdeConfigMgr|Policy-|policies\.json|gp\.htm)' { 'Policy management';break }
        '(\bDefenderAV/|(^|/)MP|\.cab$|Fltmc|NetworkProtection|WSCInfo|DeviceControl|IFEO)' { 'Defender Antivirus';break }
        '(FullSenseClient|sense.*\.evtx|wdatp|RegOnboard|RegOffboard)' { 'Sensor';break }
        '\.etl$' { 'Performance tracing';break }
        default { 'System and baseline' }
    }
}

function Get-AnalyzerOptions([string]$Path) {
    $labels=[ordered]@{
        n='Network trace'; w='Windows Filtering Platform'
        h='General performance'; l='Performance counters'; c='Process activity'; b='Boot activity'
        i='Network diagnostics'; e='Antivirus client tracing'; a='Antivirus performance'
        v='Verbose antivirus tracing'; t='DLP tracing'; q='DLP checks'; cfa='Controlled folder access'
        d='Process dump'; z='System dump preparation'; k='Crash diagnostics'
        o='Onboarding connectivity'; g='Regional connectivity'; r='Non-interactive'; m='Duration'
    }
    # Normalise short switches, aliases and the full parameter names in the
    # package. Never retain their values, which may include tenant paths.
    $aliases=@{
        netTrace='n';wfp='w';wfpTrace='w';wprpTraceL='l';wprpTraceH='h';AppCompatC='c'
        CrashDumpD='d';NetTraceI='i';BootTraceB='b';WDPerfTraceA='a';WDLiteTraceE='e'
        WDVerboseTraceV='v';DlpT='t';DlpQ='q';FullCrashDumpZ='z';RemoteRun='r'
        MinutesToRun='m';NotMyFault='k';OnboardingScriptPath='o';Geo='g';GeoRegion='g';DoCfaDiagnostics='cfa'
    }
    $inArgs=$false
    $lines=0
    $seen=@{}
    # Windows PowerShell can leave the ReadLines handle open on early exit.
    $reader=Open-DefenderText $Path
    try {
        while ($null -ne ($raw=$reader.ReadLine())) {
            $line=$raw.Replace("`0",'').Trim()
            if ($line -match 'MDE CommandLine usage information') { $inArgs=$true;continue }
            if (-not $inArgs) {continue}
            if ($line -match '^#{3}|^\d{4}-\d\d-\d\dT') { break }
            if (++$lines -gt 100) { break }
            if ($line -match '^-([A-Za-z]+)(?:$|[\s:])') {
                $flag=$Matches[1].ToLowerInvariant()
                if ($aliases.ContainsKey($flag)) { $flag=$aliases[$flag] }
                if ($labels.Contains($flag) -and -not $seen[$flag]) {
                    $seen[$flag]=$true
                    [pscustomobject]@{Option='-'+$flag;Scenario=$labels[$flag];Evidence='Recorded command options'}
                }
            }
        }
    } finally { $reader.Dispose() }
}

# Analyzer -a writes a formatted table, not a raw trace. Only accept complete
# top-level numeric columns with explicit units. Never reconstruct wrapped paths.
function Read-AnalyzerPerformanceText {
    param([string]$Path,[string]$Member,[string]$Digest,[int]$Limit=5000)
    $reader=Open-DefenderText $Path
    try {
        $section=$null
        $active=$false
        $ranks=@{}
        $total=0
        $ms='(\d{1,9}(?:[.,]\d{1,4})?)ms'
        $aggregate='^\s*(\d{1,10})\s+'+(@($ms,$ms,$ms,$ms,$ms) -join '\s+')+'(?:\s|$)'
        $scan='^(RealTimeScan|OnDemandScan|FileScan|ProcessScan)\s+'+$ms+'(?:\s|$)'
        $culture=[cultureinfo]::InvariantCulture
        while ($null -ne ($line=$reader.ReadLine())) {
            $line=$line.Replace([string][char]0,'').TrimEnd()
            if (-not $line) { continue }
            if ($line -match '^Top(Files|Paths|Processes|Extensions|Scans)$') {
                $active=$false
                $section=switch ($Matches[1]) {
                    Files { 'File' } Paths { 'Path' } Processes { 'Process' } Extensions { 'Extension' } Scans { 'Scan' }
                }
                continue
            }
            if (-not $section) { continue }
            if ($line -match '^\s*(Count\s+TotalDuration\b|ScanType\s+Duration\b)') {
                $active=if ($section -eq 'Scan') { $line -match '^ScanType\s+Duration\s+Reason\s+SkipReason\b' }
                    else { $line -match '^Count\s+TotalDuration\s+MinDuration\s+AverageDuration\s+MaxDuration\s+MedianDuration\s+(Path|ProcessPath|Extension|File)\b' }
                continue
            }
            if (-not $active) { continue }
            $type=$null
            $min=$null
            $max=$null
            $average=$null
            $median=$null
            $count=1
            if ($section -eq 'Scan') {
                if ($line -notmatch $scan) { continue }
                $type=$Matches[1]
                $duration=[double]::Parse($Matches[2].Replace(',','.'),$culture)
            } else {
                if ($line -notmatch $aggregate) { continue }
                $count=[long]$Matches[1]
                $duration=[double]::Parse($Matches[2].Replace(',','.'),$culture)
                $min=[double]::Parse($Matches[3].Replace(',','.'),$culture)
                $average=[double]::Parse($Matches[4].Replace(',','.'),$culture)
                $max=[double]::Parse($Matches[5].Replace(',','.'),$culture)
                $median=[double]::Parse($Matches[6].Replace(',','.'),$culture)
                if (-not $count -or $min -gt $max -or $max -gt $duration -or $average -lt $min -or
                    $average -gt $max -or $median -lt $min -or $median -gt $max) { continue }
            }
            $ranks[$section]+=1
            [pscustomobject]@{
                Category=$section;Rank=$ranks[$section];Count=$count;DurationMs=$duration;MinimumMs=$min
                AverageMs=$average;MaximumMs=$max;MedianMs=$median;ScanType=$type;SourceFile=$Member;SourceHash=$Digest
            }
            if (++$total -ge $Limit) {break}
        }
    } finally { $reader.Dispose() }
}

function Get-NetworkCaptureSummary([string]$Path) {
    $stream=[IO.File]::OpenRead($Path)
    $reader=[IO.BinaryReader]::new($stream)
    try {
        $packets=0;$interfaces=0;$blocks=0;$bytes=0L
        $magic=$reader.ReadUInt32()
        if ($magic -in 2712847316,2712812621) {
            if ($stream.Length -lt 24) { throw 'Truncated PCAP.' }
            $stream.Position=24
            $interfaces=1
            while ($stream.Position -lt $stream.Length) {
                if (++$blocks -gt 1000000) { throw 'Packet count limit.' }
                $stream.Position+=8
                $size=$reader.ReadUInt32()
                [void]$reader.ReadUInt32()
                if ($stream.Position+$size -gt $stream.Length) { throw 'Truncated packet.' }
                $stream.Position+=$size;$packets++;$bytes+=$size
            }
        } elseif ($magic -eq 0x0a0d0d0a) {
            $stream.Position=0
            while ($stream.Position -lt $stream.Length) {
                if (++$blocks -gt 1000000) { throw 'Block limit.' }
                $start=$stream.Position
                $kind=$reader.ReadUInt32()
                $size=$reader.ReadUInt32()
                if ($size -lt 12 -or $size%4 -or $start+$size -gt $stream.Length) { throw 'Invalid capture block.' }
                if ($kind -eq 0x0a0d0d0a -and ($size -lt 28 -or $reader.ReadUInt32() -ne 0x1a2b3c4d)) { throw 'Unsupported section.' }
                if ($kind -eq 1) {
                    if ($size -lt 20) { throw 'Invalid interface block.' }
                    $interfaces++
                }
                if ($kind -in 2,6) {
                    if ($size -lt 32) { throw 'Truncated packet header.' }
                    $stream.Position=$start+20
                    $cap=$reader.ReadUInt32()
                    if ($cap -gt $size-32) { throw 'Packet size mismatch.' }
                    $bytes+=$cap;$packets++
                } elseif ($kind -eq 3) {
                    if ($size -lt 16) { throw 'Truncated packet header.' }
                    $bytes+=[math]::Min([long]$reader.ReadUInt32(),[long]$size-16);$packets++
                }
                $stream.Position=$start+$size-4
                if ($reader.ReadUInt32() -ne $size) { throw 'Mismatched block length.' }
            }
        } else { throw 'Unknown packet capture format or byte order.' }
        "Interfaces $interfaces, packets $packets, captured bytes $bytes"
    } finally { $reader.Dispose();$stream.Dispose() }
}

# A few Windows setup and WFP reports contain incomplete markup or characters
# that strict XML cannot accept. Keep only literal counts, never field values.
function Get-PartialXmlSignals([string]$Path) {
    $counts=@{}
    $lines=0
    # Windows PowerShell can leave the ReadLines handle open on early exit.
    $reader=Open-DefenderText $Path
    try {
        while ($null -ne ($raw=$reader.ReadLine())) {
            $line=$raw.Replace("`0",'')
            if ($line -match '<!\s*(DOCTYPE|ENTITY)') { return }
            $lines++
            foreach ($m in [regex]::Matches($line,'(?i)<(filterKey|subLayerKey|calloutKey|providerKey|filter|item|entry|error|warning|event|logentry)\b|\b(FWP_ACTION_BLOCK|FWP_ACTION_PERMIT|error|warning|failed)\b')) {
                $key=if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
                $counts[$key]+=1
            }
        }
    } finally { $reader.Dispose() }
    $counts['Lines']=$lines
    $totals=@($counts.Keys | Sort-Object | ForEach-Object { "$_ $($counts[$_])" }) -join ', '
    return "Incomplete XML. Literal counts only. $totals"
}

# Index only ETW record metadata. One extra read distinguishes a complete
# sample at the exact limit from a longer file. Do not retain the probe.
function Read-SupportTraceIndex {
    param($Reader,$Member,[ValidateRange(1,2000)][int]$Limit=2000)
    $n=0;$timed=0;$missing=0
    $first=$null;$last=$null;$providers=@{}
    $limited=$false
    while ($event=$Reader.ReadEvent()) {
        try {
            if ($n -ge $Limit) { $limited=$true;break }
            $n++
            $id=$event.ProviderId
            if ($id -and $id -ne [guid]::Empty) { $providers[[string]$id]+=1 } else { $missing++ }
            $time=$event.TimeCreated
            if ($null -eq $time) {continue}
            $stamp=$time.ToUniversalTime()
            if ($null -eq $first -or $stamp -lt $first) { $first=$stamp }
            if ($null -eq $last -or $stamp -gt $last) { $last=$stamp }
            $timed++
        } finally { $event.Dispose() }
    }
    $top=@($providers.GetEnumerator() | Sort-Object -Property @{Expression='Value';Descending=$true},Key |
        Select-Object -First 12 | ForEach-Object {"$($_.Key) ($($_.Value))"})
    $row=[pscustomobject]@{
        SourceFile=$Member.File;SourceHash=$Member.Sha256;Scenario=$Member.Scenario
        Sampled=$n;Timed=$timed;Limit=$Limit;Limited=$limited
        FirstUtc=$null;LastUtc=$null;SpanMs=$null;ProviderCount=$providers.Count
        ProviderSummary=$top -join ', ';MissingProvider=$missing
    }
    if ($timed) {
        $row.FirstUtc=$first.ToString('o')
        $row.LastUtc=$last.ToString('o')
        $row.SpanMs=($last.Ticks-$first.Ticks)/10000.0
    }
    return $row
}

function Get-FileSignals {
    param([string]$Path,[string]$Parser)
    $leaf=[IO.Path]::GetFileName($Path)
    $counts=@{}
    $n=0
    switch ($Parser) {
        'Network capture' { return Get-NetworkCaptureSummary $Path }
        'File metadata' {
            $file=[IO.File]::OpenRead($Path)
            try {
                $buf=[byte[]]::new(512)
                $size=$file.Read($buf,0,$buf.Length)
                $prefix=[Text.Encoding]::ASCII.GetString($buf,0,$size)
                $kind=switch -Regex ($prefix) {
                    '^SQLite format 3\x00' { 'SQLite';break }
                    '^MSCF' { 'Cabinet';break }
                    '^PK\x03\x04' { 'ZIP';break }
                    '^ElfFile\x00' { 'EVTX';break }
                    '^regf' { 'Registry hive';break }
                    '^MDMP|^PAGE(DUMP|DU64)' { 'Dump';break }
                    '^MZ' { 'Windows executable';break }
                    '^PML_' { 'Process Monitor';break }
                    { $size -ge 3 -and $buf[0] -eq 31 -and $buf[1] -eq 139 -and $buf[2] -eq 8 } { 'Gzip';break }
                    default {
                        if ($prefix.Replace("`0",'') -match '^[?\s]*[{\[]') { 'Structured text prefix' }
                        elseif ($prefix.Replace("`0",'') -match '^[?\s]*<') { 'Markup prefix' }
                        elseif ($prefix.Replace("`0",'') -notmatch '[\x01-\x08\x0e-\x1f]' -and $prefix -match '[a-z]{3}') { 'Text-like prefix' }
                        else { 'Unidentified binary' }
                    }
                }
            } finally { $file.Dispose() }
            return "$kind. SHA-256 $((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash)"
        }
        'Binary metadata' {
            $file=[IO.File]::OpenRead($Path)
            try {
                $buf=[byte[]]::new(8)
                $size=$file.Read($buf,0,8)
                $magic=[Text.Encoding]::ASCII.GetString($buf,0,$size)
                if ($magic -match '^MDMP') { return 'Minidump header. Memory contents omitted.' }
                if ($magic -match '^PAGE(DUMP|DU64)') { return 'Windows dump header. Memory contents omitted.' }
                if ($magic -match '^PML_') { return 'Process Monitor header. Exported CSV supports operation totals.' }
                return 'Binary content omitted. Use a specialist viewer.'
            } finally { $file.Dispose() }
        }
        'Counter log' {
            # Import-Counter is a Windows PowerShell cmdlet. Its PS7
            # compatibility proxy can lose nested samples during remoting.
            # Project inside 5.1 and transport only the final summary string.
            # A second shell may restrict loading script files. Send only this
            # fixed projection and pass the file name as data, preserving policy.
            $readCounters={
                param([string]$InputFile)
                $ErrorActionPreference='Stop'
                $ProgressPreference='SilentlyContinue'
                $n=0
                $cpu=[Collections.Generic.List[double]]::new()
                $engine=[Collections.Generic.List[double]]::new()
                Import-Counter -Path ([WildcardPattern]::Escape($InputFile)) -MaxSamples 600 -ErrorAction Stop | ForEach-Object {
                    $n++
                    foreach ($c in $_.CounterSamples) {
                        if ($c.Status -gt 1 -or $c.CookedValue -lt 0) {continue}
                        if ($c.Path -match '\\processor\(_total\)\\% processor time$') { $cpu.Add($c.CookedValue) }
                        if ($c.Path -match '\\process\(msmpeng(?:#\d+)?\)\\% processor time$') { $engine.Add($c.CookedValue) }
                    }
                }
                $chunks=@("Samples $n (limit 600)")
                if ($cpu.Count) { $chunks+="host peak $([math]::Round(($cpu | Measure-Object -Maximum).Maximum,2))%" }
                if ($engine.Count) { $chunks+="engine peak $([math]::Round(($engine | Measure-Object -Maximum).Maximum,2))% summed across cores" }
                $chunks -join ', '
            }
            if ($PSVersionTable.PSEdition -eq 'Desktop') { return (& $readCounters $Path) }
            $exe=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
            $summary=& $exe -NoProfile -NonInteractive -Command $readCounters -Args $Path 2>$null
            if ($LASTEXITCODE -or $summary -notmatch '^Samples \d+ ') { throw 'Counter sample unavailable.' }
            return [string]$summary
        }
        'Structured XML' {
            $opt=[Xml.XmlReaderSettings]::new()
            $opt.DtdProcessing=[Xml.DtdProcessing]::Prohibit
            $opt.XmlResolver=$null
            $opt.MaxCharactersInDocument=64MB
            # Windows setup logs can contain multiple sibling XML fragments.
            if ($leaf -in 'diagerr.xml','diagwrn.xml') { $opt.ConformanceLevel=[Xml.ConformanceLevel]::Fragment }
            $file=[IO.File]::OpenRead($Path)
            try {
                $reader=[Xml.XmlReader]::Create($file,$opt)
                try {
                    while ($reader.Read()) {
                        if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) {continue}
                        $n++
                        if ($counts.Count -lt 100 -and $reader.LocalName -in 'Warning','Error','Policy','Rule','Setting','AppConfig','Mitigation','Filter','Event','Provider','item','filterKey','subLayerKey','calloutKey','providerKey','Action','MitigationPolicy','LogEntry') { $counts[$reader.LocalName]+=1 }
                        if ($reader.LocalName -in 'entry','LogEntry','Event') {
                            $severity=$reader.GetAttribute('level')
                            if ($severity -in 'error','warning','info','critical') { $counts["Level $severity"]+=1 }
                        }
                    }
                } finally { $reader.Dispose() }
            } finally { $file.Dispose() }
            if (-not $n) { throw 'No XML elements.' }
            $counts['XML elements']=$n
        }
        'Structured JSON' {
            $obj=ConvertFrom-Json -InputObject (Read-NormalizedTextFile $Path) -ErrorAction Stop
            $counts['Top-level records']=@($obj).Count
            foreach ($item in $obj) {
                foreach ($k in 'status','result','severity','state','enabled','mode') {
                    $value=Get-Prop $item $k
                    if (($value -is [string] -or $value -is [bool]) -and [string]$value -match '^(true|false|error|warning|active|inactive|audit|blocked|allowed|success|failed|pending)$') { $counts["$k $value"]+=1 }
                }
            }
        }
        'CSV records' {
            Import-Csv -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop | ForEach-Object {
                $n++
                foreach ($key in 'Operation','Result') {
                    $v=Get-Prop $_ $key
                    if ($v -in 'ReadFile','WriteFile','CreateFile','CloseFile','QueryDirectory','RegOpenKey','RegQueryValue','SUCCESS','ACCESS DENIED','NAME NOT FOUND','SHARING VIOLATION') { $counts[$v]+=1 }
                }
            }
            $counts['CSV records']=$n
        }
        default {
            $protocol=$null
            $isTls=$leaf -eq 'SCHANNEL.txt'
            $isDlp=$leaf -match 'dlp'
            $isPerf=$leaf -eq 'PerfReport.txt'
            $isUsn=$leaf -eq 'FsutilUsnJournalInfo.txt'
            $logReader=Open-DefenderText $Path
            try {
                while ($null -ne ($raw=$logReader.ReadLine())) {
                    $n++
                    $line=$raw.Replace("`0",'').Trim()
                    if ($line -match '^\[?(?:HKLM\\|HKEY_LOCAL_MACHINE\\|HKEY_USERS\\)') { $counts['Registry keys']+=1 }
                    if ($line -match '^"[^"]{1,512}"=(dword|hex|"|qword)') { $counts['Registry values']+=1 }
                    if ($line -match '\sREG_(DWORD|QWORD|SZ|MULTI_SZ|EXPAND_SZ|BINARY)\s') { $counts['Registry values']+=1 }
                    if ($line -match '^"?(OnboardingState|DisableLocalAdminMerge|HideExclusionsFromLocalAdmins|TPExclusions|ForceUseProxyOnly|ProxyEnable|EnableControlledFolderAccess|PUAProtection|DisableRealtimeMonitoring|EnableNetworkProtection)"?=dword:([a-f0-9]{1,8})$') {
                        $counts[$Matches[1]]='0x'+$Matches[2]
                    }
                    if ($line -match '^(?:Return code|Exit code|Result code|Error code)\s*[:=]\s*(0x[a-f0-9]{1,8}|[0-9]{1,10})\b') { $counts['Last result code']=$Matches[1] }
                    if ($line -match '^(?:Results Summary:|No infection found|No threats found|Infection found|Successfully Submitted|Scan started|Scan completed)\b') { $counts['Scan markers']+=1 }
                    if ($line -match '^(?:ServiceName|SERVICE_NAME)\s*:\s*(sense|windefend|wdnissvc|securityhealthservice)$') { $counts["Service $($Matches[1])"]='present' }
                    if ($line -match '^(?:STATE\s*:\s*\d+\s+|Status\s*:\s*)(RUNNING|STOPPED|START_PENDING|STOP_PENDING)\b') { $counts[$Matches[1]]+=1 }
                    if ($leaf -eq 'SecurityHealthAppx.txt' -and $line -match '^(Version|Architecture|Status|SignatureKind|IsFramework|IsResourcePackage|IsPartiallyStaged)\s*:\s*(\d{1,8}(?:\.\d{1,8}){1,4}|x64|x86|arm64|neutral|store|system|true|false|ok|error)\s*$') {
                        $counts[$Matches[1]]=$Matches[2]
                    }
                    if ($leaf -eq 'ACPIInfo.txt' -and $line -match '\b(S[0-5]|Hibernate|Fast Startup|Hybrid Sleep|Modern Standby)\b') {
                        $counts["$($Matches[1]) references"]+=1
                    }
                    if ($leaf -eq 'SnapshotInfo.txt' -and $line -match '\b(Shadow Copy ID|Snapshot ID|Creation Time|Snapshots|shadow copies|shadow copy set|VSS)\b') {
                        $counts["$($Matches[1]) references"]+=1
                    }
                    if ($isTls) {
                        if ($line -match '^(?:HKEY_|HKLM|Registry::|\[HKEY_)') {
                            $protocol=$null
                            if ($line -match '\\Protocols\\((?:SSL|TLS) [0-9]\.[0-9])\\(Client|Server)\]?$') {
                                $protocol="$($Matches[1]) $($Matches[2])"
                            }
                        } elseif ($protocol -and $line -match '^"?(Enabled|DisabledByDefault)"?\s*(?:=dword:|REG_DWORD\s+|:\s*)(0x[0-9a-f]{1,8}|[0-9a-f]{1,8})$') {
                            $counts["$protocol $($Matches[1])"]=$Matches[2]
                        }
                    }
                    if ($isUsn -and $line -match '^(Maximum Size|Allocation Delta|Max Size|Bytes in Use)\s*:\s*(0x[0-9a-f]{1,16}|\d{1,20})\b') { $counts[$Matches[1]]=$Matches[2] }
                    if ($isDlp -and $line -match '\b(policy not found|prerequisites|minimum requisites|skipping|not generated|not configured|looks good)\b') { $counts[$Matches[1]]+=1 }
                    if ($leaf -eq 'CfaDiags.txt' -and $line -match '^(?:[a-z]:\\|\\\\|%[^%]+%\\)') { $counts['Folder references']+=1 }
                    if ($isPerf -and $line -match '^(TopPaths|TopProcesses|TopFiles|TopExtensions|TopScans|TotalScans|TotalDuration|Count)\s*:\s*(.*)$') {
                        $key=$Matches[1];$v=$Matches[2]
                        if ($v -match '^\d{1,12}([:.]\d{1,12}){0,4}$') { $counts[$key]=$v }
                        elseif ($key -like 'Top*') { $counts[$key]='present' }
                    }
                    if ($line -match '^((?:OS Name|OS Version|System Type|Total Physical Memory|Available Physical Memory|Hyper-V Requirements|BIOS Version|System Boot Time)):\s+\S') {
                        $counts[$Matches[1]]='present'
                        if ($line -match '^OS Version:\s+(\d{1,3}\.\d{1,3}\.\d{1,7})\b') { $counts['OS Version']=$Matches[1] }
                        if ($line -match '^System Type:\s+(x64|x86|ARM64)\b') { $counts['System Type']=$Matches[1] }
                    }
                    if ($line -match '^(TCP|UDP)\s+') {
                        $counts[$Matches[1]]+=1
                        if ($line -match '\b(ESTABLISHED|LISTENING|TIME_WAIT|SYN_SENT|CLOSE_WAIT)\b') { $counts[$Matches[1]]+=1 }
                    }
                    if ($line -match '^\d{4}-\d\d-\d\d\s+\S+\s+(DROP|ALLOW|OPEN|CLOSE)\s') { $counts[$Matches[1]]+=1 }
                    if ($line -match '(?i)\b(error|failed|failure|timeout|warn(?:ing)?|denied)\b') { $counts[$Matches[1]]+=1 }
                    if ($line -match '(?i)\b0x[89a-f][0-9a-f]{7}\b' -and $counts.Count -lt 60) { $counts[$Matches[0]]+=1 }
                    if ($line -match '^(?:.{0,512}\\)?(OnboardingState|DisableLocalAdminMerge|HideExclusionsFromLocalAdmins|TPExclusions|ForceUseProxyOnly|ProxyEnable|EnableControlledFolderAccess|PUAProtection|DisableRealtimeMonitoring|EnableNetworkProtection)\s+(?:REG_DWORD\s+|:\s*)(0x[0-9a-f]+|\d+)\b') {
                        $counts[$Matches[1]]=$Matches[2]
                    }
                    if ($counts.Count -lt 80 -and $line -match '^(Type|Priority|Enforce|Mode|Enabled|Status|Result)\s*:\s*(\d{1,8}|true|false|success|fail|error|audit|disabled|enabled)$') { $counts[$Matches[1]+' '+$Matches[2]]+=1 }
                    if ($line -match '\bKB(\d{6,8})\b') { $counts['KB references']+=1 }
                    if ($line -match '^\s*(TLS_[A-Z0-9_]+)\s*$') { $counts['TLS suites']+=1 }
                    if ($line -match '^(?:ProxyServer|AutoConfigURL|Proxy Server\(s\)|ProxyPacUrl)\s*(:|REG_SZ)\s*\S+') { $counts['Proxy fields present']+=1 }
                    if ($line -match 'Direct access \(no proxy server\)') { $counts['Direct access reported']+=1 }
                }
            } finally { $logReader.Dispose() }
            $counts['Lines']=$n
        }
    }
    return @($counts.Keys | Sort-Object | ForEach-Object { "$_ $($counts[$_])" }) -join ', '
}
