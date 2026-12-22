# Write a local Open XML workbook without requiring Excel or an installed module.
# Input strings are inline text, including strings beginning with "=".
function Export-MsDefenderWorkbook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$ReportPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$Redact,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPoints=5,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPct=15,
        [ValidateRange(0.1,100)][double]$MaxRamIncreasePoints=5,
        [switch]$IncludeFleet,
        [ValidateRange(0.1,100)][double]$ShareWarningPct=15,
        [ValidateNotNull()]$VersionReference
    )
    $ErrorActionPreference='Stop'
    $original=@(foreach ($path in $ReportPath) { Read-DefenderReport $path })
    $privateEvidence=Test-PrivateEvidenceOutput $original -IgnoreExclusionLists:$Redact
    $outsideCheckout=Test-CheckoutRestrictedEvidence $original
    $dest=if ($privateEvidence) { Resolve-PrivateEvidenceFile $OutputPath -OutsideCheckout:$outsideCheckout }
          else { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath) }
    if ([IO.Path]::GetExtension($dest) -ne '.xlsx') { throw 'OutputPath must end in .xlsx' }
    if ([IO.File]::Exists($dest)) { throw 'Workbook already exists.' }
    if ($PSBoundParameters.ContainsKey('VersionReference')) {
        foreach ($item in $original) { Add-DefenderVersionReference $item $VersionReference }
    }
    $profile=if ($IncludeFleet) { Get-DefenderFleetProfile $original $ShareWarningPct }
    $reports=$original
    if ($Redact) {
        $aliases=@{}
        $index=0
        $reports=@(foreach ($report in $original) {
            $index++
            ConvertTo-RedactedReport $report $aliases $index
        })
        if ($profile) { Protect-DefenderFleetProfile $profile $reports }
    }
    Write-DefenderWorkbookData $reports $dest -Redact:$Redact -PrivateOutput:$privateEvidence -OutsideCheckout:$outsideCheckout -Profile $profile -MinCpuImprovementPoints $MinCpuImprovementPoints -MinCpuImprovementPct $MinCpuImprovementPct -MaxRamIncreasePoints $MaxRamIncreasePoints
}

function Write-DefenderWorkbookData {
    param([object[]]$Reports,[string]$Dest,[switch]$Redact,$Profile,[object[]]$Failed,
          [double]$MinCpuImprovementPoints=5,[double]$MinCpuImprovementPct=15,[double]$MaxRamIncreasePoints=5,[switch]$PrivateOutput,[switch]$OutsideCheckout)
    $ErrorActionPreference='Stop'
    $windowsByInput=@{}
    if (-not $Redact) {
        for ($i=0;$i -lt $reports.Count;$i++) {
            if (Get-Prop $reports[$i] WorkloadMeasurement) { $windowsByInput[($i+1)]=Get-WorkloadHostWindow $reports[$i] }
        }
    }
    $sheets=[ordered]@{
        Runs=@('RecordDuration','RealTimeProtection','TopN','MinDurationMs','DefenderEngine','SignatureVersion','Kind','SyntheticWorkload','WorkloadId','WorkloadHash','TrialCapture','Redacted','InputCount','InputSha256','PowerShellVersion','LogicalProcessors','Platform','RealTimeProtectionEnd','DuplicateStartWarnings','ReplayDuplicateStartWarnings','AsOf')
        FirewallRuleSources=@('Store','Kind','State','ReadUtc','ElapsedMs','Count','MissingId','Ambiguous','Linked','Unmatched','Unresolved')
        PreferenceSamples=@('Sample','ObservedUtc','FinishedUtc','ComputerName','Format','Identity','Settings','Platform','Engine','Signature','Mode','Antivirus','Service','RealTime','OnAccess','Behavior','Ioav','Tamper','HashObserved','HashPolicy','HashProduct','HashComparison','PromptEvidence','MarkerId','MarkerTicks','SourceSha256')
        PreferenceFields=@('Sample','Name','Type','Shape','Count','Value','Digest','ContentDigest')
        PreferenceChanges=@('From','To','Name','Change','BeforeValue','AfterValue','BeforeType','AfterType','BeforeShape','AfterShape','BeforeCount','AfterCount','BeforeDigest','AfterDigest')
        PreferenceWindows=@('From','To','Channel','State','Examined','Included','StartUtc','NextUtc','StartRecord','EndRecord')
        PreferenceEvents=@('From','To','WhenUtc','Channel','Coverage','Id','Event','RecordId','Clock','Update','Version','PriorVersion','Platform','BeforeArea','AfterArea','BeforeSource','AfterSource','BeforeName','AfterName','BeforeCode','AfterCode','Relation')
        FirewallRules=@('Store','Ordinal','InstanceId','Name','DisplayName','Enabled','Direction','Action','Profile','Protocol','LocalPort','RemotePort','Program','Coverage','DisplayGroup','PrimaryStatus','EnforcementStatus','EdgeTraversalPolicy','PolicyStoreSource','PolicyStoreSourceType','StatusCode','IcmpType','DynamicTarget','Package','LocalAddress','RemoteAddress','Service','InterfaceAlias','InterfaceType','RuleStatus','PortStatus','ApplicationStatus','AddressStatus','ServiceStatus','InterfaceStatus','InterfaceTypeStatus')
        FirewallRulePairs=@('InstanceId','Relation','ActiveOrdinal','PersistentOrdinal','Coverage','Controls','Conditions','Program','Labels','Runtime','Unobserved')
        FirewallSources=@('SourceId','File','Profiles','Status','DuplicateOf','Bytes','Sha256','Lines','Comments','BlankLines','Records','Rejected','LossMarkers')
        FirewallHeaders=@('SourceId','Line','Kind','Value')
        FirewallRecords=@('SourceId','Line','LayoutLine','Timestamp','Clock','Action','Protocol','SourceIp','DestinationIp','SourcePort','DestinationPort','PacketBytes','TcpFlags','TcpSyn','TcpAck','TcpWin','IcmpType','IcmpCode','Info','Direction','Pid')
        FirewallIssues=@('SourceId','Line','Kind','Timestamp','Clock','Reported')
        FirewallGroups=@('Action','Protocol','Direction','Records')
        FirewallCoverage=@('Files','Unavailable','Duplicates','Gaps','Rejected','LossMarkers','Reported','Records')
        VersionReference=@('Component','Observed','Published','Relation','Reading','Observation','Released','Origin','ReadUnixMs','Bytes','Sha256')
        VersionChecks=@('Component','Start','End','State','Source','StatusValue','Clock','StartMs','EndMs','Protection')
        VersionChanges=@('BaselineInput','Comparison','Baseline','Current','Component','BaselineStart','BaselineEnd','CurrentStart','CurrentEnd','WithinBaseline','BetweenRuns','WithinCurrent','StartDifference')
        ResourceSummary=@('DefenderCpuSamples','DefenderCpuMean','DefenderCpuPeak','EngineCpuMean','HostCpuMean','DefenderMiBMean','HostRamMean','DefenderIoMiBsMean')
        PerformanceImpactTable=@('Category','Item','DurationMs','Count','Impact','Rank','RelativeBand','PeakPercent','ListedPercent','CumulativePercent','MinMs','ReportedMeanMs','MedianMs','MaxMs','ScanState','SourceOrdinal')
        BuildSummary=@('Kind','InputRows','Accepted','Omitted','UnknownTime','Groups','Labelled','LiteralMatches','ListSource','UnresolvedEntries','DurationMs','UnassignedMs','LabelledMs')
        BuildFolders=@('Rank','Target','Style','Label','Pattern','DurationMs','SharePct','CumulativePct','Scans','MissingCounts','MeanMs','Rows','FirstRow','Match','Entry','ExactFiles','ExactFileMs')
        BuildProcesses=@('Rank','Target','Style','Label','Pattern','DurationMs','SharePct','CumulativePct','Scans','MissingCounts','MeanMs','Rows','FirstRow','Match','Entry')
        BuildMembers=@('Kind','Row','FirstRow','Item','DurationMs','Scans','ExactFile')
        BuildOmissions=@('Kind','Row','Reason','DurationMs','Item','Scans','Rank','SharePct')
        ImportContext=@('Application','Description','OS','Version','ReportedAt')
        StationCapture=@('Version','MemorySha256','ProcessDetails')
        StationIntervals=@('Record','ProcessAtMs','ProcessElapsedMs','ProcessPerformanceMs','ProcessClockDriftMs','MemoryAtMs','MemoryOffsetMinutes','MemoryElapsedMs','MemoryLeadBeforeMs','MemoryLeadMs','MemoryClockOffsetMs')
        StationFamilies=@('Record','AtMs','Name','Group','Count','Cpu','MiB','PrivateMiB','IoMiBs')
        ResourceSamples=@('AtMs','HostCpu','HostRam','DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs','DefenderCpuPeak','Readings','DefenderCpuSamples','LastAtMs','CounterSource','CounterElapsedMs','ProcessPairs','ProcessGaps','ObserverCpu','DefenderPrivateMiB','CpuConflict','UnassignedCpu','InstanceStarts','InstanceStops','ReusedIds','CpuResets','IoResets')
        ResourceActivity=@('FirstMs','LastMs','PeakAtMs','Threshold','Readings','CpuReadings','AboveCount','CpuP50','CpuP95','Sessions','Gaps','OutOfOrder','MissingCpu','Malformed','UnknownCadence','WindowCount','RepeatedWindows','OmittedWindows')
        CpuWindows=@('StartMs','EndMs','SpanMs','Readings','MeanCpu','PeakCpu','PeakAtMs','HostAtPeak','EngineAtPeak','MiBAtPeak','IoAtPeak')
        WorkloadGroups=@('Group','CpuSamples','CpuMean','CpuPeak','MiBSamples','MiBMean','MiBPeak','IoMiBsSamples','IoMiBsMean','IoMiBsPeak')
        TopScanContexts=@('StartTimeLocal','TargetPath','ProcessPath','ScanType','DurationMs','Reason','SkipReason','ScanState','EvidenceSource')
        WithheldEvidence=@('Item','DurationMs','CategoryMs','TotalRankedMs','SharePct','EvidenceSource','EvidenceBasis','Reason')
        SuppressedCandidates=@('Type','Value','EvidenceSource','EvidenceBasis','EvidenceMs','CategoryMs','SuppressedBecause')
        ExclusionSuggestions=@('Type','Value','EvidenceSource','EvidenceBasis','EvidenceMs','CategoryMs','TotalRankedMs','RelativeSharePercent','Reason','Risk')
        ASR=@('RuleId','Action','Rule','Index')
        BreakdownProvider=@('ReaderVersion','ReaderSha256')
        BreakdownThreads=@('ScanId','ThreadId','CallerIdToken','ScannedProcessId','ScannedProcessIdPath','Type','Flags','ResourceType')
        BreakdownActivities=@('Id','ScanId','Position','Kind','ScanType','Path','ProcessPath','Name','Message','StartFileTime','EndFileTime','Ticks')
        BreakdownMessages=@('ActivityId','Position','Text')
        StationOptions=@('Version','LogicalProcessors','AvailableWarningMiB','CommitWarningPercent')
        StationSources=@('Id','FileName','Format','Bytes','Sha256','Records','Segments','Flagged','Missing')
        StationWindows=@('SourceId','Segment','Boundary','FirstRecord','LastRecord','FirstLabel','LastLabel','Flagged')
        StationTrends=@('SourceId','Segment','Identity','Metric','Unit','Count','Missing','FirstRecord','LastRecord','MinimumRecord','MaximumRecord','First','Last','Minimum','Maximum','Mean','Change')
        StationGroups=@('SourceId','Segment','Kind','Identity','Detail','Count','Measured','FirstRecord','LastRecord','Total','Peak','Unit')
        StationMemory=@('SourceId','Record','Segment','Width','Marker','Review','time','os_up_h','boot','os_build','np_mb','pp_bytes_mb','pp_resident_mb','stby_core_mb','stby_norm_mb','stby_res_mb','freezero_mb','avail_mb','commit_mb','commit_limit_mb','modified_mb','cache_resident_mb','drv_resident_mb','code_resident_mb','ws_total_mb','ws_priv_mb','handles','threads','procs','pgin_s','pgout_s','pagefiles','commit_pct','headroom_mb','page_balance_mb')
        StationResponse=@('SourceId','Record','Segment','Width','Marker','Review','time','probes','hung','nofg','p50_ms','p90_ms','p99_ms','max_ms','fg_proc','fg_procs_seen','cpu_pct','pgread_s','availmb','fgfault','hung_pct')
        StationDesktop=@('SourceId','Record','Segment','Width','Marker','Review','time','dwm_pid','dwm_up_h','os_up_h','cpu_pct','hot_tid','hot_pct','pass_per_s','p50_ms','p90_ms','ms_per_pass','ms_per_pass_hot','private_mb','gpu_local_mb','gpu_pct','handles','threads','top_windows','vis_windows','crd_capturing','gdi_objects','user_objects','cpu_cores')
        StationCpu=@('SourceId','Record','Segment','Width','Marker','Review','time','machine_pct','busy_cores','acct_cores','proc_total','idle_proc','dpc','isr','n_new','n_gone','n_proc','enum_ms','top1','top1_pct','top2','top2_pct','top3','top3_pct','top4','top4_pct','top5','top5_pct','top6','top6_pct','host_busy_cores','host_gap_cores','source_gap_cores','host_dpc_cores','host_isr_cores')
        StationPool=@('SourceId','Record','Segment','Width','Marker','Review','time','os_up_h','os_build','tag','tag_hex','paged_kb','np_kb','paged_allocs','np_allocs','sum_paged_mb','sum_np_mb','pdh_paged_mb','pdh_np_mb','pdh_paged_resident_mb','avail_mb','vmmem_mb','tag_kb','paged_allocs_u32','np_allocs_u32')
        StationProcesses=@('SourceId','Record','Segment','Width','Marker','Review','Name','ProcId','CpuPct','PrivMB','WsMB','Handles','Threads','cpu_cores')
        StationEvents=@('SourceId','Record','Segment','Width','Marker','Review','TimeCreated','Id','ProviderName','LevelDisplayName','Message')
        BuildSources=@('Id','FileName','Bytes','Sha256')
        BuildRuns=@('Id','SourceId','Pass','Clock','Steps','StartUnixNs','EndUnixNs','SpanNs','WorkNs','GapNs','LongestStep','LongestNs','Matched','Changed','Added','Missing','MatchedReferenceNs','MatchedCurrentNs')
        BuildSteps=@('RunId','SourceId','Line','Step','Command','Start','End','Seconds','StartUnixNs','EndUnixNs','DurationNs','GapNs')
        BuildPairs=@('RunId','Step','State','ReferenceNs','CurrentNs','DeltaNs','Ratio')
        DeveloperPlan=@('Machine','Os','PowerShell','Runtime','ProcessBits','IsAdmin','Volume','Iterations','Warmups','Paced','SizeBytes','Frequency','TotalQpc','ClockCheck')
        DeveloperProcessors=@('Socket','Model','Cores','LogicalProcessors','Threads','MaximumMHz')
        DeveloperStatus=@('Point','AtUnixMs','Platform','Engine','Intelligence','RealTime','OnAccess','Behavior','Antivirus','Antispyware','IOAV','Tamper')
        DeveloperAssemblies=@('Name','Identity')
        DeveloperSummary=@('Operation','Count','FirstNs','RepeatP50Ns','MinNs','MeanNs','P50Ns','P95Ns','P99Ns','MaxNs','MadNs')
        DeveloperSamples=@('Ordinal','Operation','Cycle','Warmup','OffsetQpc','ElapsedQpc','ElapsedNs','AlreadyLoaded','ExitCode')
        TrialSource=@('SchemaVersion','ComputerName','Frequency','FileName','Bytes','Sha256','Listed','KnownFamilies','ReportedCount','CountCheck')
        TrialSeries=@('Id','Label','Target','Folder','Sha256')
        TrialRuns=@('Ordinal','SeriesId','Cycle','Warmup','StartFileTime','EndFileTime','ElapsedQpc','ExitCode')
        TrialWindows=@('Ordinal','Coverage','WallTicks','CounterTicks','CoveredTicks','AllRequests','Related','Measured','Skipped','Unknown','TargetHits','CallerHits','FolderHits','MeasuredSumTicks','MeasuredBusyTicks','TargetBusyTicks','CallerBusyTicks','FolderBusyTicks','SkippedBusyTicks','UnknownBusyTicks')
        TrialLinks=@('Ordinal','ScanId','Target','Caller','Folder','OverlapTicks')
        TrialSummary=@('SeriesId','Count','Warmups','Covered','FirstTicks','RepeatMedianTicks','MedianTicks','P95Ticks','MeasuredWindows','MeasuredBusyTicks','SkippedWindows','RequestLinks')
        BreakdownScope=@('Format','FileName','Sha256','Sections','Bytes','TopN','Nested','ScansPerGroup','PathDepth','MinDurationMs')
        BreakdownQueries=@('Name','DuplicateStartWarnings')
        BreakdownOverview=@('StartFileTime','EndFileTime','RealTimeScans','OnDemandScans','FileScans','ProcessScans','SkipScanCount','RealTimeTicks','OnDemandTicks','FileTicks','ProcessTicks','MaxScanTicks','MedianScanTicks')
        BreakdownGroups=@('Id','ParentId','Position','Dimension','Label','Sections','Count','TotalTicks','MinTicks','MeanTicks','MedianTicks','MaxTicks')
        BreakdownScans=@('Id','GroupId','Position','ScanType','Reason','SkipReason','State','Path','ProcessPath','ProcessName','Image','ProcessId','StartFileTime','EndFileTime','Ticks')
        BreakdownNotes=@('ScanId','Position','Text')
        ScanBatchScope=@('Top','LocalDrives')
        ScanRecordings=@('InputIndex','FileName','State','Sha256','Bytes','Records','Pairs','Ticks','Mapped','FirstFileTime','LastFileTime','SpanTicks','BusyTicks','OverlapTicks','Peak','P50Ticks','P95Ticks','LostEvents','LostBuffers','Starts','Stops','MissingActivity','OrphanStops','IdConflicts','InvalidTimes','DuplicateStarts','AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','Pending')
        ScanVolumes=@('InputIndex','Device','Drive','Count')
        ScanGroupCoverage=@('InputIndex','Dimension','Keys','Missing','MissingTicks','OtherCount','OtherTicks')
        ScanRanking=@('InputIndex','Dimension','Rank','Key','Count','Ticks','MaxTicks','Ordinal')
        ResponseSources=@('StartedUtc','FinishedUtc','Limit','Detections','Threats','Events','SkippedEvents','SkippedDetections','SkippedThreats')
        ResponseCounts=@('Detections','Threats','Events','MissingRecordIds','MissingEventIds','Blocked','ActiveReported','ExecutionReported','SuccessWithError','FollowUp','EventErrors','Cases','Repeated','Paired','Corroborated','Review','DetectionErrors','ClockConflicts')
        ThreatActivity=@('ThreatId','Flag','Summaries','ActiveFlags','InactiveFlags','UnknownFlags','ExecutionFlags','Cases','Blocked','Corroborated',
            'Conflicts','NoActionEvents','DetectedWithoutAction','DetectionEvents','ActionEvents','ClockConflicts','FirstDetectionUtc','LastDetectionUtc','LastUnansweredUtc')
        ResponseCases=@('DetectionId','ThreatId','Assessment','Link','Records','Detections','Responses','EventErrors','DetectionRecord','ActionRecord','DetectedUtc','ActionUtc','DelayMs','DetectionErrors','ClockConflict')
        ResponseRecords=@('DetectionId','ThreatId','DetectedUtc','ChangedUtc','RemediationUtc','ExecutionId','StatusId','ActionId','SourceId','Success','ErrorCode','Additional')
        ResponseEvents=@('Record','Timestamp','Id','DetectionId','ThreatId','ActionId','ErrorCode','Label')
        ThreatSummaries=@('ThreatId','Label','SeverityId','Active','ExecutionReported')
        ReviewScope=@('Baseline','AsOf','InactivityDays','DetailLimit','DetailMiB','Scores')
        ReviewCounts=@('AssessmentRows','MachineRows','SoftwareRows','FutureRows','FutureMachines','FutureSoftware','SpanningRows','Devices','NameOnlyDevices','Machines','MachinesWithoutAssessments','UnmatchedDevices','DeviceConflicts','Installations','EndedInstallations','InventoryConflicts','DistinctFindings','Tracked','OutsideEndpoints','Omitted','OmittedDevices','OmittedInstallations','OmittedActions','SizeLimited','Baseline','Comparison','BaselineDevices','ComparisonDevices','BaselineOnlyDevices','ComparisonOnlyDevices','NewlyObserved','Continuing','Reappeared','LaterActivity','NoFollowUp','BaselineObservations','ComparisonObservations','Carried','Spanning','Known','ExploitReported','Ended','Critical','High','Conflicts','Actions','Priorities','DecodedBytes')
        FindingQueue=@('State','AtBaseline','AtComparison','DeviceId','Identity','Device','Group','Platform','Tags','Machine','Activity','DeviceConflict','CVE','Vendor','Software','Version','Severity','First','Last','LatestObservation','Evidence','AgeDays','DaysSinceSeen','Priority','Known','KnownDate','ExploitReported','Epss','Support','SupportStatus','SupportEnd','Update','UpdateId','Available','Action','Conflict','SourceInput','Row','Records')
        ReviewDays=@('Date','Active','InSpan','Carried','Entered','Left','StartingRows','EndingRows')
        ReviewDevices=@('DeviceId','Identity','Device','Group','Platform','Tags','Machine','Activity','DeviceConflict','Baseline','Comparison','Carried','AssessmentRows','Installed','Ended')
        InstalledSoftware=@('DeviceId','Identity','Device','Group','Platform','Tags','Machine','Activity','DeviceConflict','Vendor','Software','Version','Support','SupportStatus','SupportEnd')
        UpdateCoverage=@('Action','Vendor','Software','Version','Update','UpdateId','Available','Findings','Devices','Cves','Critical','High','Known','ExploitReported','Ended','Carried','Priorities','MaxEpss')
        ReviewInputs=@('SourceInput','Kind','Rows','Bytes','Sha256','Layout','InventoryRows','SoftwareRows','UnmatchedInventory','AmbiguousInventory','EmptyInventory','LaterInventory','UndatedInventory','AdvisoryRows','MatchedAdvisories','LaterAdvisories','DeviceUserRows','MatchedDeviceRows','LaterDeviceRows')
        ReviewReferences=@('KevSupplied','KevVersion','KevReleased','EpssSupplied','EpssModel','EpssDate')
        Exposure=@('Device','DeviceId','CVE','Severity','Vendor','Software','Version','OS','Score','Update','FirstSeen','LastSeen','UpdateId','Available','Kev','KevAdded','Epss','Percentile','Identity','Group','NvdState','NvdScore','NvdSeverity')
        NvdSummary=@('Files','Records','Matched','Missing','Scored','Rejected','Unscored','Duplicates','Revisions','Conflicts','MetricConflicts','TextConflicts','DisputedRows','AfterSnapshot','ScoreDifferences','TextIncluded')
        NvdSources=@('SourceInput','Format','Published','Records','MatchedRows','SelectedIds','StartIndex','TotalResults','PageSize','DecodedBytes','DecodedSha256','VerifiedMetaInput')
        NvdAdvisories=@('CVE','State','Published','Modified','Origin','Version','Severity','Score','Vector','Weaknesses','CisaAdded','CisaDue','SourceInput','AfterSnapshot','Devices','Findings','ScoreDifferences','TextConflict','Description','Action')
        ExposureSummary=@('Devices','NameOnlyDevices','Cves','CriticalDevices','WithoutUpdate','Records','KevDevices','KevCves','ScoredCves','AsOf')
        Remediations=@('Group','Update','UpdateId','Vendor','Records','Devices','Cves','CriticalDevices','KevDevices','MaxEpss')
        ExposureChanges=@('State','Device','DeviceId','Identity','CVE','Vendor','Software','BeforeVersions','AfterVersions','VersionChanged')
        ImportSources=@('Kind','Bytes','Sha256')
        References=@('KevSupplied','KevVersion','KevReleased','EpssSupplied','EpssModel','EpssDate')
        ScanProfile=@('Coverage','SourceRows','ReportedTotal','Measured','Skipped','ReportedSkipped','Unknown','Timed','Untimed','SpanMs','TotalMs','BusyMs','OverlapMs','PeakParallel','P50Ms','P95Ms','P99Ms','Clock','StartUnixMs','StartRemainderTicks')
        ReplaySource=@('Format','Name','File','Sha256','Reader','ReaderVersion','ReaderSha256')
        LinkedReplaySource=@('Format','Name','File','Sha256','Reader','ReaderVersion','ReaderSha256')
        ScanRecords=@('OffsetMs','DurationMs','State','Type','Skip','Target','Process','Pid','Reason','ReportedStart','ReportedEnd','PidSource','CallerIdToken','ScannedProcessId','ThreadId')
        CabLogSources=@('File','Copy','Headers','Selected','Limited','SourceHash')
        CabEventCounts=@('File','Copy','Area','Id','Outcome','Headers','Selected','Limited')
        CabEvents=@('File','Copy','Line','Timestamp','Area','Id','Outcome','ScanId','ThreatId','TestLabel','Version','ErrorCode','Conflicts')
        CabScanIds=@('File','ScanId','State','StartLine','EndLine','EndId')
        SkipGroups=@('File','Date','Reason','ErrorCode','TargetType','Count','FirstLine','LastLine','FirstRecorded','LastRecorded')
        SkipSources=@('File','Sha256','Count','FirstLine','Unrecognised')
        CacheReferences=@('Family','Reference','ReferenceHash','Status','Variants','Target','TargetHash','Bytes','GeoMappings','SamplingBuckets','ProcessBuckets','ProcessPatterns','ForceServiceDetermination')
        SignatureSources=@('Id','File','Sha256','Verified','Copy','Status','Limit','Lines','Attempts','LongLines','Malformed','Ignored','WarningLines','FirstWarning','ContextOmitted','DuplicateOf')
        SignatureAttempts=@('Id','SourceId','StartUtc','EndUtc','Seconds','Outcome','Product','UpdateProduct','ResultProduct','ProductId','ProductStatus','EngineVersion','StubVersion','Administrator','PayloadVersion','CommandStub','WindowsUpdateStub','Package','PackageId','UpdateId','ResultPackage','PhaseCount','Validated','Mismatches','Downgrades','DeltaFailure','BddFailure','ErrorCode','Warnings','LocationChanged','SignaturesUpdated','ClockIssue','Conflict','Partial','StartLine','EndLine','LastLine','SuccessLine','FailureLine')
        SignatureComponents=@('AttemptId','Component','Installed','Sha256','Target','Original','Updated','Change','Mismatch','InventoryLine','TargetLine','ValidationLine')
        SignatureFiles=@('AttemptId','Stage','Name','Version','FromVersion','ToVersion','Sha256','Line')
        SignatureContext=@('AttemptId','Stage','Line','Text')
        OperationalSources=@('Id','File','Sha256','Verified','Copy','Status','Limit','Lines','Attempts','LongLines','Malformed','Ignored','WarningLines','FirstWarning','DuplicateOf')
        OperationalRecords=@('SourceId','Line','LastLine','Id','Level','Stamp','Clock','Execution','Pid','Tid','Boundary','Conflicts','Measurements')
        OperationalChanges=@('SourceId','Line','Result','OldLine','OldState','OldPath','OldValue','NewLine','NewState','NewPath','NewValue')
        RegistrySources=@('Id','File','Sha256','Verified','Copy','Status','Limit','Lines','Attempts','LongLines','Malformed','Ignored','WarningLines','FirstWarning','DuplicateOf')
        RegistryValues=@('SourceId','Line','StoreLine','KeyLine','Store','Key','Name','Type','State','Value','Comparison','Effective','SettingIndex')
        ServiceSources=@('Id','File','Sha256','Verified','Copy','Status','Limit','Lines','Attempts','LongLines','Malformed','Ignored','WarningLines','FirstWarning','DuplicateOf')
        ServiceGroups=@('SourceId','Kind','Records','Lines','Timed','Zoned','Issues','FirstLine','LastLine')
        ServiceRecords=@('SourceId','Line','Span','Kind','Stamp','Status','Metrics')
        CommandSources=@('Id','File','Sha256','Verified','Copy','Status','Limit','Lines','Attempts','LongLines','Malformed','Ignored','WarningLines','FirstWarning','DuplicateOf')
        CommandAttempts=@('Id','SourceId','Command','Operation','Options','UnknownOptions','HeaderLine','StartLine','EndLine','LastLine','DetailLines','Start','End','Clock','Seconds','Level','ReturnCode','ReturnConflict','FirstCode','WarningLines','ErrorLines','Damaged','RepeatedStart')
        CommandSignals=@('SourceId','AttemptId','Line','Level','Code','ReturnValue')
        CommandHistory=@('Operation','Commands','Ended','WithMarkers','FailureLines','SourceFile','SourceHash','Copy','FirstLine','LastLine','FirstMarker','Limited')
        LogMarkers=@('SourceFile','Line','Timestamp','Clock','LogType','Marker','TestLabel','DigestStatus','Sha256','TestDigest','SourceHash')
        LogDigests=@('Sha256','TestDigest','Sources','Records','MPLog','MPDetection','Mismatches')
        ProcessEstimates=@('Timestamp','ProcessImageName','ProcessPath','ProcessName','ImageName','Pid','ImpactPercent','EstimatedImpact','TotalTimeMs','Count','MaxTimeMs','MaxTimeFile','Format','SourceLog','Line')
        SupportFindings=@('FindingId','Severity','Category','Summary','SourceFile','SourceHash','Parser','EvidenceType','Line','Count','NextStep')
        SupportMembers=@('HeaderHint','File','Bytes','ModifiedUtc','Sha256','Parser','ParserStatus')
        TraceLink=@('Method','RecordingSha256','AuditSha256','ReplaySha256','MatchedRanks','RequestedStartMs','RequestedEndMs','TraceSpanMs','SamplesInTrace','SamplesOutside','WorkloadStartMs','WorkloadEndMs','ReplayMinDurationMs','ReplayScanLimit','ReplayTopN')
        EventHeaders=@('Log','Channel','Provider','Id','Timestamp','Level','Record')
        LinkedEvents=@('Kind','Outcome','Link','Log','Stream','StartUtc','StartId','StartRecord','EndUtc','EndId','EndRecord','ElapsedMs','Threat','Action','ErrorCode','Responses','PriorErrors')
        OperationalEvents=@('Timestamp','Area','Id','Record','Outcome','RuleId','ScanId','Version','PreviousVersion','ErrorCode','Log','Stream','IntelligenceIndex','UpdateTypeIndex','SourceIndex','StateIndex')
        MitigationEvents=@('Timestamp','Channel','Id','Version','Record','Mitigation','Outcome','Image','Log')
        MitigationCoverage=@('Log','Limit','Returned','Rejected','Limited','Unavailable','Status')
        EventCollection=@('Log','Category','Limit','Returned','Rejected','Limited','Unavailable','Status')
        UpdateHistory=@('Area','IntelligenceIndex','Records','Successes','Failures','LastVersion','LastSuccessUtc','MedianGapHours','LongestGapHours','OrderVerified','Log','Stream')
        UpdateFailures=@('Timestamp','Area','IntelligenceIndex','Id','Record','Outcome','ErrorCode','Status','NextRecord','NextUtc','NextVersion','GapHours','SourceIndex','StateIndex','UpdateTypeIndex','Log','Stream')
        Detections=@('Timestamp','Id','Record','DetectionId','Threat','Outcome','Action','ActionId','ErrorCode','Log','Stream')
        RuntimeChecks=@('Area','State','Observation','Source','NextStep')
        MitigationPolicy=@('Applications','SystemSections','Flags','Conflicts','Unparsed','SourceFile','SourceHash')
        MitigationSettings=@('Scope','Application','Mitigation','Setting','Value','Status','SourceFile','Line','SourceHash')
        DeviceSources=@('SourceFile','SourceHash','Documents','DecodingLayers','ReportedDefault','DefaultConflict','GroupDocument','RuleDocument','GroupCount','RuleCount')
        DeviceGroups=@('GroupId','Name','Type','MatchType','Properties','Supported','SourceFile','SourceHash')
        DeviceDescriptors=@('GroupId','Group','Property','Value','Supported')
        DeviceRules=@('RuleId','Name','Included','Excluded','Parameters','Entries','Unresolved','ScopeKnown','SourceFile','SourceHash')
        DeviceEntries=@('RuleId','Rule','EntryId','Order','Action','AccessMask','Operations','UnknownBits','Options','Sid','ComputerSid','ParameterGroups','Restricted','SourceFile','SourceHash','ConditionMode','ConditionCount','EntryKnown')
        DeviceConditions=@('RuleId','EntryId','Order','Type','MatchType','GroupIds','Supported','SourceFile','SourceHash')
        Services=@('Name','State','StartType')
        RuleCoverage=@('Rule','RuleId','Action','ExceptionRows','Blocked','Audited','Overrides')
        RuleExceptions=@('Rule','RuleId','Value','Index')
        GlobalASRExceptions=@('Value')
        ControlledFolders=@('Kind','Value')
        LoadEvidence=@('Mode','StartMs','EndMs','OverlapMs','Files','Bytes','CustomScan','Children','CleanupVerified','MatchedCount','Examined','Verdict','InventorySha256')
        LoadMatches=@('Rank','OffsetMs','File','Process','DurationMs')
        HelperEvidence=@('Method','ThisRun','Other','Unresolved','MatchedScans')
        LoadReplay=@('Examined','Coverage','MatchedCount','DistinctFiles','HelperScans','TotalMs','InventorySha256')
        ReplayMatches=@('Rank','OffsetMs','File','Process','Helper','Type','DurationMs')
        Settings=@('Setting','Value','Source','CSP','Key','File','SourceHash','Projection')
        SettingOrigins=@('SettingIndex','Record','Origin','OriginMatch','Impact','ImpactState','ImpactIndex','MdmFlip','PoliciesState','PolicyCount','Compared','Different','TraceState','TraceCount')
        PolicyValues=@('SettingIndex','Position','Origin','Kind','Value','Comparison','ProcessField')
        SettingTrace=@('SettingIndex','Position','Token')
        ExclusionSources=@('EntryIndex','Type','Kind','SourceFile','SourceHash','Line','Store','SettingIndex','ItemIndex','PolicyIndex','ChangeIndex','EntryLabel')
        ExclusionCoverage=@('Format','Limited','EntryCount','Observations','PolicyItems','PolicyUnmatched','PolicyUnreadable')
        ExclusionLists=@('SettingIndex','PolicyIndex','Items','Matched','Unmatched','Unreadable')
        ExclusionOrigins=@('Type','Value','Effective','Assessment','ListConfiguredBy','EntryConfiguredBy','RegistryStores','HistoricalEvidence','Locations')
        ChangeHistory=@('Timestamp','Setting','Field','Source','File','Copy','SourceId','Line','EventLine','EventIndex')
        ChangeSources=@('Id','File','Copy','Sha256','Verified','Status','DuplicateOf','Limit','Lines','Attempts','LongLines','Malformed','Ignored')
        ChangeEvents=@('SourceId','Line','Timestamp','Clock','Form','Fields')
        AnalyzerFiles=@('File','Scenario','Parser','Status','Signals','Bytes','ModifiedUtc','Sha256','ComponentCount','SensorSourceId')
        AnalyzerOptions=@('Option','Scenario','Request','Coverage','Evidence','Full','Limited','Unavailable','RelatedCount','Members',
            'CompanionCount','Companions','SourceFile','SourceHash','HeaderLine','Line','LastLine','Mentions','Disabled','Lines','OffLines')
        AnalyzerFindings=@('Severity','Category','Id','Check','CheckResult','Guidance','SourceFile','SourceHash')
        ConnectivityTests=@('Test','Target','Context','Status','Methods','Succeeded200','Failed','Absent','Other','SourceFile','Line','SourceHash')
        ProxyMethods=@('Test','Target','Context','Number','Method','Outcome','Code','SourceFile','Line','SourceHash')
        CertificateChecks=@('Target','Observation','SourceFile','Line','SourceHash')
        SecurityCenter=@('Area','Health','SourceFile','Line','SourceHash')
        EngineTime=@('Status','Source','Cores','SpanMs','KernelMs','UserMs','TotalMs','HostPercent')
        WatchSummary=@('BaseUtc','RecordSeconds','Windows','Samples','Series','Measurements','DuplicateSources','DuplicateSamples','MissingLabels','CadenceSeconds','ThresholdPct','AverageMinutes','HighSamples','Episodes','InsufficientSamples','ScanTicks','ListedTicks','AmsiTicks','CoveredTicks','OverlapTicks','GapTicks','MeanCpu','PeakCpu')
        WatchSources=@('Id','Kind','Sha256','Bytes','Rows','Copies')
        WatchWindows=@('Id','SourceId','StartUtc','EndUtc','OffsetTicks','SpanTicks','RecordSeconds','ScanTicks','ListedTicks','CollectorTicks','CpuSamples','MeanCpu','PeakCpu','DuplicateStartWarnings','TraceBytes','TraceHash','CpuStatus','CpuDrops','CpuTailTicks')
        WatchSeries=@('Id','Category','Item','WindowsSeen','Count','TotalTicks','PeakTicks')
        WatchMeasurements=@('SeriesId','WindowId','Count','TotalTicks','PeakTicks')
        WatchSamples=@('OffsetTicks','CpuPct','WindowSamples','SpanTicks','RollingPct','State')
        IoSummary=@('Origin','Clock','SourceHash','CapturedUtc','Description','ProcessFilter','Retained','MissingPaths','MissingNames','AvailableGroups','ImportedGroups','ImportedDirectories','ImportedProcesses','ImportedExtensions','ReportedFraction','BaselineSource','CreateUs','ReadUs','WriteUs','DeleteUs','Requests','TotalUs','MinUs','MeanUs','P50Us','P95Us','P99Us','MaxUs','Success','Informational','Warnings','Errors','BaselineUs','AboveBaselineUs','Ratio','LegacyMeanUs','LegacyRatio')
        IoGroups=@('Dimension','Rank','Key','Requests','TotalUs','MinUs','MeanUs','P50Us','P95Us','P99Us','MaxUs','Success','Informational','Warnings','Errors','BaselineUs','AboveBaselineUs','Ratio','LegacyMeanUs','LegacyRatio','SourceRatio')
        IoOperations=@('Ordinal','Utc','ProcessId','ProcessName','Operation','Path','DurationUs','StatusCode','Status','OffsetTicks','DurationTicks','Directory','Extension')
        IoFilters=@('DriverName','Instances','Altitude','VendorProduct')
        IoCapture=@('ScopeRoot','ProcessId','DurationSeconds','Limit','FilterStatus','SessionClosed','Eligible','Pairs','TotalTicks','RetainedTicks','Omitted','Pending','CapacityDrops','OpenFiles','ReusedRequests','ReusedObjects','InvalidTimes','InvalidSchema','InvalidNames','StreamRequests','SkippedDirectories','MissingKeys','Unconfirmed','UnknownPids','LostEvents','LostBuffers')
        IoCalibration=@('Ordinal','CreateUs','ReadUs','WriteUs','DeleteUs')
        IoScanCoverage=@('Pairs','Omitted','LostEvents','LostBuffers','InvalidTimes','Pending','MissingActivity','OrphanStops','IdConflicts','DuplicateStarts','AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','MatchingScans','OverlappingScans','OverlappingOperations','Intersections','OperationTicks')
        IoScans=@('FileOrdinal','OffsetTicks','DurationTicks','Operations','OverlapTicks')
        IoOverlap=@('Ordinal','Scans','OverlapTicks')
        StreamSummary=@('CaptureId','Mode','SourceHash','SnapshotMs','RecordCount','Starts','Stops','Pairs','Retained','Omitted','Pending','OrphanStops','MissingActivity','DuplicateStarts','AmbiguousStops','IdConflicts','InvalidTimes','DroppedStarts','ExpiredStarts','InvalidSchema','LostEvents','LostBuffers','CounterErrors','LateSamples','IsReplay','TotalMs','RetainedMs','SpanMs','BusyMs','OverlapMs','P50Ms','P95Ms','Peak')
        StreamPairs=@('StartUtc','EndUtc','AtMs','RequestId','Activity','Process','Pid','Path','DurationMs','DurationTicks')
        ArchiveIndex=@('SourceFile','Kind','State','Records','Timed','MissingProvider','Groups','Ungrouped','FirstUtc','LastUtc','SpanMs','SourceHash')
        ArchiveEventGroups=@('SourceFile','Kind','ProviderId','Id','Level','Count','Timed','FirstUtc','LastUtc','SourceHash')
        ArchiveJournals=@('SourceFile','SourceHash','Bytes','State','ChecksumOrder','PageSize','Frames','VerifiedFrames','TrailingBytes','UniquePages','Commits','LastCommit','DatabasePages','IndexFile','IndexHash','IndexBytes','IndexState','IndexFrame','IndexPages','Backfill','Mapped')
        ArchiveStructures=@('SourceFile','Format','State','Bytes','Records','Detail','SourceHash')
        TraceIndex=@('SourceFile','Scenario','Sampled','Timed','Limit','Limited','FirstUtc','LastUtc','SpanMs','ProviderCount','MissingProvider','ProviderSummary','SourceHash')
        RecordedPerformance=@('Category','Rank','Count','DurationMs','MinimumMs','AverageMs','MaximumMs','MedianMs','ScanType','SourceFile','SourceHash')
        SensorSources=@('Id','Role','File','Status','Sha256')
        SensorReadings=@('SourceId','Side','Field','State','Group','Occurrences','Observation')
        SensorChecks=@('Field','Left','Right','Outcome','LeftSources','RightSources')
        Components=@('Observation','Section','Field','Setting','Value','Alert','Withheld','SourceFile','SourceHash')
        Software=@('Product','Version','Publisher','Installed','Source')
        Packages=@('Name','Version','Architecture','Status','SignatureKind','SourceFile')
        UpdateReferences=@('KB','Mentions','SourceFile')
        Reviews=@('Ticket','Owner','Decision','Reason','AtUtc','ReviewByUtc','RollbackPlan','ReportSha256','BaselineSha256')
        MdatpSession=@('Step','Check','Captured','Status','Level')
        MdatpSummary=@('Metric','Count','ReportedEvents','TimedRows','SourceCount','RowCount','DurationMs','InputKind','DeclaredSources',
            'ReportedSeconds','ReportedRate','ListedPct','RemainingEvents','SyscallCount','SyscallIdCount','SyscallRowCount','Step')
        MdatpSyscalls=@('Id','Rows','Count','SharePct','Step')
        MdatpSyscallRows=@('Row','Line','Id','Count','Step')
        MdatpSources=@('Source','Identity','Rows','Count','SharePct','DurationMs','Step')
        MdatpRecords=@('Row','Source','Identity','Name','Pid','Count','DurationMs','Auth','Notify','PidCount','Line','Step')
        WorkloadMeasurement=@('Warmup','Succeeded','Count','MinimumMs','MedianMs','MaximumMs','P95Ms','MadMs')
        TimedRepetitions=@('Iteration','ElapsedMs')
        BenchmarkWindows=@('StartMs','DurationMs','IntervalMs','Readings','JointSamples','CoveragePct','LongestGapMs','Ready','Reasons')
        BenchmarkChanges=@('BaselineInput','Timing','Outcome','TradeOff','TailWorse','CpuDropPoints','CpuDropPct','RamRisePoints',
            'Metric','BeforeCount','AfterCount','BeforeMs','AfterMs','BeforeMean','AfterMean','Delta','ChangePct','BeforeMedian','AfterMedian',
            'BeforeP95','AfterP95','BeforePeak','AfterPeak','MinCpuImprovementPoints','MinCpuImprovementPct','MaxRamIncreasePoints','Reasons',
            'BaselineCapture','CurrentCapture','TimingReasons')
        ResourcePressure=@('Status','CoveragePct','CoverageMet','MeanThreshold','PeakThreshold','MinimumTargetShare','MinimumTargetMs',
            'Cores','MeanThresholdCores','PeakThresholdCores','DefenderCpuMeanCores','DefenderCpuPeakCores')
    }
    if ($Profile) {
        $sheets.FleetCapacity=@('Latest','Assigned','State','Attention','ShareWarningPct','Cores','DurationMs','Readings','Pairs','CoveragePct',
            'LongestGapMs','HostCpu','DefenderCpu','DefenderP95','DefenderPeak','CpuCores','CpuSharePct','RestPerDefender',
            'DefenderMiB','MemorySharePct','DefenderPrivateMiB','PrivateSharePct','DefenderIoMiBs','IoSharePct','ObserverCpu','UnassignedCpu','Leader','LeaderCpu','DefenderRank',
            'ObservedFrames','ObservedCoveragePct','ObservedLeader','ObservedLeaderSeconds','ObservedDefenderRank',
            'Incompatible','OutsideWindow','Clustered','GroupConflicts','GroupFrames','InvalidGroups','ProcessFrames','InvalidProcesses')
        $sheets.FleetGroups=@('Group','Readings','CpuReadings','CoveragePct','Cpu','Peak','P95','CpuSharePct','CpuCores','CpuSeconds','MiB',
            'MemorySharePct','PrivateMiB','PrivateSharePct','IoMiBs','IoSharePct','InstancesPeak')
        $sheets.FleetProcesses=@('Name','Rank','ObservedRank','ObservedCpuSeconds','ObservedCoveragePct','ObservedSharePct')+$sheets.FleetGroups
        $sheets.FleetTimeline=@('AtMs','CoveredMs','HostCpu','DefenderCpu','CpuSharePct','ObserverCpu','UnassignedCpu','Paired','CpuConflict','FamilyConflict','Observed','OutsideWindow','Clustered','HasGroups',
            'HasProcesses','Defender','Office','Citrix','Browsers','Windows','FSLogix','Other')
        $sheets.FleetMatrix=@('Latest','State','Defender','Citrix','FSLogix','Office','Browsers','Windows','Other')
        $sheets.FleetMetrics=@('Metric','Label','Unit','Hosts','Mean','Median','P95','Minimum','Maximum')
        $sheets.FleetDefender=@('Name','Hosts','TopHosts','MeanSharePct','MedianSharePct','P95SharePct','MaxSharePct','MedianCoveragePct')
        $sheets.FleetGroupSummary=@('Group','Hosts','MeanCpuSharePct','MedianCpuSharePct','P95CpuSharePct','MaxCpuSharePct')
        $sheets.FleetFailures=@('Server','Stage')
    }
    # Bind only trusted, fixed columns. No report string is ever a sheet name,
    # relationship, formula, hyperlink or cell reference.
    # Resolve simple paths once per worksheet. An absent section costs one
    # lookup per input, without dispatching a switch or serialising any rows.
    $rowPaths=@{
        Runs='ReportMetadata'
        FirewallSources='FirewallLog.Sources'
        FirewallHeaders='FirewallLog.Headers'
        FirewallRecords='FirewallLog.Rows'
        FirewallIssues='FirewallLog.Issues'
        FirewallGroups='FirewallLog.Groups'
        FirewallCoverage='FirewallLog.Coverage'
        ImportContext='SourceInfo.Context'
        MdatpSession='Mdatp.Steps'
        MdatpSummary='Mdatp'
        MdatpSyscalls='Mdatp.SyscallGroups'
        MdatpSyscallRows='Mdatp.SyscallRows'
        MdatpSources='Mdatp.Groups'
        MdatpRecords='Mdatp.Rows'
        StationCapture='StationTiming'
        StationIntervals='StationTiming.Frames'
        CpuWindows='ResourceActivity.Windows'
        WorkloadGroups='ResourceActivity.Groups'
        ASR='Endpoint.ASR'
        BreakdownProvider='ScanBreakdown.Provider'
        BreakdownThreads='ScanBreakdown.Provider.Rows'
        BreakdownActivities='ScanBreakdown.Provider.Activities'
        BreakdownMessages='ScanBreakdown.Provider.Messages'
        StationOptions='Workstation'
        StationSources='Workstation.Sources'
        StationWindows='Workstation.Windows'
        StationTrends='Workstation.Trends'
        StationGroups='Workstation.Groups'
        BuildSources='BuildTimings.Sources'
        BuildRuns='BuildTimings.Runs'
        BuildSteps='BuildTimings.Steps'
        BuildPairs='BuildTimings.Pairs'
        DeveloperPlan='DeveloperBaseline.Plan'
        DeveloperProcessors='DeveloperBaseline.Processors'
        DeveloperStatus='DeveloperBaseline.Status'
        DeveloperAssemblies='DeveloperBaseline.Assemblies'
        DeveloperSummary='DeveloperBaseline.Summary'
        DeveloperSamples='DeveloperBaseline.Samples'
        TrialSource='ScanBreakdown.TrialLink.Source'
        TrialSeries='ScanBreakdown.TrialLink.Series'
        TrialRuns='ScanBreakdown.TrialLink.Trials'
        TrialWindows='ScanBreakdown.TrialLink.Windows'
        TrialLinks='ScanBreakdown.TrialLink.Links'
        TrialSummary='ScanBreakdown.TrialLink.Summary'
        BreakdownScope='ScanBreakdown.Scope'
        BreakdownQueries='ScanBreakdown.Queries'
        BreakdownOverview='ScanBreakdown.Overview'
        BreakdownGroups='ScanBreakdown.Groups'
        BreakdownScans='ScanBreakdown.Scans'
        BreakdownNotes='ScanBreakdown.Notes'
        ScanBatchScope='ScanBatch'
        ScanRecordings='ScanBatch.Recordings'
        ScanVolumes='ScanBatch.Volumes'
        ScanGroupCoverage='ScanBatch.Groups'
        ScanRanking='ScanBatch.Rankings'
        ResponseSources='ResponseHistory.Coverage'
        ResponseCounts='ResponseHistory.Summary'
        ThreatActivity='ResponseHistory.Activity'
        ResponseCases='ResponseHistory.Cases'
        ResponseRecords='ResponseHistory.Detections'
        ResponseEvents='ResponseHistory.Events'
        ThreatSummaries='ResponseHistory.Threats'
        ReviewScope='Remediation'
        ReviewCounts='Remediation.Summary'
        FindingQueue='Remediation.Findings'
        ReviewDays='Remediation.Days'
        ReviewDevices='Remediation.Devices'
        InstalledSoftware='Remediation.Inventory'
        UpdateCoverage='Remediation.Actions'
        ReviewInputs='Remediation.Inputs'
        ReviewReferences='Remediation.Reference'
        Exposure='Exposure.Records'
        NvdSummary='Exposure.Nvd.Summary'
        NvdSources='Exposure.Nvd.Sources'
        NvdAdvisories='Exposure.Nvd.Rows'
        ExposureSummary='Exposure.Summary'
        Remediations='Exposure.Remediations'
        ExposureChanges='Exposure.Comparison.Changes'
        ImportSources='Exposure.Inputs'
        References='Exposure.Reference'
        ReplaySource='SourceInfo'
        LinkedReplaySource='TraceLink.ReplaySource'
        ScanRecords='ScanProfile.Rows'
        CabLogSources='CABIntelligence.OperationalHistory.Sources'
        CabEventCounts='CABIntelligence.OperationalHistory.Summary'
        CabEvents='CABIntelligence.OperationalHistory.Rows'
        CabScanIds='CABIntelligence.OperationalHistory.Scans'
        SkipGroups='CABIntelligence.ScanSkips.Groups'
        SkipSources='CABIntelligence.ScanSkips.Sources'
        CacheReferences='CABIntelligence.CacheReferences'
        SignatureSources='CABIntelligence.SignatureHistory.Sources'
        SignatureAttempts='CABIntelligence.SignatureHistory.Attempts'
        SignatureComponents='CABIntelligence.SignatureHistory.Components'
        SignatureFiles='CABIntelligence.SignatureHistory.Files'
        SignatureContext='CABIntelligence.SignatureHistory.Context'
        OperationalSources='SupportBundle.OperationalLog.Sources'
        OperationalRecords='SupportBundle.OperationalLog.Events'
        OperationalChanges='SupportBundle.OperationalLog.Changes'
        RegistrySources='SupportBundle.Registry.Sources'
        RegistryValues='SupportBundle.Registry.Values'
        ServiceSources='SupportBundle.ServiceLogs.Sources'
        ServiceGroups='SupportBundle.ServiceLogs.Groups'
        CommandSources='CABIntelligence.CommandHistory.Sources'
        CommandAttempts='CABIntelligence.CommandHistory.Attempts'
        CommandSignals='CABIntelligence.CommandHistory.Signals'
        CommandHistory='CABIntelligence.MpCmdRunLogs.Operations'
        LogMarkers='CABIntelligence.DetectionLogs.Rows'
        LogDigests='CABIntelligence.DetectionLogs.Digests'
        ProcessEstimates='CABIntelligence.MPLogHighlights.ImpactRecords'
        SupportFindings='CABIntelligence.Findings'
        SupportMembers='CABIntelligence.Manifest.Files'
        EventHeaders='SupportBundle.Events'
        LinkedEvents='@Evidence.Activity.Incidents'
        OperationalEvents='@Evidence.Activity.Events'
        MitigationEvents='@Evidence.MitigationActivity.Rows'
        MitigationCoverage='@Evidence.MitigationActivity.Selections'
        EventCollection='@Evidence.Activity.Selections'
        UpdateHistory='@Evidence.Activity.Updates.Families'
        UpdateFailures='@Evidence.Activity.Updates.Failures'
        Detections='@Evidence.Detections'
        RuntimeChecks='Endpoint.Readiness.Checks'
        Services='Endpoint.Services'
        RuleCoverage='Endpoint.ASRReview.Rules'
        RuleExceptions='Endpoint.ASRReview.RuleExceptions'
        ControlledFolders='Endpoint.ControlledFolders'
        LoadMatches='LoadEvidence.Matches'
        HelperEvidence='LoadEvidence.Helper'
        ReplayMatches='LoadReplay.Matches'
        Settings='CABIntelligence.Settings'
        SettingOrigins='CABIntelligence.SettingOrigins.Rows'
        PolicyValues='CABIntelligence.SettingOrigins.Policies'
        SettingTrace='CABIntelligence.SettingOrigins.Trace'
        ExclusionOrigins='CABIntelligence.ExclusionEvidence'
        ExclusionSources='CABIntelligence.ExclusionTrail.Rows'
        ExclusionCoverage='CABIntelligence.ExclusionTrail'
        ExclusionLists='CABIntelligence.ExclusionTrail.Lists'
        ChangeHistory='CABIntelligence.ChangeHistory'
        ChangeSources='CABIntelligence.ChangeSources.Sources'
        ChangeEvents='CABIntelligence.ChangeSources.Events'
        AnalyzerFiles='SupportBundle.Files'
        AnalyzerOptions='SupportBundle.Options'
        AnalyzerFindings='SupportBundle.Findings'
        ConnectivityTests='SupportBundle.Connectivity.Tests'
        ProxyMethods='SupportBundle.Connectivity.Attempts'
        CertificateChecks='SupportBundle.Connectivity.Certificates'
        SecurityCenter='SupportBundle.Connectivity.SecurityCenter'
        WatchSummary='WatchHistory.Summary'
        WatchSources='WatchHistory.Sources'
        WatchWindows='WatchHistory.Windows'
        WatchSeries='WatchHistory.Series'
        WatchSamples='WatchHistory.Samples'
        IoSummary='IoTrace.Summary'
        IoGroups='IoTrace.Groups'
        IoOperations='IoTrace.Rows'
        IoFilters='IoTrace.Filters'
        IoCapture='IoTrace.Capture'
        IoCalibration='IoTrace.Calibration'
        IoScanCoverage='IoTrace.ScanCoverage'
        IoScans='IoTrace.Scans'
        IoOverlap='IoTrace.Overlap'
        StreamSummary='TraceStream'
        StreamPairs='TraceStream.Rows'
        ArchiveIndex='SupportBundle.Inspection.Sources'
        ArchiveEventGroups='SupportBundle.Inspection.EventGroups'
        ArchiveJournals='SupportBundle.Inspection.Journals'
        ArchiveStructures='SupportBundle.Inspection.Structures'
        TraceIndex='SupportBundle.TraceIndex'
        RecordedPerformance='SupportBundle.PerformanceRows'
        SensorSources='SupportBundle.SensorIdentity.Sources'
        SensorReadings='SupportBundle.SensorIdentity.Readings'
        SensorChecks='SupportBundle.SensorIdentity.Checks'
        Components='SupportBundle.Components'
        Software='SupportBundle.Software'
        Packages='SupportBundle.Packages'
        UpdateReferences='SupportBundle.UpdateReferences'
    }
    # Derived sheets have explicit prerequisites. A report property bearing
    # their name must never be treated as a precomputed result.
    $derived=@{
        StationFamilies='StationDetails'
        StationMemory='Workstation';StationResponse='Workstation';StationDesktop='Workstation';StationCpu='Workstation'
        StationPool='Workstation';StationProcesses='Workstation';StationEvents='Workstation'
        PreferenceSamples='Preferences';PreferenceFields='Preferences';PreferenceChanges='Preferences'
        PreferenceWindows='Preferences';PreferenceEvents='Preferences'
        FirewallRuleSources='PolicyStores';FirewallRules='PolicyStores';FirewallRulePairs='PolicyStores'
        VersionChecks='Versions';VersionChanges='Versions';VersionReference='Release'
        BuildSummary='Build';BuildFolders='Build';BuildProcesses='Build';BuildMembers='Build';BuildOmissions='Build'
        MitigationPolicy='HasPolicy';MitigationSettings='HasPolicy'
        DeviceSources='HasPolicy';DeviceGroups='HasPolicy';DeviceDescriptors='HasPolicy'
        DeviceRules='HasPolicy';DeviceEntries='HasPolicy';DeviceConditions='HasPolicy'
        BenchmarkWindows='Benchmark';BenchmarkChanges='Benchmark';TimedRepetitions='Timed'
        ServiceRecords='Bundle';GlobalASRExceptions='Endpoint';WatchMeasurements='Watch'
    }
    if ($Profile) {
        foreach ($key in $sheets.Keys) {
            if ($key -like 'Fleet*') { $derived[$key]='Fleet' }
        }
    }
    $contexts=@(for ($pos=0;$pos -lt $reports.Count;$pos++) {
        $report=$reports[$pos]
        $metadata=Get-Prop $report ReportMetadata
        $endpoint=Get-Prop $report Endpoint
        $bundle=Get-Prop $report SupportBundle
        $activity=Get-Prop $report Mdatp
        $cab=Get-Prop $report CABIntelligence
        $build=$versions=$null
        if (-not $Redact) {
            $versions=Get-DefenderVersionEvidence $report
            $ranked=Get-MeasurementField $report PerformanceImpactTable
            if ($ranked -is [array] -and $ranked.Length) { $build=Get-DefenderBuildCosts $report }
        }
        @{
            Report=$report;Identity=@((Get-Prop $metadata ComputerName),(Get-Prop $metadata GeneratedAt))
            Preferences=if ((Get-Prop $report PreferenceHistory) -and -not $Redact) { [DefenderEvidence.Preferences]::Read($report) } else { $null }
            PolicyStores=if ((Get-Prop $report FirewallPolicy) -and -not $Redact) { Get-DefenderFirewallRuleViews $report } else { $null }
            Endpoint=$endpoint;Bundle=$bundle;Cab=$cab;Build=$build;Versions=$versions
            Session=if ((Get-Prop $activity Metric) -ceq 'Session') { $activity } else { $null }
            Release=if (-not $Redact) { Get-ConfigurationSection $report VersionReference } else { $null }
            Evidence=if ($bundle) { $bundle } else { $endpoint }
            HasPolicy=$null -ne $endpoint -or $null -ne $cab
            Benchmark=$windowsByInput.ContainsKey($pos+1);Timed=$null -ne (Get-Prop $report WorkloadMeasurement)
            Workstation=$null -ne (Get-Prop $report Workstation)
            StationDetails=(Get-Prop (Get-Prop $report StationTiming) ProcessDetails) -eq $true
            Watch=$null -ne (Get-Prop $report WatchHistory);Fleet=$null -ne $Profile
        }
    })
    function Get-MdatpSessionRows($Session,[string]$Table) {
        $path=$rowPaths[$Table]
        foreach ($step in $Session.Steps) {
            if ($null -eq $step.Data) {continue}
            $items=$step.Data
            if ($path -ne 'Mdatp') {
                $items=Get-ConfigurationSection $items $path.Substring(6)
            }
            foreach ($value in $items) {
                if ($null -eq $value) {continue}
                $copy=@{Step=$step.Step}
                foreach ($field in $sheets[$Table]) {
                    if ($field -eq 'Step') {continue}
                    $property=$value.PSObject.Properties[$field]
                    if ($property) { $copy[$field]=$property.Value }
                }
                $copy
            }
        }
    }
    function Get-DerivedRows([string]$Name,$Report,$Context) {
        $endpoint=$Context.Endpoint
        $bundle=$Context.Bundle
        $cab=$Context.Cab
        switch ($Name) {
            FirewallRuleSources { $Context.PolicyStores.Sources }
            PreferenceSamples { $Context.Preferences.Samples }
            PreferenceFields { $Context.Preferences.Fields }
            PreferenceChanges { $Context.Preferences.Changes }
            PreferenceWindows { $Context.Preferences.Windows }
            PreferenceEvents { $Context.Preferences.Events }
            FirewallRules { $Context.PolicyStores.Rows }
            FirewallRulePairs { $Context.PolicyStores.Comparisons }
            VersionChecks { $Context.Versions.Rows }
            VersionReference { Get-DefenderVersionRelation $Context.Versions $Context.Release }
            VersionChanges {
                if ($ordinal -gt 1) {
                    $pair=Compare-DefenderVersionEvidence $contexts[0].Versions $Context.Versions
                    foreach ($item in $pair.Rows) {
                        $v=@{BaselineInput=1;Comparison=$pair.State;Baseline=$pair.Baseline;Current=$pair.Current}
                        foreach ($field in $item.PSObject.Properties) { $v[$field.Name]=$field.Value }
                        $v
                    }
                }
            }
            BuildSummary { $Context.Build.Summary }
            BuildFolders { $Context.Build.Folders }
            BuildProcesses { $Context.Build.Processes }
            BuildMembers { $Context.Build.Members }
            BuildOmissions { $Context.Build.Omitted }
            FleetCapacity { $Profile.Workers[$ordinal-1].Summary }
            FleetGroups { $Profile.Workers[$ordinal-1].Groups }
            FleetProcesses { $Profile.Workers[$ordinal-1].Processes }
            FleetTimeline { $Profile.Workers[$ordinal-1].Timeline }
            FleetMatrix {
                $worker=$Profile.Workers[$ordinal-1]
                $matrix=@{Latest=$worker.Summary.Latest;State=$worker.Summary.State}
                if ($worker.Matrix) {
                    foreach ($key in 'Defender','Citrix','FSLogix','Office','Browsers','Windows','Other') {
                        $matrix[$key]=$worker.Matrix.$key
                    }
                }
                $matrix
            }
            FleetMetrics { if ($ordinal -eq 1) { $Profile.Metrics } }
            FleetDefender { if ($ordinal -eq 1) { $Profile.DefenderFamilies } }
            FleetGroupSummary { if ($ordinal -eq 1) { $Profile.GroupSummary } }
            FleetFailures { if ($ordinal -eq 1) { $Failed } }
            MitigationPolicy {
                foreach ($owner in $endpoint,$cab) { Get-Prop $owner MitigationPolicy }
            }
            MitigationSettings {
                foreach ($owner in $endpoint,$cab) { Get-Prop (Get-Prop $owner MitigationPolicy) Settings }
            }
            { $_ -in 'DeviceSources','DeviceGroups','DeviceDescriptors','DeviceRules','DeviceEntries','DeviceConditions' } {
                foreach ($owner in $endpoint,$cab) { Get-Prop (Get-Prop $owner DeviceControlPolicy) $Name.Substring(6) }
            }
            BenchmarkWindows {
                if ($windowsByInput.ContainsKey($ordinal)) { $windowsByInput[$ordinal] }
            }
            BenchmarkChanges {
                if ($ordinal -gt 1 -and $windowsByInput.ContainsKey(1) -and $windowsByInput.ContainsKey($ordinal)) {
                    $comparison=Get-DefenderVerification $reports[0] $Report $MinCpuImprovementPoints $MinCpuImprovementPct $MaxRamIncreasePoints $windowsByInput[1] $windowsByInput[$ordinal]
                    $h=$comparison.HostAssessment
                    if ($null -ne $h) {
                        $metrics=$h.Metrics
                        if (-not $metrics.Count) { $metrics=@([pscustomobject]@{Metric=$null}) }
                        foreach ($metric in $metrics) {
                            $row=[ordered]@{
                                BaselineCapture=$comparison.BaselineCapture;CurrentCapture=$comparison.CurrentCapture
                                TimingReasons=$comparison.Reasons -join ' '
                                BaselineInput=1;Timing=$comparison.Verdict;Outcome=$h.Outcome;TradeOff=$h.TradeOff;TailWorse=$h.TailWorse
                                CpuDropPoints=$h.CpuDropPoints;CpuDropPct=$h.CpuDropPct;RamRisePoints=$h.RamRisePoints;Reasons=$h.Reasons
                                MinCpuImprovementPoints=$h.Criteria.MinCpuImprovementPoints;MinCpuImprovementPct=$h.Criteria.MinCpuImprovementPct
                                MaxRamIncreasePoints=$h.Criteria.MaxRamIncreasePoints
                            }
                            foreach ($p in $metric.PSObject.Properties) { $row[$p.Name]=$p.Value }
                            [pscustomobject]$row
                        }
                    }
                }
            }
            TimedRepetitions {
                $iteration=0
                foreach ($time in (Get-Prop (Get-Prop $Report WorkloadMeasurement) ElapsedMs)) {
                    $iteration++
                    [pscustomobject]@{Iteration=$iteration;ElapsedMs=Get-ReportNumber $time}
                }
            }
            StationFamilies {
                $record=0
                foreach ($sample in $Report.ResourceSamples) {
                    $record++
                    foreach ($family in $sample.Processes) {
                        @{Record=$record;AtMs=$sample.AtMs;Name=$family.Name;Group=$family.Group;Count=$family.Count
                            Cpu=$family.Cpu;MiB=$family.MiB;PrivateMiB=$family.PrivateMiB;IoMiBs=$family.IoMiBs}
                    }
                }
            }
            { $_ -in 'StationMemory','StationResponse','StationDesktop','StationCpu','StationPool','StationProcesses','StationEvents' } {
                $data=$Report.Workstation
                $format=$Name.Substring(7)
                foreach ($reading in $data.Readings) {
                    $source=$data.Sources[$reading.SourceId-1]
                    if ($source.Format -cne $format) {continue}
                    $row=@{SourceId=$reading.SourceId;Record=$reading.Record;Segment=$reading.Segment
                        Width=$reading.Width;Marker=$reading.Marker;Review=$reading.Review}
                    for ($j=0;$j -lt $source.Columns.Length;$j++) { $row[$source.Columns[$j]]=$reading.Values[$j] }
                    $row
                }
            }
            ServiceRecords {
                foreach ($entry in (Get-Prop (Get-Prop $bundle ServiceLogs) Entries)) {
                    $cells=$entry.Split('|')
                    @{SourceId=[int]$cells[0];Line=[int]$cells[1];Span=[int]$cells[2];Kind=$cells[3]
                      Stamp=$cells[4];Status=$cells[5];Metrics=$cells[6]}
                }
            }
            GlobalASRExceptions {
                foreach ($entry in (Get-Prop $endpoint ASRExceptions)) {
                    if ($entry -is [string] -and $entry.Trim()) { [pscustomobject]@{Value=$entry} }
                }
            }
            WatchMeasurements {
                foreach ($row in (Get-Prop (Get-Prop $Report WatchHistory) Series)) {
                    for ($k=0;$k -lt $row.WindowIds.Length;$k++) {
                        @{SeriesId=$row.Id;WindowId=$row.WindowIds[$k];Count=$row.Counts[$k]
                          TotalTicks=$row.Totals[$k];PeakTicks=$row.Peaks[$k]}
                    }
                }
            }
        }
    }
    function Get-SheetColumn([int]$Index) {
        $name=''
        while ($Index -gt 0) {
            $Index--
            $name=[string][char](65+($Index%26))+$name
            $Index=[math]::Floor($Index/26)
        }
        $name
    }
    function Write-SheetHeader([string[]]$Names) {
        $xml.Write('<worksheet xmlns="'+$ns+'"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>')
        for ($c=0;$c -lt $Names.Count;$c++) {
            $width=switch -Regex ($Names[$c]) {
                'Hash|Sha256|^Members$' { 68;break }
                'Reason|Guidance|Evidence|Step|^Summary$|^Observation$|^Rule$|^File$|Path|^Target$|^Process$|^Value$|^Item$|^Check(Result)?$' { 45;break }
                'Utc|^AsOf$|^Run$|^Timestamp$|^RuleId$|^Link$|^DetectionId$|^ScanId$|^DeviceId$' { 38;break }
                default { [math]::Max(18,$Names[$c].Length+5) }
            }
            $xml.Write('<col min="'+($c+1)+'" max="'+($c+1)+'" width="'+$width+'" customWidth="1"/>')
        }
        $xml.Write('</cols><sheetData>')
        Write-Row 1 $Names
    }
    function Write-Part([string]$Name,[string]$Data) {
        $writer=[IO.StreamWriter]::new($zip.CreateEntry($Name).Open(),[Text.UTF8Encoding]::new($false))
        try { $writer.Write($Data) } finally { $writer.Dispose() }
    }
    function Write-Row([int]$Number,[array]$Values) {
        if ($Number -gt 1048576) { throw 'Excel row limit reached. Split the report set.' }
        $style=if ($Number -eq 1) { ' s="1"' } else { '' }
        if ($Number -eq 1) { $xml.Write('<row r="1" ht="23" customHeight="1">') }
        else { $xml.Write('<row r="'+$Number+'">') }
        for ($c=0;$c -lt $Values.Count;$c++) {
            $value=$Values[$c]
            if ($null -eq $value) { continue }
            $ref=$columns[$c]+$Number
            if ($value -is [array]) { $value=$value -join ' | ' }
            if ($value -is [datetime]) { $value=$value.ToString('o',[cultureinfo]::InvariantCulture) }
            if ($value -is [bool]) {
                $xml.Write('<c r="'+$ref+'" t="b"><v>'+([int]$value)+'</v></c>')
            } elseif (($value -is [int] -or $value -is [long] -or $value -is [double] -or $value -is [decimal]) -and [math]::Abs([double]$value) -lt 1e15) {
                $xml.Write('<c r="'+$ref+'"><v>'+$value.ToString([cultureinfo]::InvariantCulture)+'</v></c>')
            } else {
                $v=[string]$value -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]',''
                if ($v.Length -gt 32767) { throw 'Text exceeds the Excel cell limit. Use the original JSON.' }
                $v=[Security.SecurityElement]::Escape(($v -replace '_([xX][0-9a-fA-F]{4}_)','_x005F_$1'))
                # Literal CR and CRLF normalize to LF even with xml:space="preserve".
                $v=$v.Replace([string][char]13,'&#13;')
                $xml.Write('<c r="'+$ref+'"'+$style+' t="inlineStr"><is><t xml:space="preserve">'+$v+'</t></is></c>')
            }
        }
        $xml.Write('</row>')
    }
    Add-Type -AssemblyName System.IO.Compression
    $outsideCheckout=$OutsideCheckout -or (Test-CheckoutRestrictedEvidence $Reports)
    $privateEvidence=$outsideCheckout -or $PrivateOutput -or (Test-PrivateEvidenceOutput $Reports)
    if ($privateEvidence) { $dest=Resolve-PrivateEvidenceFile $dest -OutsideCheckout:$outsideCheckout }
    $target=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
    $temp=[IO.Path]::Combine($target.FullName,[IO.Path]::GetRandomFileName())
    if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $temp -OutsideCheckout:$outsideCheckout }
    $stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    $zip=$null
    try {
        $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
        $base='http://schemas.openxmlformats.org'
        $ns="$base/spreadsheetml/2006/main"
        $rel="$base/officeDocument/2006/relationships"
        $rels='<Relationships xmlns="'+$base+'/package/2006/relationships">'
        Write-Part '_rels/.rels' ($rels+'<Relationship Id="rId1" Type="'+$rel+'/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        $type='application/vnd.openxmlformats-officedocument.spreadsheetml'
        $types='<Types xmlns="'+$base+'/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="'+$type+'.sheet.main+xml"/>'
        $book='<workbook xmlns="'+$ns+'" xmlns:r="'+$rel+'"><sheets>'
        $types+='<Override PartName="/xl/styles.xml" ContentType="'+$type+'.styles+xml"/>'
        $rels+='<Relationship Id="rIdStyles" Type="'+$rel+'/styles" Target="styles.xml"/>'
        Write-Part 'xl/styles.xml' ('<styleSheet xmlns="'+$ns+'">'+
            '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts>'+
            '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF17355B"/><bgColor indexed="64"/></patternFill></fill></fills>'+
            '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'+
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'+
            '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center"/></xf></cellXfs>'+
            '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
        $n=0
        foreach ($name in $sheets.Keys) {
            $fields=$sheets[$name]
            # Keep existing column positions. Input is a one-based join key
            # even when multiple reports have identical host and import time.
            $headings=@('Host','Run')+$fields+@('Input')
            $columns=@(for ($i=1;$i -le $headings.Count;$i++) { Get-SheetColumn $i })
            $xml=$null
            $number=1
            try {
                $ordinal=0
                $required=$derived[$name]
                $path=$rowPaths[$name]
                if (-not $path) { $path=$name }
                $segments=$path.Split('.')
                foreach ($context in $contexts) {
                    $ordinal++
                    $report=$context.Report
                    if ($context.Session -and $name -in 'MdatpSummary','MdatpSources','MdatpRecords','MdatpSyscalls','MdatpSyscallRows') {
                        $rows=Get-MdatpSessionRows $context.Session $name
                    } elseif ($required) {
                        if (-not $context[$required]) { continue }
                        $rows=Get-DerivedRows $name $report $context
                    } else {
                        $rows=$report
                        foreach ($part in $segments) {
                            if ($null -eq $rows) { break }
                            if ($part -eq '@Evidence') { $rows=$context.Evidence }
                            elseif ($rows -is [Collections.IDictionary]) { $rows=$rows[$part] }
                            else {
                                $member=$rows.PSObject.Properties[$part]
                                if ($null -eq $member) { $rows=$null;break }
                                $rows=$member.Value
                            }
                        }
                    }
                    if ($null -eq $rows) { continue }
                    $identity=$context.Identity
                    $sourceNumber=0
                    foreach ($item in $rows) {
                        $sourceNumber++
                        if ($null -eq $item) { continue }
                        if (-not $xml) {
                            # Defer the ZIP entry and relationship until there is actual data.
                            $n++
                            $part="worksheets/sheet$n.xml"
                            $book+='<sheet name="'+$name+'" sheetId="'+$n+'" r:id="rId'+$n+'"/>'
                            $rels+='<Relationship Id="rId'+$n+'" Type="'+$rel+'/worksheet" Target="'+$part+'"/>'
                            $types+='<Override PartName="/xl/'+$part+'" ContentType="'+$type+'.worksheet+xml"/>'
                            $xml=[IO.StreamWriter]::new($zip.CreateEntry("xl/$part").Open(),[Text.UTF8Encoding]::new($false))
                            Write-SheetHeader $headings
                        }
                        $number++
                        $cells=[object[]]::new($headings.Count)
                        if ($name -notin 'FleetGroupSummary','FleetFailures','FleetMetrics','FleetDefender') {
                            $cells[0]=if ($name -like 'Fleet*' -and $Profile) { $Profile.Workers[$ordinal-1].Summary.Host } else { $identity[0] }
                            $cells[1]=$identity[1]
                            $cells[-1]=$ordinal
                        }
                        for ($f=0;$f -lt $fields.Count;$f++) {
                            $field=$fields[$f]
                            if ($field -eq 'SourceInput' -and $name -eq 'ReviewInputs') {
                                $cells[$f+2]=$sourceNumber
                            } elseif ($field -eq 'SourceInput' -and $name -eq 'FindingQueue') {
                                $cells[$f+2]=Get-Prop $item Input
                            } elseif ($field -eq 'AsOf' -and $name -in 'Runs','ExposureSummary') {
                                $cells[$f+2]=Get-Prop (Get-Prop $report Exposure) AsOf
                            } elseif ($item -is [Collections.IDictionary]) { $cells[$f+2]=$item[$field] }
                            else {
                                $property=$item.PSObject.Properties[$field]
                                if ($property) { $cells[$f+2]=$property.Value }
                            }
                        }
                        Write-Row $number $cells
                    }
                }
                if ($xml) { $xml.Write('</sheetData><autoFilter ref="A1:'+$columns[-1]+$number+'"/></worksheet>') }
            } finally { if ($xml) { $xml.Dispose() } }
        }
        Write-Part 'xl/_rels/workbook.xml.rels' ($rels+'</Relationships>')
        Write-Part 'xl/workbook.xml' ($book+'</sheets></workbook>')
        Write-Part '[Content_Types].xml' ($types+'</Types>')
        $zip.Dispose()
        $stream.Dispose()
        if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $dest -OutsideCheckout:$outsideCheckout }
        [IO.File]::Move($temp,$dest)
    } finally {
        if ($zip) { $zip.Dispose() }
        $stream.Dispose()
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
    Get-Item -LiteralPath $dest
}
