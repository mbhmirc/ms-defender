#Requires -Version 5.1
# Synthetic CIM-style counters only. No ETW, sessions or security commands.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
& $module {
    param($out)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-ProcessTotals([bool]$ok,[string]$case) {
        if (-not $ok) { throw "Process accounting failed for $case" }
        $checks.Add($case)
    }
    function New-CounterProcess($name,$cpu,$mib,$io,[int]$id=1) {
        [pscustomobject]@{
            Name=$name;PercentProcessorTime=$cpu;WorkingSet=if($null -ne $mib){$mib*1MB}else{$null}
            IOReadBytesPersec=if($null -ne $io){$io*1MB}else{$null};IOWriteBytesPersec=0;IDProcess=$id
        }
    }
    $memory=@{TotalVisibleMemorySize=8192;FreePhysicalMemory=2048}
    $list=@(
        New-CounterProcess MsMpEng 72 512 3 816
        New-CounterProcess MsSense 8 64 1
        New-CounterProcess frxsvc 16 32 1
        New-CounterProcess msedge 16 300 3
        New-CounterProcess 'msedge#1' 24 400 2
        New-CounterProcess 'MSEDGE#29' 8 256 1
        New-CounterProcess 'Idle' 515 0 0
        New-CounterProcess '_Total' 800 20000 8
        New-CounterProcess 'SelfService' 4 128 0
        New-CounterProcess powershell 2 80 0.125 $PID
        New-CounterProcess 'msteams' 0 55 0
        New-CounterProcess 'svchost' 8 200 4
    )
    $plain=ConvertTo-DefenderSample -AtMs 1700000000000L -Cores 8 -Cpu 20 -Memory $memory -Processes $list -Detail
    Check-ProcessTotals (-not $plain.PSObject.Properties['Processes'] -and $plain.Top.Count -eq 5) 'full list is opt-in'
    $p=ConvertTo-DefenderSample -AtMs 1700000000000L -Cores 8 -Cpu 20 -Memory $memory -Processes $list -IncludeProcesses
    Check-ProcessTotals ($p.Processes.Count -eq 8 -and $p.Top.Count -eq 5 -and $p.Groups.Count -eq 7) 'rollup, leading instances and all categories'
    Check-ProcessTotals ($p.ObserverCpu -eq 0.25 -and $p.DefenderCpu -eq 10 -and $p.EngineCpu -eq 9) 'local observer and distinct engine CPU'
    $web=$p.Processes|Where-Object Name -eq msedge
    Check-ProcessTotals ($web.Count -eq 3 -and $web.Cpu -eq 6 -and $web.MiB -eq 956 -and $web.IoMiBs -eq 6 -and $web.Group -ceq 'Browsers') 'process family totals across instances'
    $teams=$p.Processes|Where-Object Name -eq msteams
    Check-ProcessTotals ($teams.Count -eq 1 -and $teams.Cpu -eq 0 -and $teams.MiB -eq 55 -and $teams.Group -ceq 'Office') 'observed zero preserved'
    Check-ProcessTotals (-not ($p.Processes|Where-Object Name -in 'Idle','_Total')) 'exclude system pseudo-instances'
    Check-ProcessTotals (($p|ConvertTo-Json -Depth 6) -notmatch 'IDProcess|CommandLine|ExecutablePath') 'no process ids and no command lines'
    $categories=@{
        Defender='MsMpEngCP','MpDlpService','MpDlpCmd','NisSrv','MsSense','MpCopyAccelerator','SenseImdsCollector','SenseCE'
        Citrix='wfshell','SelfService','AuthManSvr','Receiver','concentr','Redirector','picaSession','CDFSvc','BrokerAgent','upmsvc','CDViewer','HDXover'
        FSLogix='frxsvc','FSLogixApps'
        Office='MSTeams','OneDrive','MSACCESS','OLK','POWERPNT','VISIO','WinProj','FileCoAuth','OfficeSvcMgr'
        Browsers='msedge','chrome','firefox','iexplore','msedgewebview2','brave','opera'
        Windows='conhost','rdpclip','vmmem','lsaiso','WsmProvHost','SearchFilterHost','WmiPrvSE','TextInputHost','WindowsInternal.ComposableShell.Experiences.TextInput.InputApp'
        Other='Reader','Wrapper','MSEdgeBackup','OneDriveNotes','myservice'
    }
    foreach ($key in $categories.Keys) {
        foreach ($app in $categories[$key]) { Check-ProcessTotals ((Get-DefenderProcessGroup $app) -ceq $key) "identify $app" }
    }
    $partial=$list+@(New-CounterProcess 'MsMpEng#1' $null 20 2)
    $k=ConvertTo-DefenderSample -AtMs 1700000000000L -Cores 8 -Cpu 20 -Memory $memory -Processes $partial -IncludeProcesses
    Check-ProcessTotals ($null -eq $k.DefenderCpu -and $null -eq $k.EngineCpu -and $k.DefenderMiB -eq 596 -and $k.DefenderIoMiBs -eq 6) 'missing engine CPU does not invalidate RSS and I/O'
    $list[4].PercentProcessorTime=$null
    $list[4].IOWriteBytesPersec=$null
    $list[4].WorkingSet=$null
    $q=ConvertTo-DefenderSample -AtMs 1700000001000L -Cores 8 -Cpu 20 -Memory $memory -Processes $list -IncludeProcesses
    $web=$q.Processes|Where-Object Name -eq msedge
    Check-ProcessTotals ($null -eq $web.Cpu -and $null -eq $web.IoMiBs -and $null -eq $web.MiB -and $web.Count -eq 3) 'a missing instance counter invalidates only its family total'
    Check-ProcessTotals ($null -eq ($q.Groups|Where-Object Group -eq Browsers).Cpu -and $q.DefenderCpu -eq 10) 'independent category totals'
    $list[4]=New-CounterProcess 'msedge#1' (-8) (-2) (-1)
    $q=ConvertTo-DefenderSample -AtMs 1700000001000L -Cores 8 -Cpu 20 -Memory $memory -Processes $list -IncludeProcesses
    $web=$q.Processes|Where-Object Name -eq msedge
    Check-ProcessTotals ($null -eq $web.Cpu -and $null -eq $web.IoMiBs -and $null -eq $web.MiB) 'invalid negative counters cannot reduce totals'
    $empty=ConvertTo-DefenderSample -AtMs 1700000001000L -Cores 8 -Cpu 20 -Memory $memory -Processes @() -IncludeProcesses
    Check-ProcessTotals ($null -eq $empty.ObserverCpu -and $empty.Processes.Count -eq 0 -and $null -eq $empty.DefenderCpu) 'empty is unavailable'
    $folder=[IO.Directory]::CreateDirectory((Join-Path $out ('process-'+[guid]::NewGuid().ToString('N')))).FullName
    $samples=@(foreach($i in 0..4) {
        $copy=$p.PSObject.Copy()
        $copy.AtMs+=1000*$i
        $copy
    })
    $doc=New-ResourceReport $samples 'Family-Test' 1
    $case=Save-DefenderReport $doc $folder 'Worker'
    [IO.File]::Copy($case.HtmlReport,(Join-Path $out 'process-groups.html'),$true)
    Export-MsDefenderDashboard -ReportPath $case.JsonReport -OutputPath (Join-Path $out 'process-redacted.html') -Redact -Force|Out-Null
    $private=[IO.File]::ReadAllText((Join-Path $out 'process-redacted.html'))
    Check-ProcessTotals ($private -notmatch 'Family-Test|msedge#1|MSEDGE#29|SelfService|msteams|frxsvc') 'raw family lists never enter redacted exports'
    $families=ConvertFrom-MsDefenderMacSample -AtMs 1700000001000 -Cores 4 -ElapsedMs 1000 -TopLines @() -IncludeProcesses -Before @(
        '5 Mon Dec 14 12:01:02 2026 3:10.00 1400 /opt/Node'
        '4 Mon Dec 14 12:01:02 2026 3:19.00 1500 /opt/node'
    ) -After @(
        '5 Mon Dec 14 12:01:02 2026 3:10.01 1400 /opt/Node'
        '4 Mon Dec 14 12:01:02 2026 3:19.02 1500 /opt/node'
    )
    Check-ProcessTotals ($families.Processes.Count -eq 2 -and $null -eq $families.ObserverCpu) 'Unix family names remain case-sensitive'
    $prev=@(
        '5 Mon Dec 14 12:01:02 2026 3:10.00 1400 /opt/node'
        '4 Mon Dec 14 12:01:02 2026 3:19.00 1500 /opt/node'
        '3 Mon Dec 14 12:01:02 2026 3:20.00 300 /opt/Node'
        '9 Mon Dec 14 12:01:02 2026 3:10.00 400 /opt/IDLE'
        '8 Mon Dec 14 12:01:02 2026 3:19.00 500 /opt/_Total'
    )
    $next=@(
        '4 Mon Dec 14 12:01:02 2026 3:19.20 1500 /opt/node'
        '3 Mon Dec 14 12:01:02 2026 3:20.10 300 /opt/Node'
        '9 Mon Dec 14 12:01:02 2026 3:10.10 400 /opt/IDLE'
        '8 Mon Dec 14 12:01:02 2026 3:19.10 500 /opt/_Total'
    )
    foreach ($case in 'exit','renamed','identity') {
        $current=$next.Clone()
        if ($case -eq 'renamed') { $current+='5 Mon Dec 14 12:01:02 2026 3:10.12 1400 /opt/Python' }
        if ($case -eq 'identity') { $current+='5 Mon Dec 14 12:01:03 2026 3:10.12 1400 /opt/Python' }
        $r=ConvertFrom-MsDefenderMacSample -AtMs 1700000001000 -Cores 1 -ElapsedMs 1000 -TopLines @() -IncludeProcesses -Before $prev -After $current
        $node=$r.Processes|Where-Object Name -ceq node
        Check-ProcessTotals ($node.Count -eq 1 -and $node.MiB -gt 1 -and $null -eq $node.Cpu) "withhold incomplete family $case"
        Check-ProcessTotals (($r.Processes|Where-Object Name -ceq Node).Cpu -eq 10) "preserve unaffected family $case"
        Check-ProcessTotals (@($r.Processes|Where-Object Name -cin 'IDLE','_Total').Count -eq 2) 'Unix names matching Windows pseudo-instances'
    }
    Write-Host "[PASS] $($checks.Count) opt-in process counter and grouping checks."
} $OutputRoot
