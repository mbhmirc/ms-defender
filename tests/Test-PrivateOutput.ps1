#Requires -Version 5.1
# Private output defaults, the checkout and sync-folder guard and the DACL on
# new output folders. Uses only folders this test creates. No Defender calls.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'analysis/LocalOutput.ps1')
$checks=0
function Check-Output([bool]$Pass,[string]$Description) {
    if (-not $Pass) { throw "Private output check failed: $Description" }
    $script:checks++
}
function Expect-Refused([scriptblock]$Action,[string]$Description) {
    $refused=$false
    try { & $Action | Out-Null } catch { $refused=$true }
    Check-Output $refused $Description
}

# Each script must route its output, including the default, through the guard.
$sources=@{
    'defender.ps1'='ReportPath'
    'defender-single-run.ps1'='OutputRoot'
    'defender-validation-loop.ps1'='OutputRoot'
    'defender-test.ps1'='OutputRoot'
    'tests/Test-LabValidation.ps1'='OutputRoot'
    'extract_cab.ps1'='LogPath'
}
foreach ($name in $sources.Keys) {
    $path=Join-Path $repo $name
    $text=[IO.File]::ReadAllText($path)
    $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$null)
    $commands=@($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] },$true)|ForEach-Object { $_.GetCommandName() })
    Check-Output ($commands -contains 'Get-DefenderPrivateOutputRoot') "$name defaults to the per-user folder"
    Check-Output ($commands -contains 'New-PrivateOutputDirectory') "$name creates output through the guard"
    Check-Output ($text -notmatch '\$(OutputRoot|ReportPath|logPath)\s*=[^\r\n]*(Join-Path \$(scriptDir|PSScriptRoot)|\{\s*\$(scriptDir|PSScriptRoot)\s*\})') "$name has no output default inside the checkout"
}
$diagnostics=[IO.File]::ReadAllText((Join-Path $repo 'analysis/Diagnostics.ps1'))
Check-Output ($diagnostics -match '\$private=\$Detailed -or') 'detailed diagnostics use the private output guard'

if ($env:OS -ne 'Windows_NT') { Write-Host "[PASS] $checks private output checks (Windows ACL checks skipped)."; return }

if (-not $OutputRoot) { $OutputRoot=[IO.Path]::GetTempPath() }
$base=(Get-Item -LiteralPath $OutputRoot).FullName.TrimEnd('\')
$leaf='private-output-'+[guid]::NewGuid().ToString('N')
$dir=[IO.Directory]::CreateDirectory((Join-Path $base $leaf)).FullName
$savedLocal=$env:LOCALAPPDATA
try {
    $env:LOCALAPPDATA=Join-Path $dir 'profile'
    Check-Output ((Get-DefenderPrivateOutputRoot) -ceq (Join-Path $dir 'profile\Defender2')) 'default root under LOCALAPPDATA'
    Check-Output ((Get-DefenderPrivateOutputRoot 'reports') -ceq (Join-Path $dir 'profile\Defender2\reports')) 'named child of the default root'
    $env:LOCALAPPDATA=''
    Check-Output ((Get-DefenderPrivateOutputRoot 'runs') -like '*\Defender2\runs') 'falls back to the local application data folder'
    $env:LOCALAPPDATA=$savedLocal

    $fakeRepo=[IO.Directory]::CreateDirectory((Join-Path $dir 'checkout')).FullName
    $sync=Join-Path $dir 'OneDrive - Example'
    Expect-Refused { New-PrivateOutputDirectory -Path (Join-Path $fakeRepo 'reports') -Repository $fakeRepo } 'checkout refused'
    Check-Output (-not [IO.Directory]::Exists((Join-Path $fakeRepo 'reports'))) 'nothing created inside the checkout'
    Expect-Refused { New-PrivateOutputDirectory -Path $fakeRepo -Repository $fakeRepo } 'checkout root refused'
    Expect-Refused { New-PrivateOutputDirectory -Path (Join-Path $sync 'Defender2') -Repository $fakeRepo -SyncRoots @($sync) } 'sync root refused'
    Check-Output (-not [IO.Directory]::Exists($sync)) 'nothing created in the sync root'
    Expect-Refused { New-PrivateOutputDirectory -Path '\\unavailable.invalid\share\out' -Repository $fakeRepo } 'network path refused'

    # Synced libraries sit outside the OneDrive environment roots. The registry
    # is replaced with synthetic mount points and the profile is a test folder.
    $cloud=[IO.Directory]::CreateDirectory((Join-Path $dir 'cloud-profile')).FullName
    $cloudLocal=[IO.Directory]::CreateDirectory((Join-Path $cloud 'AppData\Local')).FullName
    $null=[IO.Directory]::CreateDirectory((Join-Path $cloud 'Dropbox (Example)'))
    $null=[IO.Directory]::CreateDirectory((Join-Path $cloudLocal 'Dropbox'))
    $moved=Join-Path $dir 'moved-dropbox'
    [IO.File]::WriteAllText((Join-Path $cloudLocal 'Dropbox\info.json'),(ConvertTo-Json @{business=@{path=$moved}}))
    $savedProfile=$env:USERPROFILE
    try {
        $env:USERPROFILE=$cloud
        $env:LOCALAPPDATA=$cloudLocal
        function Get-ChildItem {
            param($LiteralPath,$ErrorAction)
            if ($LiteralPath -ne 'HKCU:\Software\SyncEngines\Providers\OneDrive') { throw "Unexpected lookup: $LiteralPath" }
            foreach ($mount in (Join-Path $cloud 'Example Org\IT - Documents'),$null,'','not a path') {
                [pscustomobject]@{Mount=$mount} | Add-Member ScriptMethod GetValue { param($Name) if ($Name -eq 'MountPoint') { $this.Mount } } -PassThru
            }
        }
        foreach ($leaf59 in 'Example Org\IT - Documents\fw','Dropbox\x','Dropbox (Example)\x','Google Drive\x','My Drive\x','iCloudDrive\x','Pictures\iCloud Photos\x') {
            $synced=Join-Path $cloud $leaf59
            Expect-Refused { Resolve-LocalEvidencePath -Path $synced } "synced folder refused: $leaf59"
            Expect-Refused { Resolve-ValidationOutput -Path $synced -Repository $fakeRepo } "validation output refused: $leaf59"
            Expect-Refused { New-PrivateOutputDirectory -Path $synced -Repository $fakeRepo } "private output refused: $leaf59"
            Check-Output (-not [IO.Directory]::Exists($synced)) "nothing created in $leaf59"
        }
        Expect-Refused { Resolve-LocalEvidencePath -Path (Join-Path $moved 'x') } 'moved Dropbox folder refused'
        $plain=Join-Path $cloud 'Example Org\Local\fw'
        Check-Output ((Resolve-LocalEvidencePath -Path $plain) -ceq $plain) 'folder beside a synced library allowed'
        [IO.File]::WriteAllText((Join-Path $cloudLocal 'Dropbox\info.json'),'{broken')
        Check-Output ((Resolve-LocalEvidencePath -Path $plain) -ceq $plain) 'unreadable Dropbox settings do not block local output'
    } finally {
        Remove-Item Function:\Get-ChildItem -ErrorAction SilentlyContinue
        $env:USERPROFILE=$savedProfile
        $env:LOCALAPPDATA=$savedLocal
    }
    foreach ($name in 'analysis/ScanBatch.ps1','dashboard/Export-Dashboard.ps1','extract_cab.ps1') {
        $text=[IO.File]::ReadAllText((Join-Path $repo $name))
        Check-Output ($text -match 'Get-DefenderSyncRoots' -and $text -notmatch 'OneDriveCommercial') "$name uses the shared sync folder list"
    }

    # Every folder the helper creates gets SYSTEM, Administrators and the
    # current user only, with inheritance from the parent turned off.
    $target=Join-Path $dir 'Defender2\runs\single_run_1'
    $made=New-PrivateOutputDirectory -Path $target -Repository $fakeRepo -SyncRoots @($sync)
    Check-Output ($made -ceq $target -and [IO.Directory]::Exists($target)) 'nested output created'
    $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $expected=@('S-1-5-18','S-1-5-32-544',$me)
    foreach ($level in (Join-Path $dir 'Defender2'),(Join-Path $dir 'Defender2\runs'),$target) {
        $acl=Get-Acl -LiteralPath $level
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        $sids=@($rules|ForEach-Object { $_.IdentityReference.Value }|Sort-Object -Unique)
        Check-Output $acl.AreAccessRulesProtected "inheritance off for $([IO.Path]::GetFileName($level))"
        Check-Output (($sids -join '|') -ceq (($expected|Sort-Object -Unique) -join '|')) "only private principals on $([IO.Path]::GetFileName($level))"
        Check-Output (-not @($rules|Where-Object { $_.IsInherited -or $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' })) "explicit full control on $([IO.Path]::GetFileName($level))"
        Check-Output (-not @(Get-BroadOutputAccess $level)) "no broad read on $([IO.Path]::GetFileName($level))"
    }
    $file=Join-Path $target 'run_summary.json'
    [IO.File]::WriteAllText($file,'{}')
    $fileSids=@((Get-Acl -LiteralPath $file).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|ForEach-Object { $_.IdentityReference.Value }|Sort-Object -Unique)
    Check-Output (($fileSids -join '|') -ceq (($expected|Sort-Object -Unique) -join '|')) 'files inherit the private DACL'
    Check-Output ((New-PrivateOutputDirectory -Path $target -Repository $fakeRepo) -ceq $target) 'existing private folder reused'

    # An existing folder keeps its ACL. Broad read access produces a warning.
    $shared=[IO.Directory]::CreateDirectory((Join-Path $dir 'shared')).FullName
    $acl=Get-Acl -LiteralPath $shared
    $users=New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-545'
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
    Set-Acl -LiteralPath $shared -AclObject $acl
    $before=(Get-Acl -LiteralPath $shared).Sddl
    Check-Output (@(Get-BroadOutputAccess $shared) -contains 'Users') 'broad read detected'
    $warnings=$null
    $kept=New-PrivateOutputDirectory -Path $shared -Repository $fakeRepo -WarningVariable warnings -WarningAction SilentlyContinue
    Check-Output ($kept -ceq $shared -and (Get-Acl -LiteralPath $shared).Sddl -ceq $before) 'existing folder ACL unchanged'
    Check-Output (@($warnings).Count -eq 1 -and "$($warnings[0])" -match 'Users') 'existing broad folder warned'
    $child=New-PrivateOutputDirectory -Path (Join-Path $shared 'new') -Repository $fakeRepo -WarningVariable warnings -WarningAction SilentlyContinue
    Check-Output ((Get-Acl -LiteralPath $child).AreAccessRulesProtected -and -not @(Get-BroadOutputAccess $child) -and -not @($warnings).Count) 'new child of a broad folder is private'

    # A fleet worker passes a folder under TEMP to defender.ps1, which refuses
    # 8.3 short names. TEMP is often the short form, such as ADMINI~1.
    $fleetAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'analysis/Fleet.ps1'),[ref]$null,[ref]$null)
    $collectAst=$fleetAst.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -eq '$collect' },$true)
    $collect=$collectAst.Right.Expression.ScriptBlock.GetScriptBlock()
    $workerRoot=[IO.Directory]::CreateDirectory((Join-Path $dir 'worker-project')).FullName
    $guard=(Join-Path $repo 'analysis/LocalOutput.ps1').Replace("'","''")
    [IO.File]::WriteAllText((Join-Path $workerRoot 'defender.ps1'),(@(
        'param([int]$RecordingSeconds,[int]$TopN,[string]$ReportPath,[switch]$IncludeDiagnostics,[switch]$NoOpenReport,[switch]$IncludeProcesses)'
        ". '$guard'"
        '$ReportPath=New-PrivateOutputDirectory -Path $ReportPath -Repository $PSScriptRoot'
        '$trace=Join-Path (Get-Item -LiteralPath $env:TEMP).FullName $(if ($TopN -eq 7) {''unrelated.etl''} else {''DefenderPerf_1.etl''})'
        '[IO.File]::WriteAllText($trace,''trace'')'
        '$global:WorkerReport=''{"ReportMetadata":{"RecordingFile":''+(ConvertTo-Json $trace)+''}}'''
        'if ($TopN -ne 6) { [IO.File]::WriteAllText((Join-Path $ReportPath ''DefenderPerf_1.json''),$global:WorkerReport) }'
    ) -join "`r`n"))
    $workerTemp=[IO.Directory]::CreateDirectory((Join-Path $dir 'Worker Temp Folder')).FullName
    $shortTemp=(New-Object -ComObject Scripting.FileSystemObject).GetFolder($workerTemp).ShortPath
    $savedTemp=$env:TEMP
    try {
        $env:TEMP=$shortTemp
        function Get-Service { [pscustomobject]@{Status='Running'} }
        $worker=& $collect $workerRoot 10 5 $false $false
        $workerBody=$global:WorkerReport
        $leftAfterRead=@([IO.Directory]::GetFileSystemEntries($workerTemp))
        $noReport=& $collect $workerRoot 10 6 $false $false
        $traceAfterFailure=[IO.File]::Exists((Join-Path $workerTemp 'DefenderPerf_1.etl'))
        $leftAfterFailure=@([IO.Directory]::GetDirectories($workerTemp))
        [IO.File]::WriteAllText((Join-Path $workerTemp 'DefenderPerf_2.etl'),'older trace')
        $olderTrace=& $collect $workerRoot 10 5 $false $false
        $otherTrace=& $collect $workerRoot 10 7 $false $false
        $leftOther=@([IO.Directory]::GetFileSystemEntries($workerTemp,'unrelated.etl'))
    } finally {
        $env:TEMP=$savedTemp
        Remove-Item Function:\Get-Service -ErrorAction SilentlyContinue
        Remove-Variable WorkerReport -Scope Global -ErrorAction SilentlyContinue
    }
    Check-Output ($worker.Stage -ceq 'Complete' -and $worker.Body -ceq $workerBody) "fleet worker captures with a short TEMP path [$shortTemp], got stage [$($worker.Stage)]"
    Check-Output (-not $leftAfterRead.Count) 'fleet worker removes its report folder and recording'
    Check-Output ($noReport.Stage -ceq 'Read report' -and -not $leftAfterFailure.Count) 'fleet worker removes its report folder after a failure'
    Check-Output ($traceAfterFailure -and $noReport.Removed -eq $false) 'fleet worker reports a recording left by a failed capture'
    Check-Output ($olderTrace.Stage -ceq 'Complete' -and $olderTrace.Removed -eq $true) 'a recording from an earlier run is not reported'
    Check-Output ($otherTrace.Stage -ceq 'Complete' -and $leftOther.Count -eq 1) 'fleet worker keeps files it does not own'
    Check-Output ($worker.Removed -eq $true -and $otherTrace.Removed -eq $true) 'fleet worker reports the cleanup'
}
finally {
    $env:LOCALAPPDATA=$savedLocal
    $made=Get-Item -LiteralPath $dir -Force
    if ($made.Parent.FullName.TrimEnd('\') -ne $base -or $made.Name -ne $leaf -or ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected private output fixture directory.'
    }
    Remove-Item -LiteralPath $made.FullName -Recurse -Force
}

# Detailed endpoint evidence is private wherever a report is written.
$module=Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force -PassThru
$detail=& $module {
    $plain=[pscustomobject]@{ReportMetadata=[pscustomobject]@{Kind='Diagnostics'};Endpoint=[pscustomobject]@{Detailed=$false}}
    $full=[pscustomobject]@{ReportMetadata=[pscustomobject]@{Kind='Diagnostics'};Endpoint=[pscustomobject]@{Detailed=$true}}
    [pscustomobject]@{Plain=Test-PrivateEvidenceOutput @($plain);Full=Test-PrivateEvidenceOutput @($full)}
}
Check-Output (-not $detail.Plain -and $detail.Full) 'detailed endpoint evidence is private'

# Exclusion lists that Defender hides from standard users are private evidence.
$lists=& $module {
    $listed=[pscustomobject]@{ReportMetadata=[pscustomobject]@{};ExclusionDiscovery=[pscustomobject]@{Source='Get-MpPreference';Paths=@('D:\Synthetic\Build');Processes=$null}}
    $process=[pscustomobject]@{ReportMetadata=[pscustomobject]@{};ExclusionDiscovery=@{Source='Get-MpPreference';Processes=@('synthetic.exe')}}
    $ip=[pscustomobject]@{ReportMetadata=[pscustomobject]@{};ExclusionDiscovery=@{Source='Get-MpPreference';IpAddresses=@('192.0.2.10')}}
    $hidden=[pscustomobject]@{ReportMetadata=[pscustomobject]@{};ExclusionDiscovery=[pscustomobject]@{Source='none';Paths=$null;Processes=@();Extensions=@()}}
    [pscustomobject]@{
        Listed=Test-PrivateEvidenceOutput @($listed)
        Process=Test-PrivateEvidenceOutput @($process)
        Ip=Test-PrivateEvidenceOutput @($ip)
        Hidden=Test-PrivateEvidenceOutput @($hidden)
        Ignored=Test-PrivateEvidenceOutput @($listed) -IgnoreExclusionLists
    }
}
Check-Output ($lists.Listed -and $lists.Process -and $lists.Ip) 'reported exclusion lists are private'
Check-Output (-not $lists.Hidden) 'hidden or empty exclusion lists are not private'
Check-Output (-not $lists.Ignored) 'redacted exports can ignore the source exclusion lists'

$syncBase=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
$syncLeaf='private-sync-'+[guid]::NewGuid().ToString('N')
$syncDir=[IO.Directory]::CreateDirectory((Join-Path $syncBase $syncLeaf)).FullName
$savedSync=@($env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer)
try {
    $fakeSync=[IO.Directory]::CreateDirectory((Join-Path $syncDir 'OneDrive - Example')).FullName
    $env:OneDrive=$fakeSync
    $env:OneDriveCommercial=$null
    $env:OneDriveConsumer=$null
    $audit=Join-Path $repo 'tests/fixtures/report-compare/current.json'
    $sharedHtml=Join-Path $fakeSync 'audit.html'
    $outcome=& $module {
        param($Audit,$Html,$SyncDir)
        $result=[ordered]@{}
        try { Export-MsDefenderDashboard -ReportPath $Audit -OutputPath $Html | Out-Null; $result.Dashboard='written' }
        catch { $result.Dashboard=$_.Exception.Message }
        $result.DashboardFile=Test-Path -LiteralPath $Html
        try { Export-MsDefenderDashboard -ReportPath $Audit -OutputPath $Html -Redact | Out-Null; $result.Redacted='written' }
        catch { $result.Redacted=$_.Exception.Message }
        try { Export-MsDefenderWorkbook -ReportPath $Audit -OutputPath ([IO.Path]::ChangeExtension($Html,'xlsx')) | Out-Null; $result.Workbook='written' }
        catch { $result.Workbook=$_.Exception.Message }
        $result.WorkbookFile=Test-Path -LiteralPath ([IO.Path]::ChangeExtension($Html,'xlsx'))
        # Plain diagnostics always include the preference exclusion lists.
        function Get-MpComputerStatus { [pscustomobject]@{RealTimeProtectionEnabled=$true} }
        function Get-MpPreference { [pscustomobject]@{ExclusionPath=@('D:\Synthetic\Build');ExclusionProcess=@('synthetic.exe');ExclusionExtension=$null;ExclusionIpAddress=$null} }
        function Get-DefenderEndpointEvidence { [pscustomobject]@{Detailed=$false} }
        $diag=Join-Path ([IO.Path]::GetDirectoryName($Html)) 'diag'
        try { Export-MsDefenderDiagnostics -OutputPath $diag | Out-Null; $result.Diagnostics='written' }
        catch { $result.Diagnostics=$_.Exception.Message }
        $result.DiagnosticsFolder=Test-Path -LiteralPath $diag
        $local=Join-Path $SyncDir 'local-diag'
        try { Export-MsDefenderDiagnostics -OutputPath $local | Out-Null; $result.Local=@(Get-ChildItem -LiteralPath $local -Filter '*.json').Count }
        catch { $result.Local=$_.Exception.Message }
        [pscustomobject]$result
    } $audit $sharedHtml $syncDir
    Check-Output ($outcome.Dashboard -match 'blocked directories' -and -not $outcome.DashboardFile) "audit dashboard with exclusion lists refused in OneDrive, got [$($outcome.Dashboard)]"
    Check-Output ($outcome.Redacted -eq 'written') "redacted audit dashboard allowed in OneDrive, got [$($outcome.Redacted)]"
    Check-Output ($outcome.Workbook -match 'blocked directories' -and -not $outcome.WorkbookFile) "audit workbook with exclusion lists refused in OneDrive, got [$($outcome.Workbook)]"
    Check-Output ($outcome.Diagnostics -match 'blocked directories' -and -not $outcome.DiagnosticsFolder) "plain diagnostics refused in OneDrive, got [$($outcome.Diagnostics)]"
    Check-Output ($outcome.Local -eq 1) "plain diagnostics written to a local folder, got [$($outcome.Local)]"
}
finally {
    $env:OneDrive=$savedSync[0]
    $env:OneDriveCommercial=$savedSync[1]
    $env:OneDriveConsumer=$savedSync[2]
    $made=Get-Item -LiteralPath $syncDir -Force
    if ($made.Parent.FullName.TrimEnd('\') -ne $syncBase -or $made.Name -ne $syncLeaf -or ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected private sync fixture directory.'
    }
    Remove-Item -LiteralPath $made.FullName -Recurse -Force
}
$refusal=& $module {
    param($Repository)
    $oldRoot=$script:RepositoryRoot
    try {
        $script:RepositoryRoot=$Repository
        function Get-MpComputerStatus { throw 'Collection before the output check.' }
        function Get-MpPreference { throw 'Collection before the output check.' }
        try { Export-MsDefenderDiagnostics -Detailed -OutputPath (Join-Path $Repository 'diag') | Out-Null; 'written' }
        catch { $_.Exception.Message }
    } finally { $script:RepositoryRoot=$oldRoot }
} $repo
Check-Output ($refusal -match 'blocked directories') "detailed diagnostics refused inside the checkout before collection, got [$refusal]"
Remove-Module $module.Name -Force
Write-Host "[PASS] $checks private output checks."
