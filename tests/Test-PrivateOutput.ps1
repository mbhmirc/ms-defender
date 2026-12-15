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
