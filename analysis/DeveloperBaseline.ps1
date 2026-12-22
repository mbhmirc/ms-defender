function Assert-DeveloperWindows {
    if ($env:OS -ne 'Windows_NT') {throw 'Use Windows PowerShell or PowerShell 7 on Windows.'}
}

function Get-DeveloperHost([string]$Volume) {
    $p=[DefenderEvidence.DeveloperPlan]::new()
    $p.Machine=[Environment]::MachineName
    $p.Os=[Environment]::OSVersion.VersionString
    $p.PowerShell=$PSVersionTable.PSVersion.ToString()
    $p.Runtime=[Environment]::Version.ToString()
    $p.ProcessBits=[IntPtr]::Size*8
    $p.Volume=$Volume
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $p.IsAdmin=[Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
    $p
}

function Get-DeveloperProcessors {
    $fields=@{Cores='NumberOfCores';LogicalProcessors='NumberOfLogicalProcessors';Threads='ThreadCount';MaximumMHz='MaxClockSpeed'}
    $number=0
    try { $list=@(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop) }
    catch { Write-Verbose 'No current processor inventory.';return }
    foreach ($row in $list) {
        $item=[DefenderEvidence.DeveloperProcessor]::new()
        $item.Socket=++$number
        $name=Get-ConfigurationSection $row Name
        if ($name -is [string] -and $name -match '\S' -and $name.Length -le 512 -and $name -notmatch '\p{Cc}') { $item.Model=$name }
        foreach ($key in $fields.Keys) {
            $value=Get-ConfigurationSection $row $fields[$key]
            if ($value -is [ValueType] -and $value -isnot [bool] -and [string]$value -match '^[1-9][0-9]{0,6}$' -and $value -le 2000000) {
                $item.$key=[int]$value
            }
        }
        $item
    }
}

function Get-DeveloperStatus([string]$Point) {
    $status=$null
    try { $status=Get-MpComputerStatus -ErrorAction Stop } catch { Write-Verbose 'No current Defender computer status.' }
    $sample=New-DefenderStatusPoint $status
    $state=[DefenderEvidence.DeveloperStatus]::new()
    $state.AtUnixMs=$sample.AtMs
    $state.Point=$Point
    $state.RealTime=$sample.RealTimeProtection
    if ($sample.DefenderEngine) { $state.Platform=$sample.DefenderEngine }
    if ($sample.DefenderCoreEngine) { $state.Engine=$sample.DefenderCoreEngine }
    if ($sample.SignatureVersion) { $state.Intelligence=$sample.SignatureVersion }
    $fields=@{OnAccess='OnAccessProtectionEnabled';Behavior='BehaviorMonitorEnabled';Antivirus='AntivirusEnabled'
        Antispyware='AntispywareEnabled';IOAV='IoavProtectionEnabled';Tamper='IsTamperProtected'}
    foreach ($key in $fields.Keys) {
        $value=Get-ConfigurationSection $status $fields[$key]
        if ($value -is [bool]) { $state.$key=$value }
    }
    $state
}

function Invoke-DeveloperTrials($Directory,$Plan) {
    [DefenderEvidence.DeveloperBaseline]::Measure($Directory,$Plan)
}

function Measure-MsDefenderDeveloperBaseline {
    <#
    .SYNOPSIS
        Run a fixed Windows file, framework binding and command startup benchmark.
    .DESCRIPTION
        Times 10 KiB create-write-close, read-close and delete cycles in a
        private temporary directory. Checks byte equality, resolves five
        framework assemblies by identity and starts the system command
        processor with a fixed echo and AutoRun disabled. Failed operations
        abort the report. Times reflect the whole system and runtime cache.
        Does not change protection or collect a trace.
    .PARAMETER OutputPath
        Local directory outside OneDrive and the repository for the workload,
        private HTML and JSON. The report includes host and CPU information.
    .PARAMETER Iterations
        Measured cycles per operation and per assembly. Defaults to 50.
    .PARAMETER Warmup
        Extra initial cycles per operation. Retained but excluded from statistics.
    .PARAMETER NoPacing
        Omit the normal 10 ms gaps for file and assembly cycles and 50 ms
        gaps for processes. Compare runs with the same pacing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(3,100)][int]$Iterations=50,
        [ValidateRange(0,10)][int]$Warmup=0,
        [switch]$NoPacing
    )
    $ErrorActionPreference='Stop'
    Assert-DeveloperWindows
    $target=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderJsonReader
    $null=[IO.Directory]::CreateDirectory($target)
    $plan=Get-DeveloperHost ([IO.Path]::GetPathRoot($target).ToUpperInvariant())
    $plan.Iterations=$Iterations
    $plan.Warmups=$Warmup
    $plan.Paced=-not $NoPacing
    $plan.SizeBytes=10240
    $cpus=@(Get-DeveloperProcessors)
    $before=Get-DeveloperStatus Before
    $target=Resolve-ValidationOutput $target $script:RepositoryRoot
    $data=Invoke-DeveloperTrials $target $plan
    $after=Get-DeveloperStatus After
    $data.Processors=$cpus
    $data.Status=@($before,$after)
    $data.Complete()
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='DeveloperBaseline';ComputerName=$plan.Machine
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        DeveloperBaseline=$data
    }
    Save-DefenderReport $report $target 'DefenderPerf_Developer' -Compact -PrivateOutput
}
