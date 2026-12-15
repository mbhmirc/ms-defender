# Logical processors in every processor group. On .NET Framework, [Environment]::ProcessorCount
# reports only the current group, while the performance counters span the whole machine.
function Get-DefenderLogicalProcessorCount {
    param([switch]$Refresh)
    $cached=Get-Variable -Name DefenderLogicalProcessorCount -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if (-not $Refresh -and $cached -is [int] -and $cached -gt 0) { return $cached }
    $fallback=[Environment]::ProcessorCount
    $count=0
    if ($env:OS -eq 'Windows_NT') {
        try {
            $row=Get-CimInstance Win32_ComputerSystem -Property NumberOfLogicalProcessors -OperationTimeoutSec 5 -ErrorAction Stop
            $value=@($row)[0].NumberOfLogicalProcessors
            if ($value -is [ValueType] -and $value -isnot [bool]) { $count=[int]$value }
        } catch { Write-Verbose 'The processor inventory is unavailable. Using the current processor group.' }
    }
    if ($count -lt $fallback -or $count -gt 65536) { $count=$fallback }
    Set-Variable -Name DefenderLogicalProcessorCount -Scope Script -Value ([int]$count)
    [int]$count
}
