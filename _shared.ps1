# Shared helpers for self-elevating wrapper scripts.
# Dot-sourced by defender-single-run.ps1 and defender-validation-loop.ps1.
# Do NOT add module-style logic here — wrappers are intentionally simple shims.

function Write-Stage {
    param(
        [string]$Stage,
        [string]$Message,
        [ConsoleColor]$Color = [ConsoleColor]::Cyan
    )

    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-Host "[$timestamp] " -NoNewline -ForegroundColor DarkGray
    Write-Host "[$Stage] " -NoNewline -ForegroundColor $Color
    Write-Host $Message
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PowerShellHostExecutable {
    $currentProcess = Get-Process -Id $PID -ErrorAction SilentlyContinue
    if ($currentProcess -and $currentProcess.Path) {
        return $currentProcess.Path
    }

    $candidate = Join-Path $PSHOME 'powershell.exe'
    if (Test-Path -LiteralPath $candidate) {
        return $candidate
    }

    return 'powershell.exe'
}

function Get-SafeElevationWorkingDirectory {
    $systemDirectory = Join-Path $env:SystemRoot 'System32'
    if (Test-Path -LiteralPath $systemDirectory -PathType Container) {
        return $systemDirectory
    }

    return (Get-Location).Path
}

function Resolve-ScheduledStart {
    param(
        [Nullable[datetime]]$ExplicitStart,
        [string]$TimeOfDay,
        [bool]$ExplicitStartSpecified,
        [bool]$TimeOfDaySpecified
    )

    if ($ExplicitStartSpecified -and $TimeOfDaySpecified) {
        throw "Use either -StartAt or -StartAtTime, not both."
    }

    if ($TimeOfDaySpecified) {
        $parsedTime = [TimeSpan]::Zero
        if (-not [TimeSpan]::TryParse($TimeOfDay, [ref]$parsedTime)) {
            throw "StartAtTime must be a valid local time such as 23:30 or 23:30:00."
        }

        $candidate = [datetime]::Today.Add($parsedTime)
        if ($candidate -le (Get-Date).AddSeconds(5)) {
            $candidate = $candidate.AddDays(1)
        }

        return [PSCustomObject]@{
            StartAt   = $candidate
            Mode      = 'TimeOfDay'
            InputText = $TimeOfDay
        }
    }

    if ($ExplicitStartSpecified) {
        if ($ExplicitStart -le (Get-Date).AddSeconds(5)) {
            throw "StartAt must be in the future. Use -StartAtTime for the next daily occurrence."
        }

        return [PSCustomObject]@{
            StartAt   = $ExplicitStart
            Mode      = 'DateTime'
            InputText = $ExplicitStart.ToString('yyyy-MM-dd HH:mm:ss')
        }
    }

    return $null
}

function Get-LatestFilePath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Filter
    )

    $item = Get-ChildItem -Path $Path -Filter $Filter -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if ($item) { return $item.FullName }
    return $null
}
