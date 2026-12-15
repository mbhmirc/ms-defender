# Shared by the self-elevating wrappers and the MSDefender module shims.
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
