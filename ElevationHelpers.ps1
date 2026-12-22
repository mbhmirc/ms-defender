# Shared by the self-elevating wrappers and the MSDefender module shims.
function Write-Stage {
    param(
        [string]$Stage,
        [string]$Message,
        [ConsoleColor]$Color = [ConsoleColor]::Cyan
    )

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    Write-Host "[$timestamp] " -NoNewline -ForegroundColor DarkGray
    Write-Host "[$Stage] " -NoNewline -ForegroundColor $Color
    Write-Host $Message
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Relaunch with a console host.  Other hosts, such as the ISE, cannot run -File.
function Get-PowerShellHostExecutable {
    $currentProcess = Get-Process -Id $PID -ErrorAction SilentlyContinue
    if ($currentProcess -and $currentProcess.Path -and (Split-Path -Leaf $currentProcess.Path) -in 'powershell.exe', 'pwsh.exe', 'pwsh') {
        return $currentProcess.Path
    }

    $consoleName = if ($PSVersionTable.PSEdition -ne 'Core') { 'powershell.exe' }
        elseif ($env:OS -eq 'Windows_NT') { 'pwsh.exe' }
        else { 'pwsh' }
    $candidate = Join-Path $PSHOME $consoleName
    if (Test-Path -LiteralPath $candidate) {
        return $candidate
    }

    return $consoleName
}

function Get-SafeElevationWorkingDirectory {
    $systemDirectory = Join-Path $env:SystemRoot 'System32'
    if (Test-Path -LiteralPath $systemDirectory -PathType Container) {
        return $systemDirectory
    }

    return (Get-Location).Path
}

# Quotes one argument so CommandLineToArgvW reads it back unchanged.
function ConvertTo-CommandLineArgument {
    param([AllowNull()][AllowEmptyString()][string]$Value)

    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') {
        return $Value
    }

    $backslash = [char]92
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $pending = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq $backslash) { $pending++; continue }
        if ($character -eq '"') { [void]$builder.Append($backslash, (2 * $pending) + 1) }
        else { [void]$builder.Append($backslash, $pending) }
        [void]$builder.Append($character)
        $pending = 0
    }
    [void]$builder.Append($backslash, 2 * $pending)
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Join-CommandLineArguments {
    param([AllowEmptyCollection()][object[]]$Arguments)

    $quoted = foreach ($argument in @($Arguments)) { ConvertTo-CommandLineArgument -Value ([string]$argument) }
    return (@($quoted) -join ' ')
}

# Windows PowerShell 5.1 and pwsh in Legacy mode pass native arguments without
# escaping quotes or trailing backslashes, so quote them here for those hosts.
# 5.1 also counts escaped quotes and wraps an argument again when whitespace falls
# outside its count, which splits values such as 'a "b c" d'.  Those are refused there.
function ConvertTo-NativeCommandArguments {
    param([AllowEmptyCollection()][object[]]$Arguments)

    $desktop = $PSVersionTable.PSVersion.Major -lt 7
    $legacy = $desktop
    if (-not $legacy) {
        $mode = Get-Variable -Name PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
        $legacy = ($null -eq $mode) -or ([string]$mode -eq 'Legacy')
    }

    foreach ($argument in @($Arguments)) {
        if (-not $legacy) { [string]$argument; continue }
        $quoted = ConvertTo-CommandLineArgument -Value ([string]$argument)
        if ($desktop) {
            $inside = $false
            foreach ($character in $quoted.ToCharArray()) {
                if ($character -eq '"') { $inside = -not $inside }
                elseif ([char]::IsWhiteSpace($character) -and -not $inside) {
                    throw "Windows PowerShell 5.1 cannot pass this argument to a child process intact: [$argument]. Use PowerShell 7 or a value without double quotes."
                }
            }
        }
        $quoted
    }
}

# Process.Start keeps the Win32Exception that Start-Process drops, so a UAC cancel stays detectable.
function Start-PowerShellRelaunch {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Arguments,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [AllowEmptyString()][string]$Verb = 'runas',
        [Diagnostics.ProcessWindowStyle]$WindowStyle = [Diagnostics.ProcessWindowStyle]::Normal
    )

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = $Arguments
    $startInfo.WorkingDirectory = $WorkingDirectory
    $startInfo.UseShellExecute = $true
    $startInfo.Verb = $Verb
    $startInfo.WindowStyle = $WindowStyle
    return [System.Diagnostics.Process]::Start($startInfo)
}

# Starts the relaunch, waits for that process only and returns its exit code.
# A cancelled UAC prompt (ERROR_CANCELLED) returns 1223; other start failures throw.
function Invoke-ElevatedRelaunch {
    param([Parameter(Mandatory)][scriptblock]$StartProcess)

    $ErrorActionPreference = 'Stop'
    try {
        $process = & $StartProcess
        if ($null -eq $process) { throw 'No process was started.' }
    }
    catch {
        $exception = $_.Exception
        while ($exception) {
            if ($exception -is [System.ComponentModel.Win32Exception] -and $exception.NativeErrorCode -eq 1223) {
                Write-Stage -Stage 'ELEVATE' -Message 'Elevation was cancelled at the UAC prompt.' -Color Yellow
                return 1223
            }
            $exception = $exception.InnerException
        }
        throw "Elevation was cancelled or failed: $_"
    }

    # Process.WaitForExit has no timeout ceiling and, unlike Start-Process -Wait,
    # does not wait for windows the elevated run leaves open (such as the report).
    # Short waits in a loop let Ctrl+C stop the wait between slices.
    if ($process.PSObject.Methods['WaitForExit']) {
        Write-Stage -Stage 'ELEVATE' -Message 'Elevated run started in a new window. Waiting for it to finish (Ctrl+C stops waiting, not the run).'
        while (-not $process.WaitForExit(1000)) { }
    }
    return [int]$process.ExitCode
}
