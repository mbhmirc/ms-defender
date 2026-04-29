[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [switch] $Clean
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot   = Resolve-Path (Join-Path $PSScriptRoot '..') | Select-Object -ExpandProperty Path
$sourcePath = Join-Path $repoRoot 'defender-workload-helper.cs'
$exePath    = Join-Path $repoRoot 'defender-workload-helper.exe'
$csproj     = Join-Path $PSScriptRoot 'defender-workload-helper.csproj'

if (-not (Test-Path $sourcePath)) {
    throw "source not found: $sourcePath"
}

# Try csc.exe first (no SDK required, smallest footprint).
$cscPath = $null
$cscCandidate = Get-Command csc.exe -ErrorAction SilentlyContinue
if ($cscCandidate) {
    $cscPath = $cscCandidate.Source
} else {
    # Probe the .NET Framework reference assembly directories.
    $frameworkRoots = @(
        "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319",
        "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319"
    )
    foreach ($root in $frameworkRoots) {
        $candidate = Join-Path $root 'csc.exe'
        if (Test-Path $candidate) { $cscPath = $candidate; break }
    }
}

if ($cscPath) {
    Write-Host "[build] using csc.exe at $cscPath"
    $cscArgs = @(
        '-nologo',
        '-deterministic',
        '-optimize+',
        '-target:exe',
        "-out:$exePath",
        $sourcePath
    )
    & $cscPath @cscArgs
    if ($LASTEXITCODE -ne 0) { throw "csc.exe exited $LASTEXITCODE" }
    Write-Host "[build] produced $exePath"
    return
}

# Fallback: dotnet build
$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) {
    throw "neither csc.exe nor dotnet found on PATH; cannot build"
}

if (-not (Test-Path $csproj)) {
    throw "csproj not found: $csproj"
}

if ($Clean) {
    if (Test-Path (Join-Path $PSScriptRoot 'bin')) { Remove-Item -Recurse -Force (Join-Path $PSScriptRoot 'bin') }
    if (Test-Path (Join-Path $PSScriptRoot 'obj')) { Remove-Item -Recurse -Force (Join-Path $PSScriptRoot 'obj') }
}

Write-Host "[build] using dotnet build (csc.exe not found)"
& dotnet build $csproj -c $Configuration -v minimal
if ($LASTEXITCODE -ne 0) { throw "dotnet build exited $LASTEXITCODE" }

# dotnet build emits a managed .dll under tools/bin/$Configuration/net6.0/.
# We don't try to convert it back to a Framework .exe matching the committed binary —
# that's intentionally out of scope. The build's purpose here is to prove the source
# still compiles. Hash matching for the committed binary is done separately by the
# csc.exe path (which produces a Framework .exe like the committed one) or by the
# user re-recording the SHA after rebuilding intentionally.
$builtDll = Join-Path $PSScriptRoot ("bin\{0}\net6.0\defender-workload-helper.dll" -f $Configuration)
if (Test-Path $builtDll) {
    Write-Host "[build] produced managed assembly: $builtDll"
} else {
    Write-Warning "expected $builtDll but did not find it; dotnet build succeeded but output location is unexpected"
}
