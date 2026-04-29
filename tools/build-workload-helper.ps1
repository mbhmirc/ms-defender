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

# Find a modern Roslyn csc.exe. The legacy Framework csc.exe at
# %WINDIR%\Microsoft.NET\Framework{,64}\v4.0.30319\csc.exe is C# 5-era and
# does NOT support -deterministic, so it is intentionally not probed.
function Find-RoslynCsc {
    # 1. Plain PATH lookup.
    $candidate = Get-Command csc.exe -ErrorAction SilentlyContinue
    if ($candidate) {
        # Sanity-check: not the legacy Framework one.
        if ($candidate.Source -notmatch '\\Microsoft\.NET\\Framework(64)?\\v') {
            return $candidate.Source
        }
    }

    # 2. Visual Studio MSBuild Roslyn directory across editions and years.
    $vsRoots = @(
        "$env:ProgramFiles\Microsoft Visual Studio",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio"
    ) | Where-Object { $_ -and (Test-Path $_) }

    foreach ($vsRoot in $vsRoots) {
        $matches = Get-ChildItem -Path $vsRoot -Recurse -Filter 'csc.exe' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\Roslyn\\' } |
            Sort-Object -Property FullName -Descending  # newest VS year first
        if ($matches) {
            return $matches[0].FullName
        }
    }

    # 3. dotnet SDK Roslyn (sdks/<version>/Roslyn/bincore/csc.dll is loaded by dotnet csc).
    # Skip — we'll use 'dotnet build' as the proper fallback below.
    return $null
}

$cscPath = Find-RoslynCsc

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
    throw "neither Roslyn csc.exe nor dotnet found on PATH; cannot build"
}

if (-not (Test-Path $csproj)) {
    throw "csproj not found: $csproj"
}

if ($Clean) {
    if (Test-Path (Join-Path $PSScriptRoot 'bin')) { Remove-Item -Recurse -Force (Join-Path $PSScriptRoot 'bin') }
    if (Test-Path (Join-Path $PSScriptRoot 'obj')) { Remove-Item -Recurse -Force (Join-Path $PSScriptRoot 'obj') }
}

Write-Host "[build] using dotnet build (Roslyn csc.exe not found)"
& dotnet build $csproj -c $Configuration -v minimal
if ($LASTEXITCODE -ne 0) { throw "dotnet build exited $LASTEXITCODE" }

# dotnet build emits a managed .dll under tools/bin/$Configuration/net6.0/.
# We don't try to convert it back to a Framework .exe matching the committed binary —
# that's intentionally out of scope. The build's purpose here is to prove the source
# still compiles. Hash matching for the committed binary is done by Stage 5 directly.
$builtDll = Join-Path $PSScriptRoot ("bin\{0}\net6.0\defender-workload-helper.dll" -f $Configuration)
if (Test-Path $builtDll) {
    Write-Host "[build] produced managed assembly: $builtDll"
} else {
    Write-Warning "expected $builtDll but did not find it; dotnet build succeeded but output location is unexpected"
}
