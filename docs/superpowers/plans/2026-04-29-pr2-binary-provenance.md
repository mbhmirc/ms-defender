# PR 2 — Helper Binary Provenance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lock down the provenance of `defender-workload-helper.exe` by committing a SHA-256 sidecar, adding a build script that recompiles from source, and adding Stage 5 to the local CI script that verifies the committed hash matches the committed binary and (best-effort) rebuilds the source to confirm it still compiles.

**Architecture:** Three new files (`tools/build-workload-helper.ps1`, `tools/defender-workload-helper.csproj`, `defender-workload-helper.exe.sha256`) plus a new Stage 5 in `tools/run-local-ci.ps1`. The build script probes for `csc.exe` first (no SDK required) and falls back to `dotnet build` with the new csproj. Stage 5 always verifies the hash; rebuild is best-effort locally (warn if toolchain absent) and required in CI.

**Tech Stack:** PowerShell 5.1+ / pwsh 7+, C# (.NET Framework 4.7.2+ or .NET 6+ via `dotnet build`), `Get-FileHash`, GitHub Actions on `windows-latest`.

**Spec:** [docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md](../specs/2026-04-28-defender-recommendations-implementation-design.md) — PR 2 of 10.

**Recs covered:** #3 (committed `defender-workload-helper.exe` without build provenance).

**Branch:** continue on `claude/xenodochial-gould-e2a760` (the worktree branch already carrying PR 1).

**Current binary SHA-256:** `62D716D539F8BF87FBECE4CC74D3A804042F5B4D4714E54DF8D4360B7D274A8E` (captured 2026-04-29).

---

## File Structure

| Path | New / Modified | Responsibility |
|---|---|---|
| `defender-workload-helper.exe.sha256` | New | Committed SHA-256 of the binary; Stage 5 compares against this |
| `tools/build-workload-helper.ps1` | New | Probes `csc.exe` first; falls back to `dotnet build`; outputs to repo root |
| `tools/defender-workload-helper.csproj` | New | Minimal SDK-style csproj used by the `dotnet build` fallback |
| `tools/run-local-ci.ps1` | Modified | New Stage 5: hash verify (always) + best-effort rebuild |
| `README.md` | Modified | One-paragraph note on how the binary is built |

The .cs source file (`defender-workload-helper.cs`) lives at the repo root and stays where it is — moving it would change every reference and is out of scope.

---

## Task 1: Add the SHA-256 sidecar

**Files:**
- Create: `defender-workload-helper.exe.sha256`

**Why:** The committed hash is the anchor for Stage 5's verification. Without it, there's nothing for the stage to compare against.

- [ ] **Step 1: Confirm the current hash matches what's in this plan**

```powershell
Get-FileHash -Algorithm SHA256 .\defender-workload-helper.exe | Select-Object -ExpandProperty Hash
```

Expected output: `62D716D539F8BF87FBECE4CC74D3A804042F5B4D4714E54DF8D4360B7D274A8E`

If the hash differs, STOP — the binary has changed since the plan was written. Re-capture the hash and update both the sidecar (Step 2 below) and the plan.

- [ ] **Step 2: Write the sidecar file**

The convention used by `sha256sum` and `Get-FileHash` is `<HASH> *<filename>` or just `<HASH>`. We use the plain-hash form (no filename) because the sidecar's location pins it next to the binary it covers.

Create `defender-workload-helper.exe.sha256` with this exact content (one line, no trailing newline strictly required but harmless):

```
62D716D539F8BF87FBECE4CC74D3A804042F5B4D4714E54DF8D4360B7D274A8E
```

- [ ] **Step 3: Verify the sidecar matches the binary**

```powershell
$expected = (Get-Content .\defender-workload-helper.exe.sha256 -Raw).Trim()
$actual   = (Get-FileHash -Algorithm SHA256 .\defender-workload-helper.exe).Hash
if ($expected -eq $actual) { 'MATCH' } else { 'MISMATCH' }
```

Expected: `MATCH`.

- [ ] **Step 4: Commit**

```bash
git add defender-workload-helper.exe.sha256
git commit -m "Commit SHA-256 sidecar for defender-workload-helper.exe

Anchors Stage 5 of tools/run-local-ci.ps1 (added in a follow-up
commit) so the committed binary cannot drift undetected from the
hash that originally accompanied it."
```

---

## Task 2: Add the csproj for the dotnet build fallback

**Files:**
- Create: `tools/defender-workload-helper.csproj`

**Why:** When `csc.exe` is not on PATH (e.g., dev machines without the .NET Framework SDK), `dotnet build` is the fallback. It needs a csproj. The csproj is committed unconditionally so the fallback works without scaffolding.

- [ ] **Step 1: Create the csproj**

The .cs source uses only standard BCL namespaces (`System`, `System.IO`, `System.Text`, `System.Threading`, `System.Collections.Generic`) and is C# 4-compatible. Targeting `net6.0` keeps the build modern and works on any current `dotnet` install.

Create `tools/defender-workload-helper.csproj` with this exact content:

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net6.0</TargetFramework>
    <RootNamespace>DefenderWorkloadHelper</RootNamespace>
    <AssemblyName>defender-workload-helper</AssemblyName>
    <LangVersion>latest</LangVersion>
    <Nullable>disable</Nullable>
    <Deterministic>true</Deterministic>
    <PathMap>$(MSBuildProjectDirectory)=.</PathMap>
    <DebugType>none</DebugType>
    <DebugSymbols>false</DebugSymbols>
    <GenerateDocumentationFile>false</GenerateDocumentationFile>
    <UseAppHost>false</UseAppHost>
  </PropertyGroup>

  <ItemGroup>
    <Compile Include="..\defender-workload-helper.cs" />
  </ItemGroup>

</Project>
```

The `<Compile Include="..\defender-workload-helper.cs" />` references the .cs file at the repo root — the csproj lives in `tools/` but the source stays where it is.

`<UseAppHost>false</UseAppHost>` produces a managed `.dll` instead of a self-contained native launcher, which keeps the build artifact small and doesn't conflict with the existing repo-root `.exe` (which is a Framework executable). The build script (Task 3) handles the framework-vs-core difference; this csproj just makes `dotnet build` succeed when csc isn't available.

- [ ] **Step 2: Smoke-build the csproj if `dotnet` is available**

```powershell
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    dotnet build .\tools\defender-workload-helper.csproj -c Release -v minimal
    Write-Host "Exit: $LASTEXITCODE"
} else {
    Write-Host "dotnet not on PATH; skipping smoke-build (csproj added blind)."
}
```

If `dotnet` is available: expect a successful build (exit 0). If a compile error fires, the .cs source has drifted since this plan was written — investigate and fix before continuing.

If `dotnet` is not available: that's fine for this step. The csproj is still useful in CI (where `dotnet` is preinstalled).

- [ ] **Step 3: Clean any build output**

```powershell
if (Test-Path .\tools\bin) { Remove-Item -Recurse -Force .\tools\bin }
if (Test-Path .\tools\obj) { Remove-Item -Recurse -Force .\tools\obj }
```

These directories are created by `dotnet build`. We don't commit them.

- [ ] **Step 4: Update `.gitignore` to exclude `tools/bin` and `tools/obj`**

Append these two lines to `.gitignore` (if not already present):

```
tools/bin/
tools/obj/
```

Read the current .gitignore first to avoid duplicates:

```powershell
Get-Content .gitignore
```

Then if those lines are not present, append them. Use the Edit tool so you can preserve all existing content.

- [ ] **Step 5: Commit**

```bash
git add tools/defender-workload-helper.csproj .gitignore
git commit -m "Add csproj for dotnet-build fallback path

Targets net6.0, deterministic, no app-host. References the .cs at
the repo root via a relative <Compile> include so the source file
stays where it is. tools/bin and tools/obj added to .gitignore."
```

---

## Task 3: Add the build script

**Files:**
- Create: `tools/build-workload-helper.ps1`

**Why:** Stage 5 invokes this script when it wants to verify the source compiles. The script also serves as the documented way for a developer to rebuild the binary from source.

- [ ] **Step 1: Create the build script**

Create `tools/build-workload-helper.ps1` with this exact content:

```powershell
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
    $args = @(
        '-nologo',
        '-deterministic',
        '-optimize+',
        '-target:exe',
        "-out:$exePath",
        $sourcePath
    )
    & $cscPath @args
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
```

- [ ] **Step 2: Run the build script and observe**

```powershell
pwsh -NoProfile -File .\tools\build-workload-helper.ps1
echo "Exit: $LASTEXITCODE"
```

Expected outcomes:
- If `csc.exe` is on PATH or under `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\`: prints `[build] using csc.exe at <path>` and `[build] produced C:\...\defender-workload-helper.exe`. Exit 0. **Note:** this overwrites the committed `.exe`. Compare hashes after this run — likely it will not match the committed sha256 because the local csc.exe is a different version. Restore via `git checkout -- defender-workload-helper.exe` after this verification step.
- If only `dotnet` is available: prints `[build] using dotnet build` and the path to a managed .dll. Does NOT overwrite the .exe.
- If neither is available: throws "neither csc.exe nor dotnet found on PATH; cannot build". Exit 1.

Whatever happened, restore the committed binary if it was overwritten:

```powershell
git checkout -- .\defender-workload-helper.exe
```

Confirm the hash sidecar still matches:

```powershell
$expected = (Get-Content .\defender-workload-helper.exe.sha256 -Raw).Trim()
$actual   = (Get-FileHash -Algorithm SHA256 .\defender-workload-helper.exe).Hash
if ($expected -eq $actual) { 'MATCH' } else { 'MISMATCH' }
```

Expected: `MATCH`.

- [ ] **Step 3: Verify local CI still passes (the script change shouldn't affect anything until Stage 5 lands in Task 4)**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: exit 0, all 4 stages pass.

- [ ] **Step 4: Commit**

```bash
git add tools/build-workload-helper.ps1
git commit -m "Add tools/build-workload-helper.ps1

Probes csc.exe first (Framework SDK / Visual Studio tooling) and
falls back to dotnet build of the csproj added in the previous
commit. csc.exe path produces an .exe that overwrites the repo-root
file; dotnet path produces a managed .dll under tools/bin/.
Either path proves the source compiles."
```

---

## Task 4: Add Stage 5 — hash verify + best-effort rebuild

**Files:**
- Modify: `tools/run-local-ci.ps1` (insert before `Invoke-Stages`, after Stage 4)

**Why:** Stage 5 is the actual provenance gate. Hash verification is required (fast, deterministic, can never produce a false positive). Rebuild is best-effort: locally it warns when the toolchain is absent; in CI it's expected to succeed.

- [ ] **Step 1: Add the stage**

In `tools/run-local-ci.ps1`, immediately after the existing `Add-Stage 'offline-fixture-suite' { ... }` block (and before `Invoke-Stages`), insert:

```powershell
Add-Stage 'workload-helper-binary-provenance' {
    $exePath    = Join-Path $script:RepoRoot 'defender-workload-helper.exe'
    $hashPath   = Join-Path $script:RepoRoot 'defender-workload-helper.exe.sha256'
    $buildPath  = Join-Path $script:RepoRoot 'tools\build-workload-helper.ps1'
    $sourcePath = Join-Path $script:RepoRoot 'defender-workload-helper.cs'

    if (-not (Test-Path $exePath))    { throw "binary not found: $exePath" }
    if (-not (Test-Path $hashPath))   { throw "hash sidecar not found: $hashPath" }
    if (-not (Test-Path $sourcePath)) { throw "source not found: $sourcePath" }

    # Always required: committed binary must match committed hash.
    $expected = (Get-Content $hashPath -Raw).Trim().ToUpperInvariant()
    $actual   = (Get-FileHash -Algorithm SHA256 $exePath).Hash.ToUpperInvariant()
    if ($expected -ne $actual) {
        Write-Host "  expected: $expected" -ForegroundColor Red
        Write-Host "  actual  : $actual"   -ForegroundColor Red
        throw "binary hash does not match sidecar; either re-record the hash if intentional, or restore the binary from git"
    }
    Write-Host "  hash verified: $actual"

    # Best-effort rebuild. Always required in CI; warning-only locally.
    if (-not (Test-Path $buildPath)) {
        throw "build script not found: $buildPath"
    }

    $haveCsc    = [bool](Get-Command csc.exe -ErrorAction SilentlyContinue) -or
                  (Test-Path "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe") -or
                  (Test-Path "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe")
    $haveDotnet = [bool](Get-Command dotnet -ErrorAction SilentlyContinue)
    $inCi       = [bool]$env:GITHUB_ACTIONS

    if (-not ($haveCsc -or $haveDotnet)) {
        if ($inCi) {
            throw "no C# build toolchain (csc.exe or dotnet) found in CI; cannot verify source compiles"
        }
        Write-Warning "no C# build toolchain found locally; skipping rebuild verification (this would FAIL in CI)"
        return
    }

    # Run the build script in a temp scratch so we don't disturb the committed binary.
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ("defender-build-{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    New-Item -ItemType Directory -Path $scratch -Force | Out-Null
    try {
        # Snapshot the existing binary; restore it after the build (csc path overwrites it).
        $backup = Join-Path $scratch 'committed-binary.exe'
        Copy-Item $exePath $backup -Force

        & pwsh -NoProfile -ExecutionPolicy Bypass -File $buildPath -Configuration Release
        if ($LASTEXITCODE -ne 0) {
            throw "build script exited $LASTEXITCODE"
        }
        Write-Host "  source compiles cleanly (best-effort rebuild)"
    } finally {
        # Always restore the committed binary, regardless of build outcome.
        if (Test-Path (Join-Path $scratch 'committed-binary.exe')) {
            Copy-Item (Join-Path $scratch 'committed-binary.exe') $exePath -Force
        }
        if (Test-Path $scratch) {
            Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Final integrity check after rebuild — committed binary unchanged.
    $finalActual = (Get-FileHash -Algorithm SHA256 $exePath).Hash.ToUpperInvariant()
    if ($finalActual -ne $expected) {
        throw "internal error: committed binary hash drifted during stage; expected $expected, got $finalActual"
    }
}
```

Leave one blank line above and one below the inserted block.

The stage's logic:

- **Always runs:** committed binary's SHA-256 vs committed sidecar. Mismatch is a hard failure with a clear remediation message.
- **Best-effort runs:** invoke the build script. Required when `$env:GITHUB_ACTIONS` is set (CI), warning-only otherwise.
- **Never disturbs the committed binary:** the rebuild snapshot/restore pattern guarantees the committed `.exe` is byte-identical after the stage even if `csc.exe` rewrote it during build.

- [ ] **Step 2: Run the script and confirm 5 stages pass**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: stages 1-4 pass, then `[stage] workload-helper-binary-provenance`, then `hash verified: 62D716D...`. If a build toolchain is available: `source compiles cleanly (best-effort rebuild)`. If not: `WARNING: no C# build toolchain found locally; skipping rebuild verification`. Either way: `[summary] OK: all 5 stage(s) passed`. Exit 0.

- [ ] **Step 3: Inject a hash mismatch and confirm Stage 5 fails**

```powershell
# Tamper with the sidecar.
'0000000000000000000000000000000000000000000000000000000000000000' | Set-Content .\defender-workload-helper.exe.sha256

pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"

# Restore.
git checkout -- .\defender-workload-helper.exe.sha256

pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: first run prints `expected: 0000...`, `actual : 62D716D...`, fails with the remediation message, exit 1. Second run after restore: exit 0.

- [ ] **Step 4: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Local CI: stage 5 — workload-helper binary provenance

Hash verification is mandatory; mismatch fails with a clear
remediation message. Rebuild is best-effort: required in CI
(via \$env:GITHUB_ACTIONS check), warning-only locally when
no C# toolchain is on PATH. Committed binary is snapshot/restored
around the build so a csc.exe overwrite cannot corrupt the
working tree."
```

---

## Task 5: Update README — note how the binary is built

**Files:**
- Modify: `README.md` (extend the existing "## Local CI" section, or add a small subsection)

**Why:** Anyone editing `defender-workload-helper.cs` needs to know the binary must be rebuilt and the hash re-recorded.

- [ ] **Step 1: Locate the "## Local CI" section**

```powershell
Select-String -Path .\README.md -Pattern '^## Local CI' | Select-Object LineNumber, Line
```

Note the line number.

- [ ] **Step 2: Insert a small "Updating the workload helper binary" subsection**

Insert this content immediately after the existing "## Local CI" block (right before the next `## ` header). Use three-backtick fences (standard markdown) for any code blocks inside.

```markdown
### Updating the workload helper binary

`defender-workload-helper.exe` ships in the repo with a SHA-256 sidecar at `defender-workload-helper.exe.sha256`. Stage 5 of `tools/run-local-ci.ps1` verifies the binary against the sidecar on every run.

To change the binary, edit `defender-workload-helper.cs`, then rebuild and re-record the hash:

```powershell
pwsh -NoProfile -File .\tools\build-workload-helper.ps1
(Get-FileHash -Algorithm SHA256 .\defender-workload-helper.exe).Hash | Set-Content .\defender-workload-helper.exe.sha256
```

Commit the updated `.exe`, the updated `.sha256`, and the `.cs` change together.

```

- [ ] **Step 3: Verify the README still renders cleanly and local CI passes**

```powershell
Select-String -Path .\README.md -Pattern '^### Updating the workload helper binary' -Context 0, 0
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: the new subsection is present; exit 0.

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "Document how to update the workload helper binary"
```

---

## Task 6: Manual smoke

**Files:** none (verification only)

- [ ] **Step 1: Clean-state run**

```powershell
git status
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: clean tree (only `.claude/` untracked); exit 0; all 5 stages pass.

- [ ] **Step 2: Tamper-detection check (sidecar mismatch)**

```powershell
$old = (Get-Content .\defender-workload-helper.exe.sha256 -Raw)
'0000000000000000000000000000000000000000000000000000000000000000' | Set-Content .\defender-workload-helper.exe.sha256

pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"

# Restore.
$old | Set-Content .\defender-workload-helper.exe.sha256
```

Expected: stage 5 fails with `binary hash does not match sidecar`, exit 1. After restore: clean.

- [ ] **Step 3: Tamper-detection check (binary mismatch)**

```powershell
Copy-Item .\defender-workload-helper.exe .\defender-workload-helper.exe.bak
'tampered' | Add-Content .\defender-workload-helper.exe -Encoding Byte -ErrorAction SilentlyContinue
# (-Encoding Byte is PS5-only; on pwsh 7 use [IO.File]::AppendAllText if needed.)

pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"

Move-Item -Force .\defender-workload-helper.exe.bak .\defender-workload-helper.exe
```

Expected: stage 5 fails (the binary's hash no longer matches the sidecar), exit 1. After restore: clean.

If `-Encoding Byte` errors on pwsh 7, use this instead:

```powershell
[IO.File]::AppendAllText('.\defender-workload-helper.exe', 'tampered')
```

- [ ] **Step 4: Build script standalone**

```powershell
pwsh -NoProfile -File .\tools\build-workload-helper.ps1
echo "Exit: $LASTEXITCODE"
git checkout -- .\defender-workload-helper.exe   # in case csc.exe overwrote it
```

Expected: build script either uses `csc.exe` (and overwrites the .exe) or `dotnet build` (and produces a managed .dll under `tools/bin/`). Either way, exit 0.

- [ ] **Step 5: Final clean-state run**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: exit 0, all 5 stages pass.

---

## Self-Review Checklist (run after writing code, before opening PR)

- [ ] Spec coverage: PR 2 covers rec #3. Confirmed.
- [ ] Hash sidecar matches the committed binary right now.
- [ ] Build script handles BOTH the csc.exe-present and csc.exe-absent paths.
- [ ] Stage 5 distinguishes CI (always require rebuild) from local (warn only when no toolchain).
- [ ] Stage 5 NEVER leaves the committed binary in a modified state, even if the rebuild overwrites it mid-run.
- [ ] README points developers at the rebuild + re-record workflow.
- [ ] `tools/bin/` and `tools/obj/` excluded from git.

---

## Out of Scope for PR 2

- **Code signing the .exe.** Authenticode signing requires an org cert; out of scope. Mentioned in the spec as a future option.
- **Reproducible-byte rebuild.** `csc.exe -deterministic` and the csproj's `<Deterministic>true</Deterministic>` get us close, but compiler-version differences mean the rebuilt hash may not bit-equal the committed hash. Stage 5 verifies the committed binary against the committed sidecar, and verifies the source compiles — that is the practical provenance contract. Bit-exact rebuild is a separate, harder problem.
- **Migration of the committed binary to a build artifact.** Spec option A in the brainstorm. Decided against (option B keeps zero-friction clone-and-run).
- **Pester tests for the build script.** Pester arrives in PR 3.
