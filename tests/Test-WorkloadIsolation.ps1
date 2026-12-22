#Requires -Version 5.1
# Exercise only the file generator, without Defender or elevation.
[CmdletBinding()]
param([string]$OutputRoot)

if (-not $OutputRoot) { $OutputRoot = Join-Path $PSScriptRoot 'results' }

$ErrorActionPreference = 'Stop'
$root = New-Item -ItemType Directory -Force -Path $OutputRoot
$parent = New-Item -ItemType Directory -Path (Join-Path $root.FullName ('sentinel ' + [guid]::NewGuid().ToString('N')))
$file = Join-Path $parent.FullName 'untouched.txt'
Set-Content -LiteralPath $file -Value 'preserve me'
$hash = (Get-FileHash -LiteralPath $file).Hash
$source = Join-Path $PSScriptRoot '..\defender-workload.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
$names = 'Test-WorkloadElevated', 'New-WorkloadDirectory', 'Test-WorkloadDirectoryPrivate', 'Get-CSharpCompilerPath',
    'Test-WorkloadHelper', 'Get-WorkloadHelperExecutable'
$code = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) |
    Where-Object { $names -contains $_.Name } | ForEach-Object { $_.Extent.Text })
if ($code.Count -ne $names.Count) { throw 'Expected the helper directory, compile and start checks.' }
& {
    param($Code, $Parent, $Root)
    . ([scriptblock]::Create($Code -join "`n"))
    function Get-HelperCase([string]$Case) {
        $script:helperLock = $null
        $script:blocked = $null
        $script:helperCase = $Case
        $WorkDir = (New-WorkloadDirectory (Join-Path $Parent ('case ' + [guid]::NewGuid().ToString('N')))).FullName
        try {
            $exe = Get-WorkloadHelperExecutable -SourceDirectory $Root 3>$null
            [pscustomobject]@{
                Exe = $exe; Locked = [bool]$script:helperLock
                Left = @(Get-ChildItem -LiteralPath $WorkDir -Recurse -Force | Where-Object Extension -ne '.exe').Count
                Writable = $(if ($exe) {
                    try { ([IO.File]::Open($exe, 'Open', 'Write', 'ReadWrite')).Dispose(); $true } catch { $false }
                })
            }
        } finally {
            if ($script:blocked) { $script:blocked.Dispose() }
            if ($script:helperLock) { $script:helperLock.Dispose() }
            # A program can stay in use briefly after it exits.
            for ($try = 1; $try -le 5 -and (Test-Path -LiteralPath $WorkDir); $try++) {
                try { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction Stop }
                catch { if ($try -eq 5) { throw }; Start-Sleep -Milliseconds (200 * $try) }
            }
        }
    }
    $real = Get-CSharpCompilerPath
    $ready = Get-HelperCase 'Normal'
    if (-not $ready.Exe -or $ready.Left -ne 0 -or -not $ready.Locked -or $ready.Writable) {
        throw 'A usable helper was not started once, cleaned up after and locked.'
    }
    # A compiled helper which cannot start, or fails, is not a usable helper.
    function Invoke-FakeCompiler {
        $out = @($args | Where-Object { $_ -like '/out:*' })[0].Substring(5)
        if ($script:helperCase -eq 'Exit') {
            $text = Join-Path $Parent 'exit.cs'
            Set-Content -LiteralPath $text -Value 'class P { static int Main() { return 5; } }'
            & $real '/nologo' "/out:$out" $text
            Remove-Item -LiteralPath $text
        } else {
            & $real @args
            $script:blocked = [IO.File]::Open($out, 'Open', 'Read', 'None')
        }
    }
    function Get-CSharpCompilerPath { 'Invoke-FakeCompiler' }
    foreach ($case in 'Exit', 'Blocked') {
        $state = Get-HelperCase $case
        if ($state.Exe -or $state.Left -ne 0) { throw "A helper that cannot run was accepted ($case)." }
    }
    $WorkDir = $Parent
    if (Test-WorkloadHelper (Join-Path $Parent 'absent-helper.exe') 3>$null) { throw 'A helper that cannot start was accepted.' }
    # Only an administrator-only folder may hold an elevated helper.
    if (Test-WorkloadElevated) {
        $private = New-WorkloadDirectory (Join-Path $Parent 'private')
        $link = Join-Path $Parent 'link'
        try {
            $rules = @((Get-Acl -LiteralPath $private.FullName).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
            $sids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
            if (($sids -join ',') -ne 'S-1-5-18,S-1-5-32-544' -or -not (Test-WorkloadDirectoryPrivate $private.FullName)) {
                throw 'The elevated workload folder is not limited to administrators.'
            }
            $null = New-Item -ItemType Junction -Path $link -Target $private.FullName
            if ((Test-WorkloadDirectoryPrivate $Parent) -or (Test-WorkloadDirectoryPrivate $link)) {
                throw 'An ordinary or redirected folder was accepted for an elevated helper.'
            }
        } finally {
            if (Test-Path -LiteralPath $link) { [IO.Directory]::Delete($link) }
            Remove-Item -LiteralPath $private.FullName -Recurse -Force
        }
    } else { Write-Host '[SKIP] Folder access check needs an elevated shell.' }
} $code $parent.FullName (Split-Path -Parent $PSScriptRoot)
# Mixed mode continues with PowerShell when its helper cannot start.
$copy = New-Item -ItemType Directory -Path (Join-Path $root.FullName ('copy ' + [guid]::NewGuid().ToString('N')))
try {
    Copy-Item -LiteralPath $source -Destination $copy.FullName
    Set-Content -LiteralPath (Join-Path $copy.FullName 'defender-workload-helper.cs') -Value 'class P { static int Main() { return 3; } }'
    $script = Join-Path $copy.FullName 'defender-workload.ps1'
    $proof = & $script -DurationSeconds 3 -WorkDir $parent.FullName -Mode Mixed -PassThru 3>$null
    if ($proof.Mode -ne 'Mixed' -or $proof.NativeHelper -or $proof.Files.Count -lt 1 -or -not $proof.CleanupVerified) { throw 'Mixed mode did not fall back.' }
    # The refused program is not part of the generated load.
    if (@($proof.Files | Where-Object { $_ -like '*.exe' }).Count) { throw 'A refused helper was counted as a workload file.' }
    $message = $null
    try { $null = & $script -DurationSeconds 3 -WorkDir $parent.FullName -Mode NativeExe -PassThru 3>$null }
    catch { $message = $_.Exception.Message }
    if ($message -notlike '*could not be built or started*') { throw 'NativeExe mode did not stop.' }
} finally { Remove-Item -LiteralPath $copy.FullName -Recurse -Force }
Write-Host '[PASS] Native helper is protected, started once and refused when blocked'
foreach ($mode in 'PowerShell', 'Mixed', 'NativeExe') {
    $proof = & (Join-Path $PSScriptRoot '..\defender-workload.ps1') -DurationSeconds 6 -WorkDir $parent.FullName -Mode $mode -PassThru
    if ($proof.Mode -ne $mode -or $proof.Children -lt 1 -or $proof.Files.Count -lt 1 -or
        $proof.Bytes -lt 1 -or $proof.StartMs -ge $proof.EndMs -or $proof.CleanupVerified -ne $true -or
        ($proof.NativeHelper -ne ($mode -ne 'PowerShell')) -or
        (Test-Path -LiteralPath (Join-Path $parent.FullName $proof.Leaf))) {
        throw "$mode did not produce and clean up its own load. Children=$($proof.Children), files=$($proof.Files.Count), helper=$($proof.NativeHelper)."
    }
    if ((Get-FileHash -LiteralPath $file).Hash -ne $hash -or
        @(Get-ChildItem -LiteralPath $parent.FullName -Force).Count -ne 1) {
        throw "$mode modified the caller's files or left a workload directory behind."
    }
    Write-Host "[PASS] $mode isolated and cleaned up"
}
Remove-Item -LiteralPath $file
Remove-Item -LiteralPath $parent.FullName
