<#
.SYNOPSIS
    Generates synthetic file I/O workload to trigger Windows Defender scanning.
    Designed to run during a Defender performance recording to produce meaningful results.

.PARAMETER DurationSeconds
    How long to generate workload. Should match or slightly exceed the recording duration.

.PARAMETER WorkDir
    Parent directory. The workload creates and removes only a unique child folder.
.PARAMETER ScanGeneratedFiles
    Ask Defender to scan this run's generated project files after phase 1.
    This is an explicit custom scan, separate from background real-time scanning.

.PARAMETER PassThru
    Return the finished run's activity window and file inventory after cleanup.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 900)]
    [int]$DurationSeconds = 30,
    [ValidateNotNullOrEmpty()]
    [string]$WorkDir = [IO.Path]::GetTempPath(),
    [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
    [string]$Mode = 'Mixed',
    [switch]$ScanGeneratedFiles,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

function Test-WorkloadElevated {
    if ($env:OS -ne 'Windows_NT') { return $false }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        return (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    finally { $identity.Dispose() }
}

# An elevated run starts a compiled helper from this folder, so create it for
# administrators and SYSTEM only. The current user's own SID is left out: a
# process at a lower integrity level has that too.
function New-WorkloadDirectory {
    param([string]$Path)

    if (-not (Test-WorkloadElevated)) {
        return New-Item -Path $Path -ItemType Directory -ErrorAction Stop
    }
    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner($admins)
    foreach ($sid in $admins, (New-Object Security.Principal.SecurityIdentifier 'S-1-5-18')) {
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $folder = New-Object IO.DirectoryInfo $Path
    if ($folder.Exists) { throw 'The workload directory already exists.' }
    if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create($folder, $security) }
    else { $folder.Create($security) }
    $folder.Refresh()
    return $folder
}

# True for a folder that only administrators and SYSTEM can use, reached
# without a link that another process could point elsewhere.
function Test-WorkloadDirectoryPrivate {
    param([string]$Path)

    $trusted = 'S-1-5-18', 'S-1-5-32-544'
    for ($part = New-Object IO.DirectoryInfo $Path; $part; $part = $part.Parent) {
        if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    }
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected -or $trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $trusted -notcontains $rule.IdentityReference.Value) { return $false }
    }
    return $true
}

# Setup
# Never enumerate, modify or recursively remove the caller's directory.
$parentPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir)
$parent = [IO.Directory]::CreateDirectory($parentPath).FullName
$leaf = 'DefenderWorkload_' + [guid]::NewGuid().ToString('N')
$WorkDir = Join-Path $parent $leaf
$script:helperLock = $null
$ownedDirectory = New-WorkloadDirectory $WorkDir
$WorkDir = $ownedDirectory.FullName
Write-Host "[workload] Started - generating Defender scan activity for ${DurationSeconds}s" -ForegroundColor Magenta
Write-Host "[workload] WorkDir: $WorkDir" -ForegroundColor DarkGray
Write-Host "[workload] Mode   : $Mode" -ForegroundColor DarkGray

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$fileCount = 0
$procCount = 0

# Focus on trusted project/build/cache folders rather than random file types
$projectExtensions = @('.config', '.log', '.cs', '.csproj', '.targets', '.props', '.tmp')
$archiveExtensions = @('.zip', '.nupkg')
$allExtensions     = $projectExtensions + $archiveExtensions

# Content templates (benign but varied enough to trigger content scanning)
$contentTemplates = @(
    # Structured data
    '{{"users":[{{"id":{0},"name":"user{0}","email":"user{0}@example.com","role":"admin","token":"abc{0}xyz"}}],"config":{{"debug":true,"logLevel":"verbose"}}}}'
    # XML-like
    '<?xml version="1.0"?><root><item id="{0}"><name>Record {0}</name><data type="binary">SGVsbG8gV29ybGQ=</data><settings enabled="true"/></item></root>'
    # Code-like
    'import os, sys, subprocess{1}def process_data_{0}(input_path):{1}    with open(input_path, "rb") as f:{1}        data = f.read(){1}    result = subprocess.run(["echo", str(len(data))], capture_output=True){1}    return result.stdout'
    # Config-like
    '[server]{1}host = 0.0.0.0{1}port = 808{0}{1}ssl_cert = /etc/ssl/cert.pem{1}db_connection = postgresql://user:pass@db:5432/app{1}secret_key = sk_live_randomstring{0}abc'
    # Log-like
    '[{2}] INFO  RequestHandler - Processing request #{0} from 192.168.1.{0} user-agent: Mozilla/5.0{1}[{2}] WARN  AuthService - Failed login attempt #{0} for user admin@corp.local{1}[{2}] ERROR PoolManager - Connection pool exhausted, {0} pending requests'
    # HTML-like
    '<!DOCTYPE html><html><head><title>Page {0}</title><script>var config={{api:"/api/v{0}",key:"token{0}"}};</script></head><body><form action="/submit" method="POST"><input name="csrf" value="tok{0}"/></form></body></html>'
    # CSV-like
    'id,name,email,ssn,credit_card,balance{1}{0},John Doe,jdoe@example.com,123-45-{0},4111-1111-1111-{0},${0}000.00{1}{0},Jane Smith,jsmith@example.com,987-65-{0},5500-0000-0000-{0},${0}500.00'
)

# Helper: create a file with varied content
function New-WorkloadFile {
    param([string]$Path, [int]$Index)

    $template = $contentTemplates[$Index % $contentTemplates.Count]
    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff',[Globalization.CultureInfo]::InvariantCulture)
    $content = $template -f $Index, "`n", $timestamp

    # Vary file size: repeat content to create files from 1KB to 500KB
    $repeats = 1 + ($Index % 50)
    $fullContent = ($content + "`n") * $repeats

    [System.IO.File]::WriteAllText($Path, $fullContent)
}

function Read-WorkloadFile {
    param([string]$Path)

    $stream = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buffer = New-Object byte[] 4096
        [void]$stream.Read($buffer, 0, $buffer.Length)
    }
    finally {
        if ($stream) { $stream.Dispose() }
    }
}

function Get-CSharpCompilerPath {
    $candidates = @(
        "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\csc.exe"
    )

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }

    return $null
}

# Application control or an attack surface reduction rule can block a new
# unsigned program. Start it once, on files that are removed again.
function Test-WorkloadHelper {
    param([string]$Path)

    $probe = Join-Path $WorkDir 'helper-check'
    try {
        & $Path '--objDir' $probe '--cacheDir' $probe '--tag' 'check' '--repeat' '1' | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
        Write-Warning "The compiled workload helper failed its start check with exit code $LASTEXITCODE."
    }
    catch { Write-Warning "The compiled workload helper could not start: $($_.Exception.Message)" }
    finally {
        # A scanner can hold a new file briefly. Leftovers go with the folder.
        for ($try = 1; $try -le 5 -and (Test-Path -LiteralPath $probe); $try++) {
            try { Remove-Item -LiteralPath $probe -Recurse -Force -ErrorAction Stop }
            catch { Start-Sleep -Milliseconds (100 * $try) }
        }
    }
    return $false
}

function Get-WorkloadHelperExecutable {
    param([string]$SourceDirectory = $PSScriptRoot)

    $sourcePath = Join-Path $SourceDirectory 'defender-workload-helper.cs'
    $exePath = Join-Path $WorkDir 'defender-workload-helper.exe'
    $compiler = Get-CSharpCompilerPath
    if (-not $compiler -or -not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
        Write-Warning 'Building the workload helper requires csc.exe and defender-workload-helper.cs.'
        return $null
    }

    # The parent folder can belong to a user who may rename this one. An open
    # file inside prevents that, first the guard and then the helper itself.
    $guardPath = Join-Path $WorkDir 'helper.lock'
    $guard = New-Object IO.FileStream($guardPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
        [IO.FileShare]::Read, 1, [IO.FileOptions]::DeleteOnClose)
    try {
        if ((Test-WorkloadElevated) -and
            -not ((Test-WorkloadDirectoryPrivate $WorkDir) -and [IO.File]::Exists($guardPath))) {
            Write-Warning 'The workload folder cannot be limited to administrators, so no elevated helper is compiled there.'
            return $null
        }
        & $compiler '/nologo' '/target:exe' '/optimize+' "/out:$exePath" $sourcePath | Out-Host
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            Write-Warning 'Could not compile the native workload helper.'
            return $null
        }
        try { $script:helperLock = [IO.File]::Open($exePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read) }
        catch {
            Write-Warning "The compiled workload helper could not be opened: $($_.Exception.Message)"
            return $null
        }
    }
    finally { $guard.Dispose() }
    if (-not (Test-WorkloadHelper $exePath)) { return $null }
    return $exePath
}

try {
    # Phase 1: Rapid creation in stable build/cache folders
    Write-Host "[workload] Phase 1: Create hot build/cache/log files" -ForegroundColor Magenta

    # Create subdirectory structure that resembles a developer/build workload.
    $subDirs = @(
        'project\src',
        'project\obj\Debug\net8.0',
        'project\bin\Debug\net8.0',
        'cache\nuget\packages',
        'cache\restore',
        'logs',
        'staging'
    )
    foreach ($d in $subDirs) {
        New-Item -ItemType Directory -Path (Join-Path $WorkDir $d) -Force | Out-Null
    }

    $useNativeOnly = $Mode -eq 'NativeExe'
    $usePowerShellOnly = $Mode -eq 'PowerShell'
    $nativeHelperExe = $null

    if ($Mode -in @('Mixed', 'NativeExe')) {
        $nativeHelperExe = Get-WorkloadHelperExecutable
        if ($Mode -eq 'NativeExe' -and -not $nativeHelperExe) {
            throw "NativeExe mode was requested, but defender-workload-helper.exe could not be built or started."
        }
    }

    if ($nativeHelperExe) {
        Write-Host "[workload] Native helper ready: $nativeHelperExe" -ForegroundColor DarkGray
    }
    elseif ($usePowerShellOnly) {
        Write-Host "[workload] PowerShell-only mode selected" -ForegroundColor DarkGray
    }

    $startedMs=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    $stopwatch.Restart()
    if ($useNativeOnly) {
        while ($stopwatch.Elapsed.TotalSeconds -lt ($DurationSeconds * 0.35)) {
            $procCount++
            & $nativeHelperExe '--objDir' (Join-Path $WorkDir 'project\obj\Debug\net8.0') '--cacheDir' (Join-Path $WorkDir 'cache\restore') '--tag' ("phase1_{0:D5}" -f $procCount) '--repeat' '4' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Workload child exited with code $LASTEXITCODE" }
            $fileCount += 16
            Start-Sleep -Milliseconds 50
        }
    }
    else {
        while ($stopwatch.Elapsed.TotalSeconds -lt ($DurationSeconds * 0.35)) {
            $ext = $allExtensions[$fileCount % $allExtensions.Count]
            $subDir = $subDirs[$fileCount % $subDirs.Count]
            $filePath = Join-Path $WorkDir "$subDir\artifact_$($fileCount.ToString('D5'))$ext"

            New-WorkloadFile -Path $filePath -Index $fileCount
            if ($fileCount % 3 -eq 0) {
                Read-WorkloadFile -Path $filePath
            }
            $fileCount++

            # Every 20 files, burst inside obj/restore to create repeated folder+process pairs.
            if ($fileCount % 20 -eq 0) {
                $manifestDir = Join-Path $WorkDir 'project\obj\Debug\net8.0'
                for ($i = 0; $i -lt 10; $i++) {
                    $burstExt = @('.config', '.props', '.tmp')[$i % 3]
                    $burstPath = Join-Path $manifestDir "build_manifest_$($fileCount)_$i$burstExt"
                    New-WorkloadFile -Path $burstPath -Index ($fileCount + $i)
                    Read-WorkloadFile -Path $burstPath
                }
            }

            Start-Sleep -Milliseconds 10
        }
    }

    Write-Host "[workload] Phase 1 complete: $fileCount files created" -ForegroundColor DarkGray

    if ($ScanGeneratedFiles) {
        # Only the fresh project tree for this run, never the caller's folder.
        $project=Get-Item -LiteralPath (Join-Path $WorkDir 'project') -Force
        if ($project.Parent.FullName -ne $WorkDir -or
                ($project.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                ((Get-Item -LiteralPath $WorkDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected scan target.'
        }
        Start-MpScan -ScanType CustomScan -ScanPath $project.FullName -ErrorAction Stop | Out-Null
    }

    # Phase 2: Re-open and rewrite hot files in the same folders
    Write-Host "[workload] Phase 2: Re-open, append, and mirror hot files" -ForegroundColor Magenta

    $existingFiles = @(Get-ChildItem -LiteralPath $WorkDir -Recurse -File | Where-Object Extension -ne '.exe' | Select-Object -First 200)
    $modCount = 0

    if ($useNativeOnly) {
        while ($stopwatch.Elapsed.TotalSeconds -lt ($DurationSeconds * 0.65)) {
            $procCount++
            & $nativeHelperExe '--objDir' (Join-Path $WorkDir 'project\obj\Debug\net8.0') '--cacheDir' (Join-Path $WorkDir 'cache\restore') '--tag' ("phase2_{0:D5}" -f $procCount) '--repeat' '6' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Workload child exited with code $LASTEXITCODE" }
            $fileCount += 24
            $modCount += 6
            Start-Sleep -Milliseconds 40
        }
    }
    else {
        while ($stopwatch.Elapsed.TotalSeconds -lt ($DurationSeconds * 0.65)) {
            if ($existingFiles.Count -eq 0) { break }

            $target = $existingFiles[$modCount % $existingFiles.Count]

            Read-WorkloadFile -Path $target.FullName
            Add-Content -LiteralPath $target.FullName -Value "`n# Modified at $((Get-Date).ToString('HH:mm:ss.fff',[Globalization.CultureInfo]::InvariantCulture)) iteration $modCount"

            if ($modCount % 4 -eq 0) {
                $stagingPath = Join-Path $WorkDir "staging\copied_$($modCount.ToString('D5'))$($target.Extension)"
                Copy-Item -LiteralPath $target.FullName -Destination $stagingPath -Force
                Read-WorkloadFile -Path $stagingPath
                $fileCount++
            }

            if ($modCount % 6 -eq 0) {
                $rebuiltPath = Join-Path $WorkDir "project\obj\Debug\net8.0\rebuilt_$($modCount.ToString('D5'))$($target.Extension)"
                Copy-Item -LiteralPath $target.FullName -Destination $rebuiltPath -Force
                Add-Content -LiteralPath $rebuiltPath -Value "`n# Rebuilt at $((Get-Date).ToString('HH:mm:ss.fff',[Globalization.CultureInfo]::InvariantCulture))"
                Read-WorkloadFile -Path $rebuiltPath
                $fileCount++
            }

            $modCount++
            Start-Sleep -Milliseconds 10
        }
    }

    Write-Host "[workload] Phase 2 complete: $modCount modifications" -ForegroundColor DarkGray

    # Phase 3: Child processes write into the same hot folders repeatedly
    Write-Host "[workload] Phase 3: Child processes writing build/cache outputs" -ForegroundColor Magenta

    while ($stopwatch.Elapsed.TotalSeconds -lt ($DurationSeconds * 0.85)) {
        $childObjDir = Join-Path $WorkDir 'project\obj\Debug\net8.0'
        $childCacheDir = Join-Path $WorkDir 'cache\restore'
        $procCount++

        if ($nativeHelperExe) {
            & $nativeHelperExe '--objDir' $childObjDir '--cacheDir' $childCacheDir '--tag' ($procCount.ToString('D5')) '--repeat' '8' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Workload child exited with code $LASTEXITCODE" }
            $fileCount += 32
        }
        else {
            $miniScript = @"
    `$objDir = '$([Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($childObjDir))'
    `$cacheDir = '$([Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($childCacheDir))'
    1..6 | ForEach-Object {
        `$pdbPath = Join-Path `$objDir ('symbols_${procCount}_' + `$_ + '.pdb')
        `$jsonPath = Join-Path `$cacheDir ('restore_${procCount}_' + `$_ + '.json')
        Set-Content -LiteralPath `$pdbPath -Value ('pdb' * 1024)
        Add-Content -LiteralPath `$jsonPath -Value ('{""iteration"":' + `$_ + ',""kind"":""restore""}')
        Get-Content -LiteralPath `$pdbPath -TotalCount 1 | Out-Null
        Get-Content -LiteralPath `$jsonPath -TotalCount 1 | Out-Null
    }
"@
            $childShell=if ($env:OS -eq 'Windows_NT') {
                Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
            } else { Join-Path $PSHOME 'pwsh' }
            & $childShell -NoProfile -NonInteractive -Command $miniScript | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Workload child exited with code $LASTEXITCODE" }
            $fileCount += 12
        }

        Start-Sleep -Milliseconds 90
    }

    Write-Host "[workload] Phase 3 complete: $procCount processes spawned" -ForegroundColor DarkGray

    if (-not $useNativeOnly) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    # Phase 4: Rotate restore manifests and package archives
    Write-Host "[workload] Phase 4: Restore/package churn" -ForegroundColor Magenta

    while ($stopwatch.Elapsed.TotalSeconds -lt $DurationSeconds) {
        if ($nativeHelperExe) {
            & $nativeHelperExe '--objDir' (Join-Path $WorkDir 'project\obj\Debug\net8.0') '--cacheDir' (Join-Path $WorkDir 'cache\restore') '--tag' ("phase4_{0:D5}" -f $fileCount) '--repeat' '3' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Workload child exited with code $LASTEXITCODE" }
            $fileCount += 12
        }
        else {
            $restoreManifest = Join-Path $WorkDir "cache\restore\restore_$fileCount.json"
            New-WorkloadFile -Path $restoreManifest -Index $fileCount
            Read-WorkloadFile -Path $restoreManifest
            $fileCount++
        }

        if (-not $useNativeOnly -and $fileCount % 2 -eq 0) {
            $zipSource = Join-Path $WorkDir "project\obj\Debug\net8.0"
            $zipPath = Join-Path $WorkDir "cache\restore\package_$fileCount.nupkg"
            [IO.Compression.ZipFile]::CreateFromDirectory($zipSource, $zipPath, [IO.Compression.CompressionLevel]::Fastest, $false)
            Read-WorkloadFile -Path $zipPath
            $fileCount++
        }

        Start-Sleep -Milliseconds 25
    }

    $stopwatch.Stop()
    $endedMs=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()

    # Summary
    # Leave out the helper even when it was compiled but could not be used.
    $helperPath=Join-Path $WorkDir 'defender-workload-helper.exe'
    $generated=@(Get-ChildItem -LiteralPath $WorkDir -Recurse -File | Where-Object FullName -ne $helperPath)
    $totalFiles=$generated.Count
    if (-not $totalFiles) { throw 'Workload produced no data files.' }
    $totalBytes=[long]($generated | Measure-Object -Property Length -Sum).Sum
    $totalSize=[math]::Round($totalBytes/1MB,2)

    Write-Host "[workload] Complete:" -ForegroundColor Magenta
    Write-Host "[workload]   Files created/modified : $fileCount" -ForegroundColor DarkGray
    Write-Host "[workload]   Processes spawned      : $procCount" -ForegroundColor DarkGray
    Write-Host "[workload]   Total files on disk    : $totalFiles" -ForegroundColor DarkGray
    Write-Host "[workload]   Total size             : $totalSize MB" -ForegroundColor DarkGray
    Write-Host "[workload]   Elapsed                : $([math]::Round($stopwatch.Elapsed.TotalSeconds, 1))s" -ForegroundColor DarkGray
}
finally {
    if ($script:helperLock) { $script:helperLock.Dispose() }
    # Verify both the parent and the generated name before attempting cleanup.
    if ([IO.Path]::GetDirectoryName($WorkDir).TrimEnd('\') -ne $parent.TrimEnd('\') -or
        [IO.Path]::GetFileName($WorkDir) -ne $leaf) {
        throw 'Unexpected workload directory. Cleanup stopped.'
    }
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        if (-not (Test-Path -LiteralPath $WorkDir)) { break }
        $folder = Get-Item -LiteralPath $WorkDir -Force
        if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'The workload directory was replaced. Cleanup stopped.'
        }
        try {
            Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction Stop
            break
        }
        catch {
            if ($attempt -eq 5) { throw }
            Start-Sleep -Milliseconds (200 * $attempt)
        }
    }
    Write-Host "[workload] Cleanup complete" -ForegroundColor Magenta
}

if ($PassThru) {
    if (Test-Path -LiteralPath $WorkDir -ErrorAction Stop) { throw 'Workload cleanup could not be verified.' }
    [pscustomobject]@{
        Mode=$Mode; Leaf=$leaf; StartMs=$startedMs; EndMs=$endedMs
        Files=@($generated | ForEach-Object FullName); Bytes=$totalBytes
        CustomScan=[bool]$ScanGeneratedFiles
        Children=$procCount; NativeHelper=[bool]$nativeHelperExe; CleanupVerified=$true
    }
}
