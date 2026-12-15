# Extract MpSupportFiles.cab and inventory contents
# Runs elevated
[CmdletBinding()]
param(
    [string]$CabPath = "C:\ProgramData\Microsoft\Windows Defender\Support\MpSupportFiles.cab",
    [string]$LogPath
)

Set-StrictMode -Version Latest

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'analysis/CabFindings.ps1')
. (Join-Path $scriptDir 'analysis/Bundle.ps1')
. (Join-Path $scriptDir 'analysis/LocalOutput.ps1')
$ownedTemp = $null
$tempDir = Join-Path $env:TEMP "MpSupportFiles_Extract_$([guid]::NewGuid().ToString('N'))"
# The log previews CAB members, including exclusions. Keep it out of the checkout and OneDrive.
if (-not $LogPath) { $LogPath = Join-Path (Get-DefenderPrivateOutputRoot 'cab') 'cab_contents.log' }
$logBlocked = @($scriptDir,$env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer)
# The log is a file. An existing log from an earlier run is replaced.
$logPath = Resolve-LocalEvidencePath -Path $LogPath -OutputFile -Blocked $logBlocked
$logFolder = New-PrivateOutputDirectory -Path ([IO.Path]::GetDirectoryName($logPath)) -Repository $scriptDir
$logPath = Resolve-LocalEvidencePath -Path (Join-Path $logFolder ([IO.Path]::GetFileName($logPath))) -OutputFile -Blocked $logBlocked

# Start capturing output
$output = [System.Text.StringBuilder]::new()

function Log($msg) {
    [void]$output.AppendLine($msg)
    Write-Host $msg
}

try {
    Log "=== MpSupportFiles.cab Extraction Report ==="
    Log "Date: $(Get-Date)"
    Log "CAB Path: $cabPath"
    Log ""

    if (-not (Test-Path -LiteralPath $cabPath)) {
        Log "ERROR: CAB file not found at $cabPath"
        throw "CAB file not found at $cabPath"
    }

    Log "CAB file size: $([math]::Round((Get-Item -LiteralPath $cabPath).Length / 1MB, 2)) MB"
    Log ""

    # Step 1: Extract CAB to temp dir
    Log "--- Extracting to: $tempDir ---"
    $ownedTemp = New-Item -ItemType Directory -Path $tempDir -ErrorAction Stop
    # expand.exe exits 0 for an empty or non-cabinet file. Check the member table and output.
    $extraction = Invoke-DefenderCabExtraction $cabPath $tempDir
    Log "Extraction status: $($extraction.Status)"
    if ($extraction.Status -ne 'Extracted') {
        throw "CAB extraction failed ($($extraction.Status)): $($extraction.Error)"
    }
    Log "Extraction complete."
    Log ""

    # Step 2: Recursively list all files with sizes
    Log "=== FILE LISTING (all files, recursive) ==="
    Log ("{0,-80} {1,15}" -f "FILE", "SIZE (bytes)")
    Log ("-" * 96)

    # FileInfo.FullName is the long form, while TEMP can be an 8.3 short path.
    $root = $ownedTemp.FullName.TrimEnd('\', '/')
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File | Sort-Object FullName)
    $totalSize = 0
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($root.Length + 1)
        Log ("{0,-80} {1,15:N0}" -f $rel, $f.Length)
        $totalSize += $f.Length
    }
    Log ("-" * 96)
    Log "Total files: $($files.Count)    Total size: $([math]::Round($totalSize / 1MB, 2)) MB"
    Log ""

    # Step 3: For .txt and .log files, read first 20 lines
    $textFiles = $files | Where-Object { $_.Extension -match '^\.(txt|log)$' }
    if ($textFiles) {
        Log "=== PREVIEW OF .TXT AND .LOG FILES (first 20 lines each) ==="
        foreach ($tf in $textFiles) {
            $rel = $tf.FullName.Substring($root.Length + 1)
            Log ""
            Log "--- $rel ---"
            $lines = Get-Content -LiteralPath $tf.FullName -TotalCount 20 -ErrorAction SilentlyContinue
            if ($lines) {
                foreach ($line in $lines) { Log $line }
            } else {
                Log "(empty or unreadable)"
            }
        }
    } else {
        Log "No .txt or .log files found in CAB."
    }

    Log ""
    Log "=== END OF REPORT ==="

} catch {
    Log "ERROR: $_"
    throw
} finally {
    # Step 5: Clean up
    # Remove only the folder this run created, by its expanded name.
    if ($ownedTemp -and (Test-Path -LiteralPath $ownedTemp.FullName)) {
        Remove-Item -LiteralPath $ownedTemp.FullName -Recurse -Force -ErrorAction SilentlyContinue
        Log "Cleaned up temp directory."
    }

    # Step 4: Save output
    $output.ToString() | Out-File -LiteralPath $logPath -Encoding UTF8
    Write-Host "Log saved to: $logPath"
}
