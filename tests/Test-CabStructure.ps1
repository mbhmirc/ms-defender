# Locally inspect a fresh support package on a disposable Windows machine.
# No ETW recording, policy mutation or raw support data in the test log.
[CmdletBinding()]
param([string]$OutputRoot=$env:TEMP)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'analysis/Bundle.ps1')
$dir=Join-Path $OutputRoot ('cab-schema-'+[guid]::NewGuid().ToString('N'))
$started=(Get-Date).AddSeconds(-1)
$cmd=Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
& $cmd -GetFiles *> $null
if ($LASTEXITCODE) { throw 'Support package collection failed.' }
$cab=Get-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support\MpSupportFiles.cab')
if ($cab.LastWriteTime -lt $started) { throw 'No fresh cabinet.' }
$owned=New-Item -ItemType Directory -Path $dir
try {
    $out=Join-Path $dir 'expanded'
    $checked=$true
    try { Expand-DefenderCab $cab.FullName $out 512MB 64MB }
    catch {
        # Only for a locally generated cabinet, compare with stock Windows expansion.
        Write-Host "Member validation failed at line $($_.InvocationInfo.ScriptLineNumber)."
        $checked=$false
        $out=Join-Path $dir 'native'
        [void][IO.Directory]::CreateDirectory($out)
        & (Join-Path ([Environment]::SystemDirectory) expand.exe) $cab.FullName '-F:*' $out *> $null
        if ($LASTEXITCODE) { throw 'Could not expand generated cabinet.' }
    }
    $files=@(Get-ChildItem -LiteralPath $out -Recurse -File)
    Write-Host "Fresh cabinet files=$($files.Count) validated=$checked"
    $kinds=@($files | Where-Object { $_.BaseName -match '^[A-Za-z_]{3,48}(?:[-_]\d.*)?$' -and $_.Extension -in '.json','.txt','.log','.csv','.xml','.evtx' } |
        ForEach-Object { ($_.BaseName -replace '[-_]\d.*$','')+$_.Extension } | Sort-Object -Unique)
    Write-Host ('Diagnostic file types '+($kinds -join ', '))
    $patterns=[ordered]@{
        Exclusion='(?i)exclusion|excludedpath|excludedprocess|excludedextension'
        PolicyManager='(?i)PolicyManager'
        LocalMerge='(?i)DisableLocalAdminMerge'
        Effective='(?i)EffectiveConfig'
        Source='(?i)PolicySource|ExclusionSource|ConfigSource|SourceType|PolicyOrigin'
        GroupPolicy='(?i)Group Policy|GroupPolicy|\\Policies\\Microsoft\\Windows Defender\\Exclusions'
        MDM='(?i)\bMDM\b|Intune'
        EstimatedImpact='(?i)estimated\s*impact'
        ASR='(?i)AttackSurfaceReduction'
        Proxy='(?i)ProxyServer|ProxyPacUrl'
    }
    foreach ($name in $kinds) {
        $file=$files | Where-Object { ($_.BaseName -replace '[-_]\d.*$','')+$_.Extension -eq $name } | Select-Object -First 1
        if ($file.Extension -notin '.json','.txt','.log','.csv','.xml' -or $file.Length -gt 32MB) {continue}
        $raw=([IO.File]::ReadAllText($file.FullName)).Replace("`0",'')
        $fields=@(foreach ($key in $patterns.Keys) { if ($raw -match $patterns[$key]) { $key } })
        if ($fields) { Write-Host "Signals $name $($fields -join ', ')" }
        if ($name -eq 'MPSupportEffectiveConfig.json') {
            try {
                $obj=ConvertFrom-Json -InputObject $raw
                $props=@($obj.PSObject.Properties | Where-Object { $_.Name -match '^[A-Za-z_]{2,72}$' })
                $schema=@(foreach ($p in $props) {
                    if ($p.Name -notmatch 'exclu|merge|source|config|policy|settings|origin|scan|protec|cloud|update|signature|reporting|hash|cpu|network|attack') { continue }
                    $type=if ($null -eq $p.Value) { 'null' } else { $p.Value.GetType().Name }
                    $p.Name+'='+$type
                })
                Write-Host ('Config structure '+($schema -join ', '))
            } catch { Write-Host 'Config format unsupported' }
        }
    }
    if (-not $checked) { throw 'Member validation failed for this cabinet format.' }
} finally { Remove-Item -LiteralPath $owned.FullName -Recurse -Force }
