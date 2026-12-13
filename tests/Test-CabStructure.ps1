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
        if ($name -in 'MPRegistry.txt','MPOperationalEvents.txt','MPLog.log','WindowsProxyInfo.txt','WdatpInfo.txt') {
            $groups=[ordered]@{
                RegHeader='(?m)^\s*\[?(?:HKLM:?|HKEY_LOCAL_MACHINE)\\SOFTWARE\\'
                LocalStore='(?i)\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\'
                PolicyStore='(?i)\\Software\\Policies\\Microsoft\\Windows Defender\\Exclusions\\'
                QueryFormat='\bREG_DWORD\b'; RegExport='(?i)=dword:'
                Provider='(?i)Provider[ :\\]'; GPO='(?i)\bGPO\b'; MdmPath='(?i)\\PolicyManager\\current\\device\\defender'
                ExcludedPaths='(?i)ExcludedPaths'; DirectPath='(?i)ExclusionPath'; PathMention='(?i)PathExclusion:'
                Event5007='(?i)\b5007\b'; NewValue='(?i)New Value:'; OldValue='(?i)Old Value:'
                EventCode='(?i)Event ID:'; ProductVersion='(?i)productversion'; Sensor='(?i)Sense'; Onboard='(?i)onboardingstate'
                ProcessImage='(?i)ProcessImageName'; Process='(?i)ProcessName'; Path='(?i)ProcessPath'
                Source='(?i)\bsource\b'; Proxy='(?i)proxy'; PAC='(?i)AutoConfigURL'; TLS='(?i)\bTLS\b'
            }
            $stats=@(foreach ($k in $groups.Keys) { $n=[regex]::Matches($raw,$groups[$k]).Count; if ($n) { "$k=$n" } })
            Write-Host "Indicators $name $($stats -join ', ')"
        }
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
                $items=@($obj.settings)
                $shape=@($items | Select-Object -First 1 | ForEach-Object { $_.PSObject.Properties.Name } | Where-Object { $_ -match '^[A-Za-z_]{1,60}$' })
                Write-Host "Setting count=$($items.Count) fields=$($shape -join ', ')"
                foreach ($k in 'configuredBy','org') {
                    $labels=@($items | ForEach-Object { $_.$k } | Where-Object { [string]$_ -match '^[a-zA-Z _-]{1,30}$' } | Group-Object | ForEach-Object { $_.Name+'='+$_.Count })
                    Write-Host "Setting metadata $k $($labels -join ', ')"
                }
                $lists=@($items | Where-Object { $_.key -eq 'Exclusions' -or $_.mdmName -match '^Excluded' })
                foreach ($item in $lists) {
                    if ($item.settingName -notmatch '^[a-zA-Z_]{1,64}$') {continue}
                    $types=@(foreach ($v in $item.val) {
                        if ($v -is [pscustomobject]) {
                            @($v.PSObject.Properties.Name | Where-Object { $_ -match '^(key|value|name|data|val|type|source|origin|org|configuredBy|settingName|path|tr)$' }) -join '+'
                        } elseif ($v -is [string]) { 'text' } else { 'other' }
                    })
                    $summary=@($types | Group-Object | ForEach-Object { $_.Name+'='+$_.Count })
                    Write-Host "List $($item.settingName) $($summary -join ', ')"
                }
                $tracked=@($items | Where-Object { $_.tr -is [array] -and $_.tr.Count })
                $trace=$tracked | Select-Object -First 1
                if ($trace) {
                    $fields=@($trace.tr[0].PSObject.Properties.Name | Where-Object { $_ -match '^[A-Za-z_]{1,48}$' })
                    Write-Host "Trace fields $($tracked.Count) $($fields -join ', ')"
                }
                foreach ($k in $shape) {
                    $matchesKey=@($items | Where-Object { $_.$k -is [string] -and $_.$k -match '(?i)exclusion|excluded|adminmerge|networkprotection|controlledfolder|^mapsreporting|realtime|^PUAProtection|signatureupdate' })
                    if ($matchesKey.Count) {
                        $keys=@($matchesKey | ForEach-Object { $_.$k } | Where-Object { $_ -match '^[a-zA-Z_]{1,64}$' } | Sort-Object -Unique)
                        Write-Host "Relevant settings $k $($keys -join ', ')"
                        foreach ($m in ($matchesKey | Select-Object -First 10)) {
                            $structure=@(foreach ($p in $m.PSObject.Properties) {
                                if ($p.Name -notin $shape) { continue }
                                $kind=if ($null -eq $p.Value) { 'null' } else { $p.Value.GetType().Name }
                                if ($p.Name -match '^(origin|source|type|provider|policytype|configtype|configurationSource)$' -and [string]$p.Value -match '^([a-zA-Z _-]{1,30}|\d{1,2})$') { $kind+=' ('+$p.Value+')' }
                                if ($p.Value -is [array] -and $p.Value.Count -and $p.Value[0] -is [pscustomobject]) {
                                    $names=@($p.Value[0].PSObject.Properties.Name | Where-Object { $_ -match '^[A-Za-z_]{1,32}$' })
                                    $kind+=' ('+($names -join ', ')+')'
                                }
                                $p.Name+'='+$kind
                            })
                            if ($m.$k -match '^[a-zA-Z_]{1,64}$') { Write-Host "Field $($m.$k) $($structure -join ', ')" }
                        }
                    }
                    if ($k -match '^(source|origin|provider|configurationSource|policytype)$') {
                        $labels=@($items | ForEach-Object { $_.$k } | Where-Object { [string]$_ -match '^([a-zA-Z _-]{1,30}|\d{1,2})$' } | Sort-Object -Unique)
                        Write-Host "Origin labels $k $($labels -join ', ')"
                    }
                }
            } catch { Write-Host 'Config format unsupported' }
        }
    }
    if (-not $checked) { throw 'Member validation failed for this cabinet format.' }
} finally { Remove-Item -LiteralPath $owned.FullName -Recurse -Force }
