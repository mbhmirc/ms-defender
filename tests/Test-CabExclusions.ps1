#Requires -Version 5.1
# Synthetic MPRegistry layouts and cabinets only. No live Defender, registry or support-file collection.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Cab([bool]$Pass,[string]$Name) {
    if (-not $Pass) { throw "CAB exclusion check failed for $Name" }
    $checks.Add($Name)
}
function Invoke-Internal([scriptblock]$Script) { & $module $Script @args }
function Read-Exclusions([string[]]$Lines) {
    Invoke-Internal { param($text) Get-DefenderCabExclusions $text } ($Lines -join [Environment]::NewLine)
}
function Get-SectionStatus($Entries) { Invoke-Internal { param($e) Get-DefenderCabSectionStatus $e } $Entries }
function Test-Listed($Entries,[string]$Type,[string]$Value) {
    Invoke-Internal { param($e,$t,$v) Test-DefenderCabExclusion $e $t $v } $Entries $Type $Value
}
$fixture=Join-Path $PSScriptRoot 'fixtures/cab-registry/MPRegistry.txt'
$bracket=[IO.File]::ReadAllLines($fixture)
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('cab-exclusions-'+[guid]::NewGuid().ToString('N')))).FullName
try {
    # Both existing absolute layouts keep working.
    $legacy=Read-Exclusions @(
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'
        '    D:\Build outputs    REG_DWORD    0x0'
        '[HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes]'
        '"D:\\Tools\\Tool.exe"=dword:00000000'
    )
    Check-Cab ($legacy.Paths -ceq 'D:\Build outputs' -and $legacy.Processes -ceq 'D:\Tools\Tool.exe') 'reg query and .reg layouts'
    Check-Cab ((@($legacy.Evidence.Source) -join ',') -ceq 'Local registry,Policy registry') 'absolute stores'

    # Bracketed location blocks with relative keys.
    $parsed=Read-Exclusions $bracket
    Check-Cab ((@($parsed.Paths) -join '|') -ceq 'D:\Build|D:\Policy Cache') 'bracketed paths with spaces'
    Check-Cab ((@($parsed.Processes) -join '|') -ceq 'D:\Tools\builder.exe' -and (@($parsed.Extensions) -join '|') -ceq 'pdb') 'bracketed processes and normalised extensions'
    Check-Cab ($parsed.Sections.Paths.Stores -ceq 'Effective policy + Local registry + Policy registry') 'location mapped to store'
    $stores=@($parsed.Evidence | Where-Object { $_.Type -eq 'Paths' } | ForEach-Object { "$($_.Value)@$($_.Source)@$($_.Line)" })
    Check-Cab (($stores -join ',') -ceq 'D:\Build@Effective policy@8,D:\Policy Cache@Effective policy@9,D:\Policy Cache@Policy registry@18,D:\Build@Local registry@26') 'every occurrence keeps its store and line'
    $status=Get-SectionStatus $parsed
    Check-Cab ((@($status.Keys) -join ',') -ceq 'Paths,Processes,Extensions,IpAddresses' -and
        (@($status.Values) -join ',') -ceq 'Reported,Reported,Reported,Empty') 'reported and empty sections'
    Check-Cab (@($parsed.Evidence | Where-Object { $_.Value -match 'Setup|ScanAvg|DisableAuto' }).Count -eq 0) 'other keys and setup hives are not exclusions'

    # A UTF-16 export, as Defender writes it, reads the same way.
    $wide=Join-Path $dir 'MPRegistry.txt'
    [IO.File]::WriteAllLines($wide,$bracket,[Text.Encoding]::Unicode)
    $fromFile=Invoke-Internal { param($p) Get-DefenderCabExclusions (Read-NormalizedTextFile $p) } $wide
    Check-Cab ((@($fromFile.Paths) -join '|') -ceq 'D:\Build|D:\Policy Cache') 'UTF-16 export'

    # Unrecognised lines mark only their own section Partial.
    $partial=Read-Exclusions @(
        $bracket[1]
        '[Exclusions\Paths]'
        '    D:\Build [REG_DWORD] : 0 (0x0)'
        '    D:\Text [REG_SZ] : value'
        '[Exclusions\Processes]'
        '    garbled entry without a type'
        '    [Exclusions\IpAddresses]'
        '    192.0.2.1 [REG_DWORD] : 0'
        '[Exclusions\Extensions]'
        '    txt [REG_DWORD] : 0'
        '    log [REG_DWORD] : 1 (0x1)'
        '    (default) [REG_DWORD] : 0'
    )
    $damaged=Read-Exclusions @($bracket[1],'[Exclusions\Paths]','    D:\Build [REG_DWORD] : 0','    [Scan]','    D:\Lost [REG_DWORD] : 0')
    Check-Cab ((Get-SectionStatus $damaged).Paths -ceq 'Partial' -and (@($damaged.Paths) -join '|') -ceq 'D:\Build') 'indented key inside a list'
    $status=Get-SectionStatus $partial
    Check-Cab ($status.Paths -ceq 'Partial' -and $status.Processes -ceq 'Partial' -and $status.Extensions -ceq 'Partial' -and $status.IpAddresses -ceq 'Partial') 'partial sections are explicit'
    Check-Cab ($partial.Paths -ceq 'D:\Build' -and $partial.Processes.Count -eq 0 -and $partial.Extensions -ceq 'txt' -and $partial.IpAddresses.Count -eq 0) 'recognised values kept, others never guessed'
    $legacyPartial=Read-Exclusions @('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths','    garbled')
    Check-Cab ((Get-SectionStatus $legacyPartial).Paths -ceq 'Partial') 'legacy partial'

    # Non-zero or inconsistent data is seen but not read, so the list is never Empty.
    $legacyPaths='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'
    foreach ($odd in @(
        @($bracket[1],'[Exclusions\Paths]','    D:\A [REG_DWORD] : 0 (0x1)'),
        @($bracket[1],'[Exclusions\Paths]','    D:\A [REG_DWORD] : 1 (0x1)'),
        @($bracket[1],'[Exclusions\Paths]','    D:\A [REG_DWORD] : 0x1'),
        @($legacyPaths,'    D:\A    REG_DWORD    0x1'),
        @('[HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths]','"D:\\A"=dword:00000001'))) {
        $x=Read-Exclusions $odd
        Check-Cab ((Get-SectionStatus $x).Paths -ceq 'Partial' -and $x.Paths.Count -eq 0) "non-zero data is partial: $($odd[-1].Trim())"
    }
    # Group Policy writes exclusions as REG_SZ "0". Other string data stays unread.
    $gpo=Read-Exclusions @($bracket[15],'[Exclusions\Paths]','    D:\Gpo [REG_SZ] : 0',$legacyPaths,'    D:\Query    REG_SZ    0',
        '[HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes]','"D:\\Gpo.exe"="0"')
    Check-Cab ((@($gpo.Paths) -join '|') -ceq 'D:\Gpo|D:\Query' -and $gpo.Processes -ceq 'D:\Gpo.exe' -and
        (@($gpo.Evidence.Source) -join ',') -ceq 'Policy registry,Local registry,Policy registry' -and (Get-SectionStatus $gpo).Paths -ceq 'Reported') 'REG_SZ zero in every layout'
    $text=Read-Exclusions @($bracket[15],'[Exclusions\Paths]','    D:\Gpo [REG_SZ] : 1',$legacyPaths.Replace('Paths','Processes'),'    D:\A.exe    REG_SZ    yes')
    Check-Cab ((Get-SectionStatus $text).Paths -ceq 'Partial' -and (Get-SectionStatus $text).Processes -ceq 'Partial' -and $text.Evidence.Count -eq 0) 'other REG_SZ data is partial'

    # Missing, unknown and reset contexts.
    $none=Read-Exclusions @($bracket[1],'[Scan]','    D:\Build [REG_DWORD] : 0')
    Check-Cab ((@((Get-SectionStatus $none).Values) -join ',') -ceq 'NotFound,NotFound,NotFound,NotFound' -and $none.Paths.Count -eq 0) 'no exclusion section'
    $unknown=Read-Exclusions @('Current configuration options for location "unlisted"','[Exclusions\Paths]','    D:\Unknown [REG_DWORD] : 0')
    Check-Cab ((Get-SectionStatus $unknown).Paths -ceq 'Partial' -and $unknown.Paths.Count -eq 0) 'unknown location never reported'
    $orphan=Read-Exclusions @('[Exclusions\Paths]','    D:\Orphan [REG_DWORD] : 0')
    Check-Cab ((Get-SectionStatus $orphan).Paths -ceq 'Partial' -and $orphan.Paths.Count -eq 0) 'relative key without location'
    $reset=Read-Exclusions @($bracket[1],'[Exclusions\Paths]','    D:\Build [REG_DWORD] : 0','Current configuration options for location "preferences"','    D:\Carried [REG_DWORD] : 0')
    Check-Cab ((@($reset.Paths) -join '|') -ceq 'D:\Build' -and (Get-SectionStatus $reset).Paths -ceq 'Reported') 'a new location ends the previous key'
    $trailing=Read-Exclusions @(($bracket[1]+'  '),'[Exclusions\Paths]  ','    D:\Build [REG_DWORD] : 0  ')
    Check-Cab ((@($trailing.Paths) -join '|') -ceq 'D:\Build' -and (Get-SectionStatus $trailing).Paths -ceq 'Reported') 'trailing spaces are not indentation'

    # Validation Method 3 uses the same parser as discovery.
    Check-Cab (Test-Listed $parsed 'Paths' 'd:\build') 'exact match ignores case'
    Check-Cab (-not (Test-Listed $parsed 'Paths' 'D:\Bui') -and -not (Test-Listed $parsed 'Paths' 'D:\Tools')) 'no substring match'
    $mention=Read-Exclusions @($bracket[1],'[Scan]','    D:\Temp\DefenderPerfTest_1 [REG_DWORD] : 0','; D:\Temp\DefenderPerfTest_1')
    Check-Cab (-not (Test-Listed $mention 'Paths' 'D:\Temp\DefenderPerfTest_1')) 'text outside an exclusion key is not a match'
    Check-Cab ((Test-Listed $legacy 'Processes' 'd:\tools\tool.exe') -and (Test-Listed $parsed 'Extensions' '.PDB')) 'every type and layout'
    Check-Cab (-not (Test-Listed $null 'Paths' 'D:\Build') -and -not (Test-Listed $parsed 'Paths' '')) 'missing input'

    # Get-MpPreference placeholders mean hidden, never an exclusion.
    $hidden=Invoke-Internal { Get-DefenderVisibleExclusionList @('N/A: Must be and administrator to view exclusions') }
    Check-Cab ($hidden.Hidden -and $hidden.Values.Count -eq 0) 'placeholder is hidden'
    $mixed=Invoke-Internal { Get-DefenderVisibleExclusionList @('  n/a: other wording','D:\Real','',$null) }
    Check-Cab ($mixed.Hidden -and (@($mixed.Values) -join '|') -ceq 'D:\Real') 'case-insensitive placeholder'
    $plain=Invoke-Internal { Get-DefenderVisibleExclusionList @('D:\N/A:folder') }
    Check-Cab (-not $plain.Hidden -and $plain.Values.Count -eq 1) 'only a leading placeholder'
    $empty=Invoke-Internal { Get-DefenderVisibleExclusionList $null }
    Check-Cab (-not $empty.Hidden -and $empty.Values.Count -eq 0) 'absent list'
    $prefs=@{ExclusionPath=@('N/A: Must be an administrator to view exclusions');ExclusionIpAddress=@('N/A: Must be an administrator to view exclusions');ExclusionProcess=@('D:\Tool.exe')}
    $view=Invoke-Internal { param($p) Get-DefenderExclusionDiscovery 'Get-MpPreference' $null $p $null } $prefs
    Check-Cab ($null -eq $view.Paths -and $null -eq $view.ListSources.Paths -and $null -eq $view.IpAddresses -and $view.Processes -ceq 'D:\Tool.exe') 'saved discovery omits hidden lists'

    # Registry disable hints read both layouts.
    $intelDir=[IO.Directory]::CreateDirectory((Join-Path $dir 'intel')).FullName
    [IO.File]::Copy($fixture,(Join-Path $intelDir 'MPRegistry.txt'))
    $intel=Get-MsDefenderCabIntelligence -ExtractedDirectory $intelDir
    Check-Cab ($intel.RegistryPolicyHints.DisableBehaviorMonitoring -ceq '0x1' -and $intel.RegistryPolicyHints.PUAProtection -ceq '0x1' -and
        $intel.RegistryPolicyHints.DisableRealtimeMonitoring -ceq '0x0') 'bracketed registry hints'
    Check-Cab (@($intel.Findings | Where-Object FindingId -eq 'MPRegistry.DisableFlag').Count -eq 1) 'bracketed disable flag'
    $saved=Import-MsDefenderSupportBundle -Path $intelDir -OutputPath (Join-Path $dir 'report')
    $report=Invoke-Internal { param($t) ConvertFrom-DefenderReportJson $t 'cab exclusions' } ([IO.File]::ReadAllText($saved.JsonReport))
    $evidence=$report.CABIntelligence.ExclusionEvidence
    $build=@($evidence | Where-Object Value -eq 'D:\Build')
    $policy=@($evidence | Where-Object Value -eq 'D:\Policy Cache')
    Check-Cab ($build.Count -eq 1 -and $build[0].RegistryStores -ceq 'Local registry' -and $policy.Count -eq 1 -and $policy[0].RegistryStores -ceq 'Policy registry') 'only registry stores enter the exclusion trail'

    # Cabinet extraction is validated, not trusted by exit code.
    $emptyCab=Join-Path $dir 'empty.cab'
    [IO.File]::WriteAllBytes($emptyCab,[byte[]]@())
    $textCab=Join-Path $dir 'text.cab'
    [IO.File]::WriteAllText($textCab,'This is not a cabinet file, but expand.exe would copy it.')
    $shortCab=Join-Path $dir 'short.cab'
    [IO.File]::WriteAllBytes($shortCab,[byte[]](0x4D,0x53,0x43,0x46)+[byte[]]::new(40))
    foreach ($bad in $emptyCab,$textCab,$shortCab) {
        $out=Join-Path $dir ('out-'+[IO.Path]::GetFileNameWithoutExtension($bad))
        $x=Invoke-Internal { param($p,$d) Read-DefenderCabRegistry $p $d } $bad $out
        Check-Cab ($x.Status -ceq 'InvalidCabinet' -and $x.Error -and $null -eq $x.Exclusions) "reject $([IO.Path]::GetFileName($bad))"
        Check-Cab (-not (Test-Path -LiteralPath $out) -or @(Get-ChildItem -LiteralPath $out -Recurse -File).Count -eq 0) "nothing staged from $([IO.Path]::GetFileName($bad))"
    }
    if ($env:OS -eq 'Windows_NT') {
        $makecab=Join-Path ([Environment]::SystemDirectory) 'makecab.exe'
        $goodCab=Join-Path $dir 'MpSupportFiles.cab'
        & $makecab $fixture $goodCab *> $null
        if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $goodCab)) { throw 'makecab could not build the synthetic cabinet.' }
        $x=Invoke-Internal { param($p,$d) Read-DefenderCabRegistry $p $d } $goodCab (Join-Path $dir 'out-good')
        Check-Cab ($x.Status -ceq 'Parsed' -and (@($x.Exclusions.Paths) -join '|') -ceq 'D:\Build|D:\Policy Cache' -and $x.SectionStatus.IpAddresses -ceq 'Empty') 'parsed cabinet'
        $otherCab=Join-Path $dir 'other.cab'
        & $makecab (Join-Path $PSScriptRoot 'fixtures/cab-basic/MPStateInfo.txt') $otherCab *> $null
        $x=Invoke-Internal { param($p,$d) Read-DefenderCabRegistry $p $d } $otherCab (Join-Path $dir 'out-other')
        Check-Cab ($x.Status -ceq 'MissingMember' -and $null -eq $x.Exclusions) 'cabinet without MPRegistry.txt'
        $blocked=Join-Path $dir 'occupied'
        [IO.File]::WriteAllText($blocked,'a file where the output folder should be')
        $x=Invoke-Internal { param($p,$d) Read-DefenderCabRegistry $p $d } $goodCab $blocked
        Check-Cab ($x.Status -ceq 'ExtractFailed' -and $x.Error) 'extraction failure is distinct'

        # TEMP is often an 8.3 short path while FileInfo.FullName is the long form.
        # Where 8.3 names are disabled the short form equals the long one.
        $fso=New-Object -ComObject Scripting.FileSystemObject
        $short=$fso.GetFolder($dir).ShortPath
        $x=Invoke-Internal { param($p,$d) Read-DefenderCabRegistry $p $d } $goodCab (Join-Path $short 'out-short')
        Check-Cab ($x.Status -ceq 'Parsed' -and (@($x.Exclusions.Paths) -join '|') -ceq 'D:\Build|D:\Policy Cache') 'short destination path'
        $tempRoot=[IO.Directory]::CreateDirectory((Join-Path $dir 'temp')).FullName
        # The extraction log previews CAB members, so it must stay outside the checkout.
        $inside=Join-Path (Split-Path -Parent $PSScriptRoot) ('cab-refused-'+[guid]::NewGuid().ToString('N')+'.log')
        $refused=$false
        try { & (Join-Path $PSScriptRoot '../extract_cab.ps1') -CabPath $goodCab -LogPath $inside *> $null }
        catch { $refused=$_.Exception.Message -match 'blocked directories' }
        Check-Cab ($refused -and -not (Test-Path -LiteralPath $inside)) 'extract_cab refuses a log inside the checkout'
        $logParent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName
        $logLeaf='cab-log-'+[guid]::NewGuid().ToString('N')
        $extractLog=Join-Path (Join-Path $logParent $logLeaf) 'extract.log'
        $savedTemp=$env:TEMP
        try {
            $env:TEMP=$fso.GetFolder($tempRoot).ShortPath
            & (Join-Path $PSScriptRoot '../extract_cab.ps1') -CabPath $goodCab -LogPath $extractLog *> $null
            Check-Cab (@(Get-ChildItem -LiteralPath $tempRoot -Force).Count -eq 0) 'extract_cab removes a short-path temp folder'
            Check-Cab ((Get-Acl -LiteralPath (Split-Path -Parent $extractLog)).AreAccessRulesProtected) 'extract_cab creates a private log folder'
            $logLines=[IO.File]::ReadAllLines($extractLog)
            Check-Cab (@($logLines -match '^MPRegistry\.txt\s+\S+$').Count -eq 1 -and @($logLines -ceq '--- MPRegistry.txt ---').Count -eq 1) 'extract_cab member names'
            # A second run with the same log, such as the default path, replaces it.
            [IO.File]::WriteAllText($extractLog,'previous run')
            & (Join-Path $PSScriptRoot '../extract_cab.ps1') -CabPath $goodCab -LogPath $extractLog *> $null
            $logLines=[IO.File]::ReadAllLines($extractLog)
            Check-Cab (@($logLines -ceq 'previous run').Count -eq 0 -and @($logLines -ceq '--- MPRegistry.txt ---').Count -eq 1) 'extract_cab replaces an existing log'
        }
        finally {
            $env:TEMP=$savedTemp
            $made=Get-Item -LiteralPath (Join-Path $logParent $logLeaf) -Force -ErrorAction SilentlyContinue
            if ($made -and $made.Name -eq $logLeaf -and -not ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                Remove-Item -LiteralPath $made.FullName -Recurse -Force
            }
        }
    }
    Write-Host "[PASS] $($checks.Count) CAB exclusion layout, matcher, placeholder and extraction checks."
}
finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
