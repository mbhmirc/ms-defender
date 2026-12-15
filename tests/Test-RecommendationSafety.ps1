#Requires -Version 5.1
# Exclusion guardrails: locations, processes, extensions and command quoting.
# Synthetic inputs only. No Defender commands are issued.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    $checks=[Collections.Generic.List[string]]::new()
    $failures=[Collections.Generic.List[string]]::new()
    function Check-Safety([bool]$Pass,[string]$Test) {
        if (-not $Pass) { $failures.Add($Test); Write-Host "[FAIL] $Test" -ForegroundColor Red }
        $checks.Add($Test)
    }
    function New-Reading([double]$Ms,[string]$File,[string]$Image) {
        [pscustomobject]@{Path=$File;ProcessPath=$Image;Duration=$Ms;ScanType='RealTimeScan';SkipReason='Not skipped'}
    }
    function Get-AllCommands($Result) {
        foreach ($s in @($Result.Suggestions)) {
            if ($s.Command) { [string]$s.Command }
            foreach ($f in @($s.Fallbacks)) { if ($f) { [string]$f -replace '^Tier \d+ - [^:]+: ','' } }
        }
    }
    function Test-SingleCommand([string]$Text) {
        $tokens=$null; $errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseInput($Text,[ref]$tokens,[ref]$errors)
        $commands=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true))
        return (-not $errors) -and $ast.EndBlock.Statements.Count -eq 1 -and $commands.Count -eq 1
    }
    function Get-ExtensionReview([string]$Extension,[string]$Folder,[string]$Image,[bool]$Contextual) {
        $rows=@(
            New-Reading 4000 "$Folder\a.$Extension" $Image
            New-Reading 3500 "$Folder\b.$Extension" $Image
        )
        $report=@{TopExtensions=@(@{Extension=$Extension;TotalDuration=7500;Count=2;Scans=$rows});TopScans=@();TopProcesses=@()}
        Get-DefenderRecommendationResult $report $empty $Contextual $false
    }
    $empty=@{Paths=@();Extensions=@();Processes=@()}
    $catalog=Get-DefenderRiskCatalog

    # Locations Microsoft lists as exclusions to avoid, whatever %TEMP% looks like.
    $unsafeFolders=@(
        'C:\Users\Build Agent\AppData\Local\Temp\pkgcache',
        'C:\Users\Someone Else\AppData\Local\Temp',
        'C:\Users\Someone Else\AppData\LocalLow\Temp\cache',
        'C:\Users\Someone Else\AppData\Roaming\Temp',
        'C:\Users\Someone Else',
        'C:\Users\Someone Else\Downloads\setup',
        'C:\Users\Someone Else\Desktop',
        'C:\Users\Public\Documents',
        'C:\Temp',
        'C:\Temp\build\obj',
        'C:\Program Files\Contoso',
        'C:\Program Files (x86)\Contoso\data',
        'C:\Program Files\Java\jdk-21\lib',
        'D:\$Recycle.Bin\S-1-5-21-1\cache'
    )
    foreach ($folder in $unsafeFolders) {
        Check-Safety (-not (Test-SafeSuggestedFolderPath $folder $catalog.DangerousPathPrefixes)) "user-writable or install folder rejected: $folder"
    }
    foreach ($folder in 'D:\Build\obj','C:\Users\dev\source\repos\app\obj','E:\Cache\nuget') {
        Check-Safety (Test-SafeSuggestedFolderPath $folder $catalog.DangerousPathPrefixes) "ordinary work folder still allowed: $folder"
    }

    # The guard must not depend on how %TEMP% happens to be spelled.
    $savedTemp=$env:TEMP; $savedTmp=$env:TMP
    try {
        $env:TEMP='C:\Users\BUILDA~1\AppData\Local\Temp'; $env:TMP=$env:TEMP
        $longTemp='C:\Users\Build Agent\AppData\Local\Temp'
        $builder='D:\Tools\builder.exe'
        $rows=@(New-Reading 7000 "$longTemp\pkgcache\obj\a.pdb" $builder)
        $viaTemp=Get-DefenderRecommendationResult @{TopScans=$rows;TopExtensions=@(@{Extension='pdb';TotalDuration=7000;Count=1;Scans=$rows})} $empty $true $false
        Check-Safety (@(Get-AllCommands $viaTemp | Where-Object { $_ -match '\\AppData\\Local\\Temp' }).Count -eq 0) 'long-form user Temp is never suggested while TEMP is an 8.3 path'
        $setup="$longTemp\7zS1234\setup.exe"
        $staged=Get-DefenderRecommendationResult @{TopProcesses=@(@{ProcessPath=$setup;TotalDuration=9000;Scans=@(New-Reading 9000 'D:\Data\x.dat' $setup)})} $empty $false $false
        Check-Safety ($staged.Suggestions.Count -eq 0) 'process staged in user Temp never becomes a process exclusion'
        $downloaded='C:\Users\dev\Downloads\tool\run.exe'
        $fetched=Get-DefenderRecommendationResult @{TopProcesses=@(@{ProcessPath=$downloaded;TotalDuration=9000;Scans=@(New-Reading 9000 'D:\Data\x.dat' $downloaded)})} $empty $false $false
        Check-Safety ($fetched.Suggestions.Count -eq 0) 'process run from Downloads never becomes a process exclusion'
    }
    finally { $env:TEMP=$savedTemp; $env:TMP=$savedTmp }

    # Processes that host arbitrary code: never a process exclusion or a folder-wide contextual exclusion.
    $hosts=@(
        'C:\Program Files\dotnet\dotnet.exe',
        'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\amd64\MSBuild.exe',
        'C:\Program Files\nodejs\node.exe',
        'C:\Python312\python.exe',
        'C:\Program Files\Java\jdk-21\bin\java.exe',
        'C:\Program Files\PowerShell\7\pwsh.exe',
        'C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE',
        'C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE',
        'C:\Program Files\Google\Chrome\Application\chrome.exe',
        'D:\Tools\PsExec.exe',
        'D:\Debuggers\windbg.exe'
    )
    foreach ($image in $hosts) {
        $rows=@(New-Reading 9000 'D:\Build\obj\a.pdb' $image)
        $probe=Get-DefenderRecommendationResult @{TopScans=$rows;TopProcesses=@(@{ProcessPath=$image;TotalDuration=9000;Scans=$rows})} $empty $true $false
        Check-Safety ($probe.Suggestions.Count -eq 0) "no process or folder-wide exclusion for $(Split-Path -Leaf $image)"
    }
    $control='C:\Program Files\Contoso\Backup\backup.exe'
    $ordinary=Get-DefenderRecommendationResult @{TopProcesses=@(@{ProcessPath=$control;TotalDuration=9000;Scans=@(New-Reading 9000 'D:\Data\x.dat' $control)})} $empty $false $false
    Check-Safety ($ordinary.Suggestions.Count -eq 1 -and $ordinary.Suggestions[0].Type -eq 'Process') 'an installed application can still be reviewed as a process fallback'
    Check-Safety ($ordinary.Suggestions[0].Advisory -match 'network protection' -and $ordinary.Suggestions[0].Advisory -match 'attack surface reduction') 'process advisory states that ASR and network protection stop for the process'
    $folderReview=Get-DefenderRecommendationResult @{TopScans=@(New-Reading 4000 'D:\Data\cache\a.cache' $control)} $empty $true $false
    Check-Safety ($folderReview.Suggestions.Count -eq 1 -and $folderReview.Suggestions[0].Scope -match 'subfolders') 'folder scope says it covers subfolders'

    # A build host may qualify a Tier 1 file pattern, but nothing broader.
    $dotnet='C:\Program Files\dotnet\dotnet.exe'
    $tier1=Get-ExtensionReview 'pdb' 'D:\Build\obj' $dotnet $true
    $all=@(Get-AllCommands $tier1)
    Check-Safety ($tier1.Suggestions.Count -eq 1 -and $tier1.Suggestions[0].TierOrder -eq 1 -and $tier1.Suggestions[0].Command -match [regex]::Escape("Process:""$dotnet""")) 'build host kept as the qualifier of a file pattern'
    Check-Safety (@($all | Where-Object { $_ -match 'ExclusionProcess|PathType:folder' }).Count -eq 0) 'build host never gets a process or folder fallback'

    # A dangerous or system dominant process never escalates to an all-process pattern.
    foreach ($image in 'C:\Windows\System32\cmd.exe','C:\Program Files\Google\Chrome\Application\chrome.exe') {
        foreach ($contextual in $true,$false) {
            $escalated=Get-ExtensionReview 'cache' 'D:\Data\cache' $image $contextual
            Check-Safety ($escalated.Suggestions.Count -eq 0) "no all-process pattern when $(Split-Path -Leaf $image) dominates (contextual=$contextual)"
        }
    }

    # Extensions Microsoft lists as exclusions to avoid.
    foreach ($ext in '7z','bin','cab','gz','tar','tmp','zip','rar','jar','java','fla','gif','jpg','jpeg','png','job','url','ko','iso','img','vhd','vhdx','one','docm','xlsm','pptm') {
        Check-Safety ((Get-ExtensionRisk $ext $catalog) -eq 'BLOCKED') "extension .$ext blocked"
    }
    foreach ($ext in 'nupkg','crate') {
        Check-Safety ((Get-ExtensionRisk $ext $catalog) -ne 'SAFE') "package archive .$ext not rated safe"
    }
    Check-Safety ((Get-ExtensionReview 'java' 'D:\Build\src' 'D:\Tools\builder.exe' $true).Suggestions.Count -eq 0) 'no .java pattern suggestion'

    # Commands must stay one command when pasted, whatever the path contains.
    $quote=[char]0x2019
    $hostile="D:\Build\x$quote;Write-Host pwned;$quote\tool.exe"
    Check-Safety (Test-SingleCommand (Format-ExclusionProcessCommand $hostile)) 'typographic quote cannot end the process argument'
    $pathCommand=try { Format-ExclusionPathCommand "D:\Data$quote;Write-Host pwned;$quote\*.dat" } catch { '' }
    Check-Safety ($pathCommand -and (Test-SingleCommand $pathCommand)) 'typographic quote cannot end the path argument'
    foreach ($bad in "D:\Build\x$quote\obj","D:\Build\a;b\obj",'D:\Build\a`b\obj') {
        Check-Safety (-not (Test-SafeSuggestedFolderPath $bad $catalog.DangerousPathPrefixes)) "folder with quote or separator rejected: $bad"
        Check-Safety (-not (Test-SafeSuggestedProcessPath "$bad\tool.exe" $catalog.SystemProcessPathPrefixes)) "process with quote or separator rejected: $bad"
    }
    $planted=Get-ExtensionReview 'pdb' 'D:\Build\obj' $hostile $true
    Check-Safety (@(Get-AllCommands $planted | Where-Object { -not (Test-SingleCommand $_) }).Count -eq 0) 'engine output parses as single commands for a hostile process path'
    $apostrophe=Get-ExtensionReview 'pdb' "D:\Bob's Build\obj" 'D:\Tools\builder.exe' $true
    $texts=@(Get-AllCommands $apostrophe)
    Check-Safety ($texts.Count -gt 0 -and @($texts | Where-Object { -not (Test-SingleCommand $_) }).Count -eq 0) 'ordinary apostrophes still produce valid single commands'

    if ($failures.Count) { throw "Recommendation safety failed $($failures.Count) of $($checks.Count) checks: $($failures -join '; ')" }
    Write-Host "[PASS] $($checks.Count) recommendation safety checks."
}
