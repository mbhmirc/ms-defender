#Requires -Version 5.1
# Self-elevation helpers without UAC: argument quoting, exit codes and cancellation.
# Every child process here is started non-elevated; nothing raises a UAC prompt.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'ElevationHelpers.ps1')
$script:checks=0
function Check-Elevation([bool]$Pass,[string]$Label) {
    if (-not $Pass) { throw "Elevation check failed: $Label" }
    $script:checks++
}

# Quoting follows the CommandLineToArgvW rules.
$cases=@(
    @('plain','plain'),
    @('D:\Reports\','D:\Reports\'),
    @('D:\My Reports\','"D:\My Reports\\"'),
    @('D:\My Reports\\','"D:\My Reports\\\\"'),
    @('say "hi"','"say \"hi\""'),
    @('a\"b','"a\\\"b"'),
    @('\\server\my share\','"\\server\my share\\"'),
    @('','""'),
    @(('a'+"`t"+'b'),('"a'+"`t"+'b"'))
)
foreach ($case in $cases) {
    $actual=ConvertTo-CommandLineArgument -Value $case[0]
    Check-Elevation ($actual -ceq $case[1]) ("quote [{0}] as [{1}], got [{2}]" -f $case[0],$case[1],$actual)
}
Check-Elevation ((ConvertTo-CommandLineArgument -Value $null) -eq '""') 'quote null as empty'
$line=Join-CommandLineArguments -Arguments @('-File','C:\a b\x.ps1','-OutputRoot','D:\My Reports\','-Flag',5,'')
Check-Elevation ($line -ceq '-File "C:\a b\x.ps1" -OutputRoot "D:\My Reports\\" -Flag 5 ""') "join arguments, got [$line]"
$native=@(ConvertTo-NativeCommandArguments -Arguments @('D:\My Reports\','plain'))
$legacy=$PSVersionTable.PSVersion.Major -lt 7
if (-not $legacy) {
    $mode=Get-Variable -Name PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    $legacy=($null -eq $mode) -or ([string]$mode -eq 'Legacy')
}
if ($legacy) { Check-Elevation ($native[0] -ceq '"D:\My Reports\\"' -and $native[1] -ceq 'plain') 'pre-quote legacy native arguments' }
else { Check-Elevation ($native[0] -ceq 'D:\My Reports\' -and $native[1] -ceq 'plain') 'leave native arguments to the runtime' }

# Exit codes and UAC cancellation, with injected starters.
Check-Elevation ((Invoke-ElevatedRelaunch -StartProcess { [pscustomobject]@{ ExitCode=42 } }) -eq 42) 'return the child exit code'
Check-Elevation ((Invoke-ElevatedRelaunch -StartProcess { [pscustomobject]@{ ExitCode=0 } }) -eq 0) 'return success'
$cancel=Invoke-ElevatedRelaunch -StartProcess { throw (New-Object System.ComponentModel.Win32Exception 1223) } 6>$null
Check-Elevation ($cancel -eq 1223) 'map a UAC cancel to 1223'
$cancel=Invoke-ElevatedRelaunch -StartProcess { throw (New-Object System.InvalidOperationException 'outer',(New-Object System.ComponentModel.Win32Exception 1223,'not the usual text')) } 6>$null
Check-Elevation ($cancel -eq 1223) 'find the cancel in the exception chain'
$fake=[pscustomobject]@{ExitCode=9;Waits=(New-Object System.Collections.ArrayList)}
$fake|Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($Milliseconds) [void]$this.Waits.Add($Milliseconds); return ($this.Waits.Count -ge 3) }
$code=Invoke-ElevatedRelaunch -StartProcess { $fake } 6>$null
Check-Elevation ($code -eq 9 -and $fake.Waits.Count -eq 3 -and @($fake.Waits|Where-Object { $_ -ne 1000 }).Count -eq 0) ("wait in one-second slices so Ctrl+C can stop it, got [{0}]" -f ($fake.Waits -join ','))
foreach ($failure in @(
    { throw (New-Object System.ComponentModel.Win32Exception 2) },
    { throw (New-Object System.InvalidOperationException 'The operation was canceled by the user.') },
    { $null }
)) {
    $message=$null
    try { $null=Invoke-ElevatedRelaunch -StartProcess $failure } catch { $message=$_.Exception.Message }
    Check-Elevation ($message -like 'Elevation was cancelled or failed:*') "keep other start failures as errors, got [$message]"
}

# Real non-elevated children prove the quoting, the exit code and the wait.
$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd([IO.Path]::DirectorySeparatorChar)
$leaf='elevation check '+[guid]::NewGuid().ToString('N')
$dir=[IO.Directory]::CreateDirectory((Join-Path $parent $leaf)).FullName
$oldEcho=$env:MSDEFENDER_ELEVATION_ECHO
$lingerId=0
try {
    $child=Join-Path $dir 'echo child.ps1'
    $echo=Join-Path $dir 'echo.json'
    [IO.File]::WriteAllText($child,@'
param([string]$OutputRoot,[string]$Quoted,[string]$Empty,[string]$Plain,[switch]$Flag,[int]$Code,[int]$Linger)
$lingerId=0
if ($Linger) {
    $sleeper=Start-Process -FilePath ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) -ArgumentList "-NoProfile -Command Start-Sleep -Seconds $Linger" -WindowStyle Hidden -PassThru
    $lingerId=$sleeper.Id
}
$data=[ordered]@{OutputRoot=$OutputRoot;Quoted=$Quoted;Empty=$Empty;Plain=$Plain;Flag=[bool]$Flag;Linger=$lingerId}
[IO.File]::WriteAllText($env:MSDEFENDER_ELEVATION_ECHO,(ConvertTo-Json -InputObject $data -Compress),(New-Object Text.UTF8Encoding $false))
exit $Code
'@)
    $env:MSDEFENDER_ELEVATION_ECHO=$echo
    $hostExecutable=Get-PowerShellHostExecutable
    $values=[ordered]@{OutputRoot='C:\Temp dir\Reports\';Quoted='say "hi" to \\server\share\';Empty='';Plain='D:\Reports\'}
    function Read-Echo {
        $data=Get-Content -LiteralPath $echo -Raw -Encoding UTF8|ConvertFrom-Json
        Remove-Item -LiteralPath $echo
        return $data
    }
    function Test-Echo($Data,[string]$Label) {
        foreach ($name in $values.Keys) {
            Check-Elevation ($Data.$name -ceq $values[$name]) ("{0}: {1} arrived as [{2}]" -f $Label,$name,$Data.$name)
        }
        Check-Elevation ($Data.Flag -eq $true) "${Label}: switch after a trailing backslash still binds"
    }
    $arguments=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$child)
    foreach ($name in $values.Keys) { $arguments+="-$name"; $arguments+=$values[$name] }
    $arguments+='-Flag'

    # Wrapper path: one quoted command line through ShellExecute, as the RunAs relaunch does.
    $argumentLine=Join-CommandLineArguments -Arguments ($arguments+@('-Code',7))
    $code=Invoke-ElevatedRelaunch -StartProcess { Start-PowerShellRelaunch -FilePath $hostExecutable -Arguments $argumentLine -WorkingDirectory $dir -Verb '' -WindowStyle Hidden } 6>$null
    Check-Elevation ($code -eq 7) "relaunch exit code propagates, got $code"
    Test-Echo (Read-Echo) 'relaunch'

    # The wait covers the relaunched process only, not windows it leaves open.
    $argumentLine=Join-CommandLineArguments -Arguments ($arguments+@('-Code',3,'-Linger',30))
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $code=Invoke-ElevatedRelaunch -StartProcess { Start-PowerShellRelaunch -FilePath $hostExecutable -Arguments $argumentLine -WorkingDirectory $dir -Verb '' -WindowStyle Hidden } 6>$null
    $clock.Stop()
    $data=Read-Echo
    $lingerId=[int]$data.Linger
    Check-Elevation ($code -eq 3) "lingering child exit code, got $code"
    Check-Elevation ($lingerId -gt 0 -and $clock.Elapsed.TotalSeconds -lt 20) ("wait ended with the relaunched process after {0:n1}s" -f $clock.Elapsed.TotalSeconds)

    # Module shim path: the call operator with this edition's native argument passing.
    $nativeArguments=@(ConvertTo-NativeCommandArguments -Arguments ($arguments+@('-Code',5)))
    & $hostExecutable @nativeArguments
    Check-Elevation ($LASTEXITCODE -eq 5) "native exit code, got $LASTEXITCODE"
    Test-Echo (Read-Echo) 'native call'

    # The module shim itself.
    Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force
    $parameters=@{Flag=[switch]$true}
    foreach ($name in $values.Keys) { $parameters[$name]=$values[$name] }
    & (Get-Module MSDefender) { param($Path,$Parameters) Invoke-MsDefenderScript -ScriptPath $Path -Parameters $Parameters } $child $parameters
    Test-Echo (Read-Echo) 'module shim'
    # A ZIP install is not on PATH, so the shim must start its host by full path.
    $oldPath=$env:PATH
    try {
        $env:PATH=''
        & (Get-Module MSDefender) { param($Path,$Parameters) Invoke-MsDefenderScript -ScriptPath $Path -Parameters $Parameters } $child $parameters
    }
    finally { $env:PATH=$oldPath }
    Test-Echo (Read-Echo) 'module shim without PATH'

    # Embedded quotes: the relaunch line keeps them in both editions.  Windows PowerShell 5.1
    # wraps some quoted values a second time, so its native path refuses them instead of splitting.
    foreach ($quoted in @('a "b c" d','"quoted x"','a\" b c','" "',('a'+"`t"+'"b c"'))) {
        $values.Quoted=$quoted
        $arguments=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$child)
        foreach ($name in $values.Keys) { $arguments+="-$name"; $arguments+=$values[$name] }
        $arguments+='-Flag'
        $argumentLine=Join-CommandLineArguments -Arguments $arguments
        $code=Invoke-ElevatedRelaunch -StartProcess { Start-PowerShellRelaunch -FilePath $hostExecutable -Arguments $argumentLine -WorkingDirectory $dir -Verb '' -WindowStyle Hidden } 6>$null
        Check-Elevation ($code -eq 0) "relaunch with [$quoted], got $code"
        Test-Echo (Read-Echo) "relaunch [$quoted]"
        if ($PSVersionTable.PSVersion.Major -lt 7) {
            $message=$null
            try { $null=ConvertTo-NativeCommandArguments -Arguments $arguments } catch { $message=$_.Exception.Message }
            Check-Elevation ($message -like '*cannot pass*') "5.1 refuses [$quoted] on the native path, got [$message]"
            $parameters.Quoted=$quoted
            $message=$null
            try { & (Get-Module MSDefender) { param($Path,$Parameters) Invoke-MsDefenderScript -ScriptPath $Path -Parameters $Parameters } $child $parameters } catch { $message=$_.Exception.Message }
            Check-Elevation ($message -like '*cannot pass*' -and -not (Test-Path -LiteralPath $echo)) "5.1 module shim refuses [$quoted] before starting, got [$message]"
            continue
        }
        foreach ($mode in 'Windows','Legacy') {
            & {
                $PSNativeCommandArgumentPassing=$mode
                $nativeArguments=@(ConvertTo-NativeCommandArguments -Arguments $arguments)
                & $hostExecutable @nativeArguments
            }
            Check-Elevation ($LASTEXITCODE -eq 0) "$mode native call with [$quoted], got $LASTEXITCODE"
            Test-Echo (Read-Echo) "$mode native call [$quoted]"
        }
    }
} finally {
    if ($lingerId) {
        Stop-Process -Id $lingerId -Force -ErrorAction SilentlyContinue
        # Stopping is asynchronous, and the process holds its working folder until it has gone.
        Wait-Process -Id $lingerId -Timeout 15 -ErrorAction SilentlyContinue
    }
    $env:MSDEFENDER_ELEVATION_ECHO=$oldEcho
    $made=Get-Item -LiteralPath $dir -Force
    if ($made.Parent.FullName -ne $parent -or $made.Name -ne $leaf -or ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected elevation fixture directory.'
    }
    Remove-Item -LiteralPath $made.FullName -Recurse -Force
}

# Both wrappers share the helpers and keep their own Get-LatestFilePath.
$shared='Write-Stage','Test-IsAdministrator','Get-PowerShellHostExecutable','Get-SafeElevationWorkingDirectory'
foreach ($wrapper in 'defender-single-run.ps1','defender-validation-loop.ps1') {
    $path=Join-Path $repo $wrapper
    $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$null)
    $defined=@($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] },$true)|ForEach-Object Name)
    $commands=@($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] },$true)|ForEach-Object { $_.GetCommandName() })
    $source=[IO.File]::ReadAllText($path)
    Check-Elevation (-not @($shared|Where-Object { $defined -contains $_ })) "$wrapper defines no shared helper"
    Check-Elevation ($defined -contains 'Get-LatestFilePath') "$wrapper keeps Get-LatestFilePath"
    Check-Elevation ($source -match "Join-Path \`$PSScriptRoot 'ElevationHelpers\.ps1'") "$wrapper loads ElevationHelpers.ps1"
    foreach ($name in 'Join-CommandLineArguments','Invoke-ElevatedRelaunch','Start-PowerShellRelaunch') {
        Check-Elevation ($commands -contains $name) "$wrapper uses $name"
    }
    Check-Elevation ($source -notmatch [regex]::Escape("'`"{0}`"'")) "$wrapper has no hand-quoted arguments"
    Check-Elevation ($source -match 'exit \$elevatedExitCode') "$wrapper exits with the elevated exit code"
}
# The ISE cannot run -File, so the relaunch uses the console host of the same edition.
$consoleName=if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
$script:fakeHostPath=$null
function Get-Process { param([int]$Id,$ErrorAction) [pscustomobject]@{ Path=$script:fakeHostPath } }
try {
    $script:fakeHostPath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe'
    $relaunchHost=Get-PowerShellHostExecutable
    Check-Elevation ((Split-Path -Leaf $relaunchHost) -ieq $consoleName) "relaunch an ISE session with $consoleName, got [$relaunchHost]"
    # pwsh has no extension on macOS and Linux.
    foreach ($console in '/usr/local/microsoft/powershell/7/pwsh','C:\Tools\PowerShell\7\pwsh.exe','C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe') {
        $script:fakeHostPath=$console
        Check-Elevation ((Get-PowerShellHostExecutable) -ceq $console) "keep the console host [$console]"
    }
}
finally { Remove-Item -LiteralPath function:Get-Process }

# Hosts without a console, such as the ISE, refuse a new console encoding.
$scripts=Get-ChildItem -LiteralPath $repo -Filter '*.ps1' -File
foreach ($folder in 'MSDefender','analysis','dashboard') {
    $scripts+=@(Get-ChildItem -LiteralPath (Join-Path $repo $folder) -Filter '*.ps1' -File -Recurse -ErrorAction SilentlyContinue)
}
foreach ($file in $scripts) {
    $ast=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$null,[ref]$null)
    $sets=$ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -match '^\[(System\.)?Console\]::(Output|Input)Encoding$' },$true)
    foreach ($set in $sets) {
        $parent=$set.Parent
        while ($parent -and $parent -isnot [Management.Automation.Language.TryStatementAst]) { $parent=$parent.Parent }
        Check-Elevation ($null -ne $parent) ("{0} line {1} sets the console encoding inside try" -f $file.Name,$set.Extent.StartLineNumber)
    }
}
Write-Host "[PASS] $script:checks elevation helper, quoting and exit code checks."
