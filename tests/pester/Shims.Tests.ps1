#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

BeforeDiscovery {
    $repoRoot     = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $manifestPath = Join-Path $repoRoot 'MSDefender\MSDefender.psd1'
    Import-Module $manifestPath -Force -ErrorAction Stop

    # Map: module function name -> .ps1 file at the repo root.
    $script:shimMap = @(
        @{ Module = 'Invoke-MsDefenderPerformanceAudit';  Script = Join-Path $repoRoot 'defender.ps1' }
        @{ Module = 'Invoke-MsDefenderSingleRun';         Script = Join-Path $repoRoot 'defender-single-run.ps1' }
        @{ Module = 'Invoke-MsDefenderValidationLoop';    Script = Join-Path $repoRoot 'defender-validation-loop.ps1' }
        @{ Module = 'Invoke-MsDefenderSyntheticWorkload'; Script = Join-Path $repoRoot 'defender-workload.ps1' }
        @{ Module = 'Test-MsDefenderPerformanceAudit';    Script = Join-Path $repoRoot 'defender-test.ps1' }
        @{ Module = 'Compare-MsDefenderPerformanceReport';Script = Join-Path $repoRoot 'defender-compare.ps1' }
        @{ Module = 'Test-MsDefenderOfflineFixtures';     Script = Join-Path $repoRoot 'defender-offline-fixture-tests.ps1' }
    )
}

BeforeAll {
    $repoRoot     = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $manifestPath = Join-Path $repoRoot 'MSDefender\MSDefender.psd1'
    Import-Module $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

Describe 'Module-shim parameter parity for <Module>' -ForEach $shimMap {
    BeforeAll {
        # Re-import the module here to be resilient when another test file's
        # AfterAll has removed it before this Describe block's BeforeAll runs.
        $manifestPath = Resolve-Path (Join-Path $PSScriptRoot '..\..\MSDefender\MSDefender.psd1') |
            Select-Object -ExpandProperty Path
        Import-Module $manifestPath -Force -ErrorAction Stop

        $script:moduleCmd = Get-Command -Module MSDefender -Name $Module -ErrorAction SilentlyContinue

        # Parse the .ps1 entrypoint's param block and collect parameter names.
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $Script, [ref]$tokens, [ref]$parseErrors)
        $paramBlock = $ast.ParamBlock
        if ($paramBlock) {
            $script:scriptParams = [string[]]@(
                $paramBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
            )
        } else {
            $script:scriptParams = [string[]]@()
        }
    }

    It 'module function exists' {
        $script:moduleCmd | Should -Not -BeNullOrEmpty
    }

    It '.ps1 entrypoint has at least one parameter' {
        $script:scriptParams.Count | Should -BeGreaterThan 0
    }

    It 'every module parameter is also declared by the .ps1 entrypoint' {
        if (-not $script:moduleCmd) { return }
        $moduleParams = $script:moduleCmd.Parameters.Keys |
            Where-Object { $_ -notin @('Verbose','Debug','ErrorAction','WarningAction','InformationAction','ErrorVariable','WarningVariable','InformationVariable','OutVariable','OutBuffer','PipelineVariable','ProgressAction') }
        foreach ($name in $moduleParams) {
            $script:scriptParams | Should -Contain $name -Because "module parameter '$name' must exist on the .ps1 entrypoint"
        }
    }
}
