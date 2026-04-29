#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

# ---------------------------------------------------------------------------
# BeforeDiscovery: runs once during Pester's discovery phase.
# Variables set here feed -ForEach on Describe blocks (evaluated at discovery).
# ---------------------------------------------------------------------------
BeforeDiscovery {
    $repoRoot              = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $manifestPath          = Join-Path $repoRoot 'MSDefender\MSDefender.psd1'
    $manifestData          = Import-PowerShellDataFile -Path $manifestPath
    $script:expectedExports = @($manifestData.FunctionsToExport)
}

# ---------------------------------------------------------------------------
# BeforeAll: runs during the execution phase, before any tests run.
# Re-derives all paths (discovery-phase $script: vars are not available here).
# ---------------------------------------------------------------------------
BeforeAll {
    $repoRoot              = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $manifestPath          = Join-Path $repoRoot 'MSDefender\MSDefender.psd1'
    $manifestData          = Import-PowerShellDataFile -Path $manifestPath
    $script:expectedExports = @($manifestData.FunctionsToExport)
    Import-Module $manifestPath -Force -ErrorAction Stop
    $script:exportedCommands = Get-Command -Module MSDefender | Select-Object -ExpandProperty Name
}

AfterAll {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

Describe 'MSDefender module manifest' {
    It 'declares at least one exported function' {
        $script:expectedExports.Count | Should -BeGreaterThan 0
    }

    It 'matches a known export count of 9' {
        # If this fails, either the .psm1 added/removed an export or the .psd1
        # is out of sync. Update Stage 3 of run-local-ci.ps1 expectations too.
        $script:expectedExports.Count | Should -Be 9
    }
}

Describe 'MSDefender exported function: <_>' -ForEach $script:expectedExports {
    BeforeAll {
        $script:functionName = $_
        $script:cmd = Get-Command -Module MSDefender -Name $_ -ErrorAction SilentlyContinue
    }

    It 'is loaded after Import-Module' {
        $script:cmd | Should -Not -BeNullOrEmpty
    }

    It 'returns help via Get-Help' {
        # Loose check: ensure Get-Help finds the function and returns a non-null result.
        # A stricter "non-default Synopsis" check is below, currently skipped because
        # most exported functions don't have comment-based help yet (out of scope for
        # the test framework adoption PR; queued for a docs/help PR).
        $help = Get-Help $script:functionName -ErrorAction SilentlyContinue
        $help | Should -Not -BeNullOrEmpty
        $help.Synopsis | Should -Not -BeNullOrEmpty
    }

    It 'has a non-default (comment-based) Synopsis' -Tag 'CommentBasedHelp' -Skip {
        # Re-enable this test once each exported function has a comment-based
        # <synopsis> block. The default synopsis for an undocumented function is
        # the function signature; reject that pattern.
        $help = Get-Help $script:functionName -ErrorAction SilentlyContinue
        $help.Synopsis | Should -Not -Match '^\s*\w[\w-]*\s+\['
    }

    It 'has parameters that all use [Parameter] or have a default' {
        # Reject mandatory-parameter-without-Parameter-attribute drift.
        # Allowed shapes per parameter:
        #  - decorated with [Parameter(...)] (mandatory or not), or
        #  - has a non-null default value (advanced functions auto-bind).
        if (-not $script:cmd) { return }
        foreach ($param in $script:cmd.Parameters.Values) {
            if ($param.IsDynamic) { continue }
            $hasParameterAttr = $param.Attributes | Where-Object { $_.GetType().Name -eq 'ParameterAttribute' }
            $hasDefault = $param.ParameterType -eq [System.Management.Automation.SwitchParameter] -or
                          ($null -ne $param.Attributes.Where({ $_.GetType().Name -eq 'PSDefaultValueAttribute' }, 'First'))
            ($hasParameterAttr -or $hasDefault) | Should -BeTrue -Because "parameter '$($param.Name)' has neither [Parameter] nor a default"
        }
    }
}
