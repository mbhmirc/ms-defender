#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

BeforeAll {
    $script:repoRoot     = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $script:manifestPath = Join-Path $script:repoRoot 'MSDefender\MSDefender.psd1'
    Import-Module $script:manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

Describe 'Test-MsDefenderOfflineFixtures smoke' {
    BeforeAll {
        $script:tempOutput = Join-Path ([IO.Path]::GetTempPath()) ("pester-offline-{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    }

    AfterAll {
        if (Test-Path $script:tempOutput) {
            Remove-Item -Recurse -Force $script:tempOutput -ErrorAction SilentlyContinue
        }
    }

    It 'runs to completion against the in-tree fixtures' {
        $output = & {
            try {
                Test-MsDefenderOfflineFixtures -OutputRoot $script:tempOutput 2>&1 | Out-Null
                return @{ Success = $true; ExitCode = 0; Error = $null }
            } catch {
                return @{ Success = $false; ExitCode = 1; Error = $_ }
            }
        }
        $output.Success | Should -BeTrue -Because "fixture suite must pass; got: $($output.Error)"
    }

    It 'wrote a result JSON to the supplied OutputRoot' {
        $resultJson = Join-Path $script:tempOutput 'offline_fixture_test_result.json'
        Test-Path $resultJson | Should -BeTrue
    }
}
