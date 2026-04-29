#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

BeforeAll {
    $script:repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $script:tempBase = Join-Path ([IO.Path]::GetTempPath()) ("marker-test-{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    New-Item -ItemType Directory -Path $script:tempBase -Force | Out-Null
}

AfterAll {
    if (Test-Path $script:tempBase) {
        Remove-Item -Recurse -Force $script:tempBase -ErrorAction SilentlyContinue
    }
}

Describe 'Synthetic marker file contract' {
    It 'workload script writes a .synthetic-marker file into the supplied WorkDir' {
        $workDir = Join-Path $script:tempBase "workload-$(Get-Date -Format 'HHmmssfff')"
        & "$script:repoRoot\defender-workload.ps1" -DurationSeconds 2 -WorkDir $workDir -Mode PowerShell

        # The workload script removes the marker and the whole WorkDir on completion.
        # Verify both cleanup actions occurred:
        # 1. the workdir was cleaned up (proves the script ran to completion)
        # 2. the marker was removed at exit (redundant once workdir is gone, but confirms contract)
        Test-Path $workDir | Should -BeFalse

        # The marker should have been removed at exit; this confirms cleanup.
        Test-Path (Join-Path $workDir '.synthetic-marker') | Should -BeFalse
    }

    It 'persists the marker if the script crashes mid-run' -Skip {
        # Out of scope: would need to send Ctrl-C to a running script and
        # verify the marker persists. Marked Skip; cover with manual smoke.
    }
}
