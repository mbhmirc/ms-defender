#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

BeforeAll {
    $script:repoRoot   = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $script:scriptPath = Join-Path $script:repoRoot 'defender.ps1'
    # Extract $script:RecommendationTiers and $script:ReportSchemaVersion from
    # defender.ps1 without running its main flow. We do this by parsing the
    # script's AST and finding the assignment expressions.
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:scriptPath, [ref]$tokens, [ref]$errors)

    # Find the script-scope $script:RecommendationTiers assignment.
    $tierAssignments = $ast.FindAll({
        $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $args[0].Left.Extent.Text -match 'RecommendationTiers'
    }, $true)
    $script:tiersAssignmentText = if ($tierAssignments) { $tierAssignments[0].Right.Extent.Text } else { $null }

    $schemaAssignments = $ast.FindAll({
        $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $args[0].Left.Extent.Text -match 'ReportSchemaVersion'
    }, $true)
    $script:schemaAssignmentText = if ($schemaAssignments) { $schemaAssignments[0].Right.Extent.Text } else { $null }
}

Describe 'defender.ps1 schema and tier ladder' {
    It 'declares $script:ReportSchemaVersion' {
        $script:schemaAssignmentText | Should -Not -BeNullOrEmpty
    }

    It 'declares $script:RecommendationTiers with at least 6 tiers' {
        $script:tiersAssignmentText | Should -Not -BeNullOrEmpty
        # Cheap count: split on lines containing 'Tier =' or 'Tier =' patterns.
        ([regex]::Matches($script:tiersAssignmentText, 'Tier\s*=')).Count | Should -BeGreaterOrEqual 6
    }

    It 'tier table mentions all 6 documented tier numbers (1..6)' {
        for ($i = 1; $i -le 6; $i++) {
            $script:tiersAssignmentText | Should -Match "Tier\s*=\s*$i\b"
        }
    }
}
