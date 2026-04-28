@{
    # Permissive baseline for PR 1.
    # Spec: docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md
    # Rule tightening lives in PR 9a-9d per the spec; this file expands there.

    Severity     = @('Error', 'Warning')

    IncludeRules = @(
        'PSAvoidUsingInvokeExpression',
        'PSAvoidUsingPlainTextForPassword',
        'PSAvoidUsingConvertToSecureStringWithPlainText',
        'PSAvoidUsingUserNameAndPasswordParams',
        'PSAvoidUsingComputerNameHardcoded'
    )
}
