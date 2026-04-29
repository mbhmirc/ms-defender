@{
    # Permissive baseline. Rule tightening proceeds in PR 9a-9d per the spec.

    Severity     = @('Error', 'Warning')

    IncludeRules = @(
        # Critical security rules (PR 1 baseline)
        'PSAvoidUsingInvokeExpression',
        'PSAvoidUsingPlainTextForPassword',
        'PSAvoidUsingConvertToSecureStringWithPlainText',
        'PSAvoidUsingUserNameAndPasswordParams',
        'PSAvoidUsingComputerNameHardcoded',
        # Style and correctness (PR 9a)
        'PSAvoidUsingCmdletAliases',
        'PSUseDeclaredVarsMoreThanAssignments',
        # Style + correctness (PR 9b/c/d)
        'PSAvoidGlobalVars',
        'PSAvoidUsingPositionalParameters',
        'PSUseConsistentIndentation',
        'PSUseConsistentWhitespace',
        'PSAvoidTrailingWhitespace',
        'PSPlaceCloseBrace',
        'PSPlaceOpenBrace',
        'PSAlignAssignmentStatement'
    )
}
