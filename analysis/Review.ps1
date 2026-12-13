function New-MsDefenderReview {
    <#
    .SYNOPSIS
        Record an accountable decision without executing commands or changing policy.
        Pass the last review as ReportPath to append a follow-up to a new file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Ticket,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Owner,
        [Parameter(Mandatory)][ValidateSet('Investigate','Reject','Retest','Keep','Roll back','Closed')][string]$Decision,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Reason,
        [Parameter(Mandatory)][datetimeoffset]$ReviewBy,
        [string]$RollbackPlan,
        [string]$BaselineReport
    )
    $ErrorActionPreference='Stop'
    foreach ($value in $Owner,$Reason,$Ticket) {
        if (-not $value.Trim()) { throw 'Owner, reason and ticket cannot be blank.' }
    }
    $now=[datetimeoffset]::UtcNow
    if ($ReviewBy -le $now) { throw 'ReviewBy must be in the future.' }
    $inputFile=Read-DefenderEvidenceInput $ReportPath
    $report=$inputFile.Report
    $reference=if ($BaselineReport) { Read-DefenderEvidenceInput $BaselineReport }
    $baseline=if ($reference) { $reference.Report }
    $verification=if ($baseline) { Get-DefenderVerification $baseline $report }
    if ($Decision -eq 'Keep') {
        if ([string]::IsNullOrWhiteSpace($RollbackPlan)) { throw 'Document the rollback plan before keeping a change.' }
        if (-not $verification -or $verification.Verdict -ne 'Faster' -or
            (Get-Prop $report.ReportMetadata Demo) -or (Get-Prop $baseline.ReportMetadata Demo)) {
            throw 'Keep requires a faster, matched non-demo workload comparison.'
        }
    }
    $prior=@(Get-Prop $report Reviews | Where-Object { $_ })
    $entry=[ordered]@{
        AtUtc=$now.ToString('u'); ReviewByUtc=$ReviewBy.UtcDateTime.ToString('u')
        Ticket=$Ticket; Owner=$Owner; Decision=$Decision; Reason=$Reason; RollbackPlan=$RollbackPlan
        ReportSha256=$inputFile.Sha256
        BaselineSha256=if ($reference) { $reference.Sha256 } else { $null }
        Verification=$verification
    }
    $report | Add-Member NoteProperty Reviews ($prior+@($entry)) -Force
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Review'
}
