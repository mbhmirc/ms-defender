# Compile the bounded JSON readers once, only on the first import.
function Initialize-DefenderJsonReader {
    if ('DefenderEvidence.FileIoTrace' -as [type]) { return }
    $code=@(foreach ($part in 'ReferenceFeed.cs','SensorDocument.cs','NvdReader.cs','AssessmentReader.cs','AssessmentStore.cs','HuntingCoverage.cs','RemediationModel.cs','Remediation.cs','RemediationCsv.cs','RemediationAudit.cs','ResponseReview.cs','ScanBatch.cs','ScanBatchCsv.cs','ScanBatchAudit.cs','ReplayFields.cs','ScanBreakdown.cs','BreakdownAudit.cs','ProviderDetails.cs','ReplaySummary.cs','ReplayValidation.cs','WorkloadAudit.cs','TraceVerification.cs','TrialEvidence.cs',
        'DeveloperBaseline.cs','DeveloperTrials.cs','BuildTimings.cs','Workstation.cs','WorkstationAudit.cs','WorkstationClock.cs',
        'FileIo.cs','IoValidation.cs','NativeIoReport.cs','FileProbe.cs','IoLinks.cs','NativeIoNames.cs','WatchHistory.cs','WatchValidation.cs') {
        [IO.File]::ReadAllText((Join-Path $PSScriptRoot $part))
    }) -join [environment]::NewLine
    $compile=@{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $compile.ReferencedAssemblies=@('System','System.Core') }
    Add-Type -TypeDefinition $code -ErrorAction Stop @compile
}
