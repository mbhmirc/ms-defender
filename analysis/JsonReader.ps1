# Compile the bounded JSON readers once, only on the first import.
function Initialize-DefenderJsonReader {
    if ('DefenderEvidence.FileIoTrace' -as [type]) { return }
    $code=@(foreach ($part in 'ReferenceFeed.cs','NvdReader.cs','FileIo.cs','IoValidation.cs','NativeIoReport.cs','FileProbe.cs','IoLinks.cs','NativeIoNames.cs','WatchHistory.cs','WatchValidation.cs') {
        [IO.File]::ReadAllText((Join-Path $PSScriptRoot $part))
    }) -join [environment]::NewLine
    $compile=@{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $compile.ReferencedAssemblies=@('System','System.Core') }
    Add-Type -TypeDefinition $code -ErrorAction Stop @compile
}
