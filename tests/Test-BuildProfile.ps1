#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('build-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=0
function Confirm-Build([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Build profile failed for $Case"}
    $script:checks++
}
function New-CostRow($Item,$Ms,$Count=1,$Category='File') {
    [ordered]@{Category=$Category;Item=$Item;DurationMs=$Ms;Count=$Count}
}
$data=[ordered]@{
    ReportMetadata=@{ComputerName='build-fixture';GeneratedAt='2026-03-10T00:00:00Z';Kind='Audit'}
    PerformanceImpactTable=@(
        New-CostRow 'C:\scratch\node_modules\one.js' 10.1
        New-CostRow 'c:/Scratch/Node_modules/two.js' 1.2 2
        New-CostRow 'C:\scratch\node_modules_extra\other.bin' 8
        New-CostRow '/Home/.cargo/rules' 4.7
        New-CostRow '/home/.cargo/rules' 2 $null
        New-CostRow 'C:\library\index.txt' 2
        New-CostRow 'C:\work\.git\config' 1
        New-CostRow '\\storage\share\obj\abc.tmp' 1
        New-CostRow 'C:\root.cs' 2
        New-CostRow 'unplaced.txt' 3
        New-CostRow 'C:\scratch\node_modules\..\a.txt' 1
        New-CostRow 'C:\Apps\Node.EXE' 3 2 Process
        New-CostRow 'c:/apps/node.exe' 2 3 Process
        New-CostRow 'C:\node.exe\helper.exe' 4 1 Process
        New-CostRow '/usr/bin/python3' 1 5 Process
        New-CostRow 'MSBuild.EXE' 0.0001 1 Process
        New-CostRow 'C:\Apps\notnode.exe' 0 0 Process
        New-CostRow 'C:\work\.git' 400 1 Path
        New-CostRow 'C:\scratch\node_modules\one.js' 700 1 Scan
    )
    ExclusionDiscovery=@{
        ListSources=@{Paths='Saved list';Processes='Saved process list'}
        Paths=@('C:\scratch\node_modules\','C:\SCRATCH\node_modules\one.js','C:\lib','/Home','C:\work','\\storage\share','%Unresolved%\temp')
        Processes=@('node.exe','C:\node.exe\HELPER.EXE','C:\Tools\MSBuild.exe')
    }
    BuildProfile=@{Folders=@(@{Target='INJECTED PRECOMPUTED DATA'})}
}
function Save-CostInput($Record,[string]$Name) {
    $file=Join-Path $dir ($Name+'.json')
    [IO.File]::WriteAllText($file,($Record|ConvertTo-Json -Depth 15))
    $file
}
$path=Save-CostInput $data 'source'
$profile=Get-MsDefenderBuildProfile -ReportPath $path
$totals=$profile.Summary
$files=$profile.Folders
$apps=$profile.Processes
Confirm-Build ($totals.Length -eq 2 -and $totals[0].Kind -ceq 'Folder' -and $totals[1].Kind -ceq 'Process') 'separate bases'
Confirm-Build ($totals[0].InputRows -eq 11 -and $totals[0].Accepted -eq 9 -and $totals[0].Omitted -eq 2) 'file reconciliation'
Confirm-Build ($totals[0].UnassignedMs -eq 4 -and $totals[0].DurationMs -eq 32 -and $totals[0].UnknownTime -eq 0) 'unassigned work'
Confirm-Build ($totals[1].InputRows -eq 6 -and $totals[1].DurationMs -eq 10.0001 -and $totals[1].Accepted -eq 6) 'preserve tick precision without summing across categories'
Confirm-Build ($totals[0].ListSource -eq 'Saved list' -and $totals[0].UnresolvedEntries -eq 1) 'list provenance and unsupported expression'
Confirm-Build ($files.Length -eq 8 -and $files[0].Target -ceq 'C:\scratch\node_modules' -and $files[0].Pattern -ceq 'node_modules') 'canonical parent, preserved spelling and leaf marker'
Confirm-Build ($files[0].Rank -eq 1 -and $files[0].DurationMs -eq 11.3 -and $files[0].Rows -eq 2 -and $files[0].Scans -eq 3) 'aggregate across spelling'
Confirm-Build ([math]::Abs($files[0].MeanMs-11.3/3) -lt 1e-10 -and $files[0].SharePct -eq 35.3125) 'mean weighted by scans and share of located rows'
Confirm-Build ($files[0].Match -eq 'Exact' -and $files[0].ExactFiles -eq 1 -and $files[0].ExactFileMs -eq 10.1) 'folder and file evidence at different levels'
Confirm-Build ($files[1].Match -eq 'Unresolved' -and !$files[1].Pattern) 'no prefix classification or false entry match'
Confirm-Build ($files[2].Match -eq 'Ancestor' -and $files[2].Entry -ceq '/Home' -and $files[2].Pattern -ceq '.cargo') 'POSIX ancestor'
Confirm-Build ($files[3].Match -eq 'Unresolved' -and $files[3].MissingCounts -eq 1 -and $null -eq $files[3].Scans -and $null -eq $files[3].MeanMs) 'case-sensitive and unsupported count'
Confirm-Build ($files[4].Target -eq 'C:\library' -and $files[4].Match -eq 'Unresolved') 'component boundary'
Confirm-Build ($files[5].Target -eq 'C:\' -and $files[5].Rank -eq 4 -and $files[5].CumulativePct -eq 93.75) 'root and common tie cutoff'
Confirm-Build ($files[6].Pattern -eq '.git' -and $files[6].Match -eq 'Ancestor' -and $files[6].Rank -eq 7) 'leaf metadata'
Confirm-Build ($files[7].Pattern -eq 'obj' -and $files[7].Match -eq 'Ancestor' -and $files[7].CumulativePct -eq 100) 'share root'
Confirm-Build ($apps.Length -eq 5 -and $apps[0].Target -ceq 'C:\Apps\Node.EXE' -and $apps[0].MeanMs -eq 1 -and $apps[0].Pattern -eq 'node.exe') 'full process identity and repeated observations'
Confirm-Build ($apps[0].Match -eq 'Name' -and $apps[0].Entry -ceq 'node.exe' -and $apps[1].Match -eq 'Exact' -and !$apps[1].Pattern) 'image name separate from path and parent'
Confirm-Build ($apps[2].Pattern -ceq 'python3' -and $apps[2].Match -eq 'None') 'POSIX tool'
Confirm-Build ($apps[3].Match -eq 'None' -and $apps[3].Pattern -eq 'msbuild.exe' -and $apps[4].Match -eq 'None' -and !$apps[4].Pattern) 'bare image cannot confirm full path'
Confirm-Build ($apps[4].Scans -eq 0 -and $null -eq $apps[4].MeanMs) 'zero scans'
Confirm-Build ($profile.Members.Length -eq 15 -and $profile.Members[1].FirstRow -eq 1 -and $profile.Members[1].Row -eq 2 -and $profile.Members[9].Row -eq 12) 'stable source ordinals'
Confirm-Build ($profile.Omitted.Length -eq 2 -and $profile.Omitted[0].Row -eq 10 -and $profile.Omitted[1].Row -eq 11) 'omitted source rows'
# Saved lists need an independent source. Missing, malformed and empty are distinct.
$trusted=$data.ExclusionDiscovery
foreach ($source in 'Hidden','Unavailable','CAB-MPLog','Redacted') {
    $data.ExclusionDiscovery=@{Source=$source;Paths=@('C:\scratch');Processes=@('node.exe')}
    $result=Get-MsDefenderBuildProfile -ReportPath (Save-CostInput $data 'hidden')
    Confirm-Build ($result.Folders[0].Match -eq 'Unavailable' -and !$result.Folders[0].Entry -and !$result.Members[0].ExactFile) "unavailable file list $source"
    Confirm-Build ($result.Processes[0].Match -eq 'Unavailable' -and !$result.Processes[0].Entry) "unavailable process list $source"
}
$data.ExclusionDiscovery=@{Source='Get-MpPreference';Paths=@();Processes=@()}
$none=Get-MsDefenderBuildProfile -ReportPath (Save-CostInput $data 'empty')
Confirm-Build ($none.Folders[0].Match -eq 'None' -and $none.Processes[0].Match -eq 'None') 'known empty lists'
$data.ExclusionDiscovery=@{Source='Get-MpPreference';Paths='C:\';Processes=@('node.exe',1)}
$bad=Get-MsDefenderBuildProfile -ReportPath (Save-CostInput $data 'bad')
Confirm-Build ($bad.Folders[0].Match -eq 'Unavailable' -and $bad.Processes[0].Match -eq 'Unavailable') 'malformed lists'
$data.ExclusionDiscovery=$trusted
$odd=@{
    ReportMetadata=@{ComputerName='Odd'}
    PerformanceImpactTable=@(
        New-CostRow 'D:\Project\bin\Debug\lib\x' 2
        New-CostRow 'D:\appdata\LOCAL\TEMP\docs\t' 1
        New-CostRow '/opt/lib/.cargo/target/x' 0.0003
        New-CostRow '/work/.GIT/config' 0.0002
        New-CostRow '/work/.git/config' 0.0001
        New-CostRow 'D:\unplaced\' 1
        New-CostRow 'D:relative' 2
        New-CostRow 'D:\temp\.\f' 3
        New-CostRow 'D:\\duplicate\separator' 4
        New-CostRow '\\storage\share' 5
        New-CostRow '\\?\C:\tool\file' 6
        New-CostRow 'C:\bad\file' -1
        New-CostRow 'C:\bad\file' $null
        New-CostRow 'C:\bad\file' '7'
        New-CostRow 'C:\bad\file' 0.00001
        New-CostRow 'C:\bad\file' ([object[]]@(1.2))
        New-CostRow 'D:\Tools\NODE.EXE' 2 0.5 Process
        New-CostRow 'D:\AdHoc\helper.exe' 1 $false Process
        New-CostRow '/USR/bin/NODE' 1 1 Process
        New-CostRow '/usr/bin/node' 1 1 Process
        New-CostRow 'unknown' 1 1 Process
        New-CostRow 'D:\Tools\notanimage\' 1 1 Process
    )
    ExclusionDiscovery=@{Source='Get-MpPreference';Paths=@('D:\','D:\Project\bin','D:\project','/','C:\other\*')
        Processes=@('node.exe','D:\Tools\Node.exe','NODE')}
}
$oddPath=Save-CostInput $odd 'edge'
$edge=Get-MsDefenderBuildProfile -ReportPath $oddPath
Confirm-Build ($edge.Folders.Length -eq 5 -and $edge.Processes.Length -eq 4 -and $edge.Omitted.Length -eq 13) 'omitted ambiguous rows'
Confirm-Build ($edge.Summary[0].UnknownTime -eq 5 -and $edge.Summary[0].UnassignedMs -eq 21 -and $edge.Summary[1].UnassignedMs -eq 2) 'invalid durations distinct from unassigned time'
Confirm-Build ($edge.Folders[0].Pattern -ceq 'bin/debug' -and $edge.Folders[0].Entry -ceq 'D:\Project\bin') 'nearest complete folder, most specific listing'
Confirm-Build ($edge.Folders[1].Pattern -ceq 'appdata/local/temp' -and $edge.Folders[1].Entry -ceq 'D:\') 'three component marker and drive root'
Confirm-Build ($edge.Folders[2].Pattern -ceq 'target' -and $edge.Folders[2].Entry -ceq '/') 'deepest marker and POSIX root'
Confirm-Build (!$edge.Folders[3].Pattern -and $edge.Folders[4].Pattern -ceq '.git') 'POSIX case'
Confirm-Build ($edge.Processes[0].Entry -ceq 'D:\Tools\Node.exe' -and $edge.Processes[0].Match -eq 'Exact') 'full process entry outranks name'
Confirm-Build ($null -eq $edge.Processes[0].Scans -and !$edge.Processes[1].MeanMs -and $edge.Processes[1].MissingCounts -eq 1) 'fraction and boolean counts withheld'
Confirm-Build ($edge.Processes[2].Match -eq 'Name' -and !$edge.Processes[2].Pattern -and $edge.Processes[3].Match -eq 'None') 'POSIX case in image matching'
$single=@{ReportMetadata=@{ComputerName='single'};PerformanceImpactTable=@(New-CostRow 'git.exe' 0 2 Process)}
$one=Get-MsDefenderBuildProfile -ReportPath (Save-CostInput $single 'single')
Confirm-Build ($one.Summary.Length -eq 1 -and $one.Summary[0].Kind -eq 'Process' -and $null -eq $one.Processes[0].SharePct -and $one.Processes[0].MeanMs -eq 0) 'single zero group and no denominator'
$single.PerformanceImpactTable=@(New-CostRow 'D:\repo\obj' 100 1 Path)
$empty=Get-MsDefenderBuildProfile -ReportPath (Save-CostInput $single 'unrelated')
Confirm-Build ($empty.Summary.Length -eq 0 -and $empty.Folders.Length -eq 0) 'folder rankings cannot stand in for file evidence'
$manual=& (Get-Module MSDefender) {param($report) Get-DefenderBuildCosts $report} $data
Confirm-Build ($manual.Folders.Length -eq 8 -and $manual.Processes.Length -eq 5 -and $manual.Folders[0].DurationMs -eq 11.3) 'same projection for in-memory keyed objects'
# Some recordings put labels or process references in path fields. Keep
# those costs inspectable with their own denominators. Do not join by PID.
$opaque=@{
    ReportMetadata=@{ComputerName='Opaque'}
    ExclusionDiscovery=@{Source='Get-MpPreference';Paths=@('PID:75');Processes=@('node.exe')}
    PerformanceImpactTable=@(
        New-CostRow 'PID:75' 3 2
        New-CostRow 'unknown' 1 4
        New-CostRow 'PID:75' 3 5
        New-CostRow '\\.\Sample\Process:75' 1 1 Process
        New-CostRow 'PowerShell_C:\Tools\Example.exe_fixture' 4 2 Process
        New-CostRow 'C:\Tools\Example.exe' 5 1 Process
        New-CostRow 'example:untrusted' 0 0 Process
        New-CostRow '<none>' $null $null
    )
}
$opaquePath=Save-CostInput $opaque 'labels'
$other=Get-MsDefenderBuildProfile -ReportPath $opaquePath
$missing=$other.Omitted
Confirm-Build ($missing.Length -eq 7 -and $other.Processes.Length -eq 1 -and $other.Folders.Length -eq 0) 'unplaced text is not an executable or a parent'
Confirm-Build ($missing[0].Item -ceq 'PID:75' -and $missing[0].Reason -eq 'Process ID label' -and $missing[0].Scans -eq 2) 'preserve reported label'
Confirm-Build ($missing[0].Rank -eq 1 -and $missing[2].Rank -eq 1 -and $missing[2].Scans -eq 5 -and $missing[1].Rank -eq 3) 'never pool repeated ID labels'
Confirm-Build ([math]::Abs($missing[0].SharePct-300/7) -lt 1e-10 -and $missing[3].SharePct -eq 20) 'independent unassigned shares per category'
Confirm-Build ($missing[3].Reason -eq 'Process reference' -and $missing[4].Reason -eq 'PowerShell label') 'recognise opaque process descriptors'
Confirm-Build ($missing[1].Reason -eq 'Placeholder' -and $missing[5].Reason -eq 'Unresolved target' -and $missing[5].SharePct -eq 0) 'distinguish placeholders and zero work'
Confirm-Build ($missing[6].Reason -eq 'Invalid duration' -and $null -eq $missing[6].Rank -and $null -eq $missing[6].SharePct) 'unknown duration has no rank'
$sparse=@{
    ReportMetadata=@{ComputerName='Sparse'}
    PerformanceImpactTable=@(
        $null
        New-CostRow 'C:\build\foo.bin' 6
        New-CostRow 'C:\build\foo.bin\member' 1
        New-CostRow '/src/target/file' 1
        New-CostRow '/src/target' 2
    )
    ExclusionDiscovery=@{Source='Saved';Paths=@('C:\build\foo.bin\','/src/target/','/src/target')}
}
$sparsePath=Save-CostInput $sparse 'sparse'
$holes=Get-MsDefenderBuildProfile -ReportPath $sparsePath
Confirm-Build ($holes.Folders[0].FirstRow -eq 2 -and $holes.Members[0].Row -eq 2) 'input positions include null rows'
Confirm-Build (!$holes.Members[0].ExactFile -and $holes.Folders[0].ExactFileMs -eq 0) 'explicit directory is never a file entry'
Confirm-Build ($holes.Members[3].ExactFile -and $holes.Folders[1].ExactFileMs -eq 2) 'keep literal entry alongside explicit directory'
Confirm-Build ($holes.Folders[2].Match -eq 'Exact' -and $holes.Folders[3].Match -eq 'Exact') 'both directory separators retain folder evidence'
$counts=@{
    ReportMetadata=@{ComputerName='Counts'}
    PerformanceImpactTable=@(
        New-CostRow 'D:\build\work' 100 0
        New-CostRow 'D:\build\other' 1 1
        New-CostRow 'C:\Tools\app.exe' 0 0 Process
    )
    ExclusionDiscovery=@{ListSources=@{Paths=@('Saved');Processes='Saved'};Paths=@('D:\build');Processes=@()}
}
$invalidPath=Save-CostInput $counts 'counts'
$gap=Get-MsDefenderBuildProfile -ReportPath $invalidPath
Confirm-Build ($gap.Folders[0].MissingCounts -eq 1 -and $null -eq $gap.Folders[0].Scans -and $null -eq $gap.Folders[0].MeanMs) 'positive duration with zero count cannot inflate the mean'
Confirm-Build ($gap.Folders[0].DurationMs -eq 101 -and $gap.Processes[0].Scans -eq 0 -and $null -eq $gap.Processes[0].MeanMs) 'keep valid duration and zero cases'
Confirm-Build ($gap.Folders[0].Match -eq 'Unavailable' -and !$gap.Summary[0].ListSource) 'an array is never a scalar list source'
$counts.ExclusionDiscovery=@{Source=' CAB-MpRegistry.txt ';Paths=@();Processes=@('app.exe')}
$trimPath=Save-CostInput $counts 'trim'
$trim=Get-MsDefenderBuildProfile -ReportPath $trimPath
Confirm-Build ($trim.Folders[0].Match -eq 'Unavailable' -and !$trim.Summary[0].ListSource) 'legacy empty fallback after trimming source'
Confirm-Build ($trim.Processes[0].Match -eq 'Name' -and $trim.Summary[1].ListSource -ceq 'CAB-MpRegistry.txt') 'reported nonempty legacy list'
$html=Export-MsDefenderDashboard -ReportPath $opaquePath,$oddPath,$sparsePath,$invalidPath,$trimPath,$path -OutputPath (Join-Path $OutputRoot 'build-cost.html') -Force
$private=Export-MsDefenderDashboard -ReportPath $path -OutputPath (Join-Path $OutputRoot 'build-private.html') -Force -Redact
Confirm-Build ([IO.File]::ReadAllText($html.FullName) -notmatch 'INJECTED PRECOMPUTED DATA') 'ignore precomputed input'
Confirm-Build ([IO.File]::ReadAllText($private.FullName) -notmatch 'INJECTED PRECOMPUTED DATA|scratch|build-fixture|one\.js|Saved process list') 'keep build identities private'
foreach ($redact in $false,$true) {
    $out=Join-Path $dir "build-$redact.xlsx"
    $book=Export-MsDefenderWorkbook -ReportPath @($path,$path) -OutputPath $out -Redact:$redact
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
        try { $names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
        $wanted=@{BuildSummary=2;BuildFolders=8;BuildProcesses=5;BuildMembers=15;BuildOmissions=2}
        if ($redact) {
            Confirm-Build (!($names -match '^Build')) 'private workbook omits labels, members and lists'
            continue
        }
        foreach ($sheet in $wanted.Keys) {
            $number=[array]::IndexOf($names,$sheet)+1
            Confirm-Build ($number -gt 0) "include $sheet"
            $reader=[IO.StreamReader]::new($archive.GetEntry("xl/worksheets/sheet$number.xml").Open())
            try { $rows=([xml]$reader.ReadToEnd()).worksheet.sheetData.row } finally { $reader.Dispose() }
            Confirm-Build ($rows.Count -eq 1+2*$wanted[$sheet] -and $rows[1].c[-1].v -eq '1' -and $rows[-1].c[-1].v -eq '2') "preserve submitted identities $sheet"
            if ($sheet -eq 'BuildFolders') {
                Confirm-Build ($rows[1].InnerText -match 'scratch' -and $rows[1].InnerText -match '11\.3' -and $rows[1].InnerText -notmatch 'INJECTED') 'folder workbook uses calculated values'
            }
        }
    } finally { $archive.Dispose() }
}
Write-Host "[PASS] $checks developer folder and process cost checks."
