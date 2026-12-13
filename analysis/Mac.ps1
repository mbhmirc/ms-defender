# macOS ps provides CPU per logical core and RSS in KiB. No changes to mdatp.
function ConvertFrom-MacProcessSample {
    param([string[]]$Lines,[int]$Cores,[long]$AtMs,[switch]$Detail)
    $processes=@(foreach ($line in $Lines) {
        if ($line -notmatch '^\s*(\d+(?:[.,]\d+)?)\s+(\d+)\s+(.+)$') { continue }
        $cpu=[double]::Parse($Matches[1].Replace(',','.'),[cultureinfo]::InvariantCulture)
        $size=[double]$Matches[2]*1KB
        $name=($Matches[3].Trim() -split '/')[-1]
        [pscustomobject]@{Name=$name;PercentProcessorTime=$cpu;WorkingSet=$size;IOReadBytesPersec=$null;IOWriteBytesPersec=$null}
    })
    if (-not $processes.Count) { throw 'No readable macOS process statistics.' }
    $total=($processes | Measure-Object PercentProcessorTime -Sum).Sum
    $sample=ConvertTo-DefenderSample -AtMs $AtMs -Cores $Cores -Cpu ($total/$Cores) -Memory $null -Processes $processes -Detail:$Detail -Mac
    $sample
}

function Get-MacDefenderSample {
    param([switch]$Detail)
    $lines=@(& /bin/ps -axo 'pcpu=,rss=,comm=')
    if ($LASTEXITCODE) { throw 'macOS process statistics are unavailable.' }
    $cores=[int](& /usr/sbin/sysctl -n hw.logicalcpu)
    if ($LASTEXITCODE -or $cores -lt 1) { throw 'Cannot determine physical host capacity.' }
    ConvertFrom-MacProcessSample $lines $cores ([datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()) -Detail:$Detail
}
