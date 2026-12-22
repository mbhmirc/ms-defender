#Requires -Version 5.1
# Serialised timestamps and journal day stamps must not depend on the host culture.
# fi-FI and da-DK use '.' as the time separator. th-TH and ar-SA use other calendars.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$checks=[Collections.Generic.List[string]]::new()
$failures=[Collections.Generic.List[string]]::new()
function Check-Culture([bool]$Pass,[string]$Test) {
    if ($Pass) { $checks.Add($Test) } else { $failures.Add($Test) }
}

# Source scan: no date format may be applied with the current culture.
$self=[IO.Path]::GetFileName($PSCommandPath)
$tokens='(?:yyyy|yy|HH|hh|MM|dd|mm|ss|fff)'
$rules=@(
    @{Name='ToString with a date format and no culture';Pattern="\.ToString\(\s*'[^']*$tokens[^']*'\s*\)"}
    @{Name='ToString with a date format and no culture';Pattern="\.ToString\(\s*""[^""]*$tokens[^""]*""\s*\)"}
    @{Name='Get-Date -Format';Pattern='Get-Date\s+-U?Format\b'}
    @{Name='composite date format';Pattern="\{\d+:[^}]*$tokens[^}]*\}"}
)
$violations=[Collections.Generic.List[string]]::new()
Push-Location -LiteralPath $root
try { $files=@(git ls-files -- '*.ps1' '*.psm1' '*.cs') } finally { Pop-Location }
if ($LASTEXITCODE -or $files.Count -lt 10) { throw 'Could not list tracked source files.' }
foreach ($relative in $files) {
    if ([IO.Path]::GetFileName($relative) -eq $self) { continue }
    $number=0
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root $relative))) {
        $number++
        foreach ($rule in $rules) {
            if ($line -match $rule.Pattern) { $violations.Add("${relative}:$number $($rule.Name)") }
        }
    }
}
if ($violations.Count) { Write-Host ($violations -join [Environment]::NewLine) }
Check-Culture ($violations.Count -eq 0) "culture-free date formats in source ($($violations.Count) found)"

Import-Module (Join-Path $root 'MSDefender/MSDefender.psd1') -Force
$work=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('defender-culture-'+[guid]::NewGuid().ToString('N')))).FullName
$thread=[Threading.Thread]::CurrentThread
$saved=$thread.CurrentCulture
try {
    foreach ($name in 'fi-FI','da-DK','th-TH','ar-SA') {
        $culture=[Globalization.CultureInfo]::GetCultureInfo($name)
        $thread.CurrentCulture=$culture
        $result=& (Get-Module MSDefender) {
            param([string]$Work,[string]$Name)
            $out=[ordered]@{}
            $invariant=[Globalization.CultureInfo]::InvariantCulture
            $out.Probe=[datetime]::new(2026,3,10).ToString('yyyy')
            # F24: StartTimeLocal must parse in the dashboard on every host.
            $stamp=[datetimeoffset]::Parse('2026-03-10T14:32:18Z',$invariant).ToFileTime()
            $out.Local=Convert-FileTimeValueToLocalText $stamp
            $out.Expected=[DateTime]::FromFileTimeUtc($stamp).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss',$invariant)
            # F25: retention and export compare Gregorian day stamps.
            $dir=[IO.Directory]::CreateDirectory((Join-Path $Work $Name)).FullName
            $folder=[IO.Directory]::CreateDirectory((Join-Path $dir 'DefenderHistory')).FullName
            $prefix='DefenderResource_'+[Environment]::MachineName+'_'
            $at=[datetimeoffset]::Parse('2026-03-10T09:00:00Z',$invariant).ToUnixTimeMilliseconds()
            foreach ($day in '20260101','20260305','20260310','20261399') {
                $line='{"AtMs":'+[string]($at-60000)+',"IntervalSeconds":5,"DefenderCpu":4}'
                [IO.File]::WriteAllText((Join-Path $folder ($prefix+$day+'_'+('c'*32)+'.jsonl')),$line+"`n")
            }
            $script:cultureSampleAt=$at
            function Get-MsDefenderResourceSample { param([switch]$Detail,[switch]$IncludeProcesses)
                [pscustomobject]@{AtMs=$script:cultureSampleAt;DefenderCpu=3;HostCpu=10;HostRam=40;DefenderMiB=100}
            }
            $null=Watch-MsDefenderPerformance -IntervalSeconds 1 -DurationSeconds 1 -HistoryDirectory $dir -RetentionDays 7 -WarningAction SilentlyContinue
            $out.Journals=@(Get-ChildItem -LiteralPath $folder -File -Filter '*.jsonl' | ForEach-Object { $_.Name.Substring($prefix.Length,8) } | Sort-Object -Unique)
            $since=[datetimeoffset]::Parse('2026-03-10T00:00:00Z',$invariant)
            $export=Export-MsDefenderHistory -HistoryDirectory $dir -Since $since -Until $since.AddDays(1) -MaxPoints 5000 -WarningAction SilentlyContinue
            $report=Read-DefenderReport $export.JsonReport
            $out.Exported=[int]$report.ResourceSummary.Count
            $out.GeneratedAt=[string]$report.ReportMetadata.GeneratedAt
            [pscustomobject]$out
        } $work $name
        if ($name -in 'th-TH','ar-SA') { Check-Culture ($result.Probe -ne '2026') "$name calendar is active in the test" }
        Check-Culture ($result.Local -ceq $result.Expected -and $result.Local -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$') "$name StartTimeLocal is invariant"
        Check-Culture ((@($result.Journals) -join ',') -ceq '20260305,20260310,20261399') "$name retention keeps current and unparsed journals"
        Check-Culture ($result.Exported -eq 2) "$name export selects Gregorian day stamps"
        Check-Culture ($result.GeneratedAt -match '^2026-03-10 \d\d:\d\d:\d\d UTC$') "$name history GeneratedAt is invariant"
    }
} finally {
    $thread.CurrentCulture=$saved
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures.Count) { throw ("Invariant culture failed for " + ($failures -join '; ')) }
Write-Host "[PASS] $($checks.Count) invariant culture checks."
