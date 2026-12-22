#Requires -Version 5.1
# The timestamp fallback only runs on PowerShell 7.0 to 7.4. Compile the same
# source on any later edition and run it directly on synthetic text.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($PSVersionTable.PSVersion.Major -lt 7) {
    Write-Host '[SKIP] Windows PowerShell keeps JSON timestamps as text and has no System.Text.Json fallback.'
    return
}
if (!('DefenderEvidence.LiteralReportText' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot '../dashboard/LiteralReportText.cs') -ErrorAction Stop
}
$checks=0
function Confirm-Literal([bool]$Pass,[string]$Label) {
    if (!$Pass) {throw "Literal report text failed for $Label"}
    $script:checks++
}
function Restore-Literal([string]$Text) {
    # Without -DateKind this is the conversion the older editions perform.
    $value=ConvertFrom-Json -InputObject $Text
    [DefenderEvidence.LiteralReportText]::Restore($value,$Text)
    return ,$value
}
$text='{"At":"2026-03-01T09:00:00.1234567+05:30","Zero":"2026-03-01T09:00:00Z","Plain":"build","Empty":null,"Flag":true,"Count":9007199254740993,"Share":0.5,'+
    '"Nested":{"At":"2020-01-02T03:04:05Z"},"Rows":["2021-01-02T03:04:05.10Z",{"At":"2022-01-02T03:04:05-08:00"},["2023-01-02T03:04:05Z"],7],"None":[]}'
$plain=ConvertFrom-Json -InputObject $text
Confirm-Literal ($plain.At -is [datetime] -and $plain.Rows[0] -is [datetime]) 'the converted input that needs repair'
$value=Restore-Literal $text
Confirm-Literal ($value.At -ceq '2026-03-01T09:00:00.1234567+05:30' -and $value.Zero -ceq '2026-03-01T09:00:00Z') 'zone and precision'
Confirm-Literal ($value.Nested.At -ceq '2020-01-02T03:04:05Z') 'nested object'
Confirm-Literal ($value.Rows[0] -ceq '2021-01-02T03:04:05.10Z' -and $value.Rows[1].At -ceq '2022-01-02T03:04:05-08:00' -and
    $value.Rows[2][0] -ceq '2023-01-02T03:04:05Z') 'array entries'
Confirm-Literal ($value.Plain -ceq 'build' -and $null -eq $value.Empty -and $value.Flag -eq $true -and $value.Count -is [long] -and
    $value.Count -eq 9007199254740993 -and $value.Share -eq 0.5 -and $value.Rows[3] -eq 7 -and $value.None.Count -eq 0) 'other values unchanged'
foreach ($case in @(
    @('shadowed object','{"a":{"d":"2020-01-01T00:00:00Z"},"a":{"d":"2021-01-01T00:00:00Z"}}'),
    @('timestamp','{"d":"2020-01-01T00:00:00Z","d":"2021-01-01T00:00:00Z"}'),
    @('object replaced by a number','{"a":{"d":"2020-01-01T00:00:00Z"},"a":1}'),
    @('text','{"a":"one","a":"two"}'),
    @('array','{"a":["2020-01-01T00:00:00Z"],"a":["2021-01-01T00:00:00Z"]}'),
    @('nested row','{"Rows":[{"n":1,"n":2}]}'),
    @('escaped name','{"a":1,"\u0061":2}')
)) {
    $why=''
    try { $null=Restore-Literal $case[1] } catch { $why=$_.Exception.Message }
    Confirm-Literal ($why -like '*Repeated report property*') "duplicate $($case[0])"
}
$same=Restore-Literal '{"a":{"n":1},"b":{"n":2},"Rows":[{"n":1},{"n":2}]}'
Confirm-Literal ($same.b.n -eq 2 -and $same.Rows[1].n -eq 2) 'the same name in separate objects'
Write-Host "[PASS] $checks literal timestamp and duplicate key checks."
