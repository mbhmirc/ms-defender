#Requires -Version 5.1
# Synthetic update logs only. No package is downloaded or applied.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('signature-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Signature([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Intelligence update evidence failed for $Name"}
    $checks.Add($Name)
}
$separator='-'*80
$digest='F'*64
$package='11111111-2222-3333-4444-555555555555'
$start='Start time: 2026-03-01 09:00:00Z'
$end='End time: 2026-03-01 09:00:12Z'
$success='MpSigStub successfully updated Microsoft Windows Defender (RS1+) using the AM BDD package.'
$fixture=@(
    $separator
    $start
    'Process: cafe.f00d'
    'Command: /stub 2.3.4.5 /payload 3.4.5.6 /MpWUStub /Path C:\Secret\private.bin'
    'Administrator: yes'
    'Version: 2.3.4.5'
    '============ ProductSearch ============'
    'Microsoft Windows Defender (RS1+):'
    'Status: Active'
    'ProductGUID: 66666666-7777-8888-9999-000000000000'
    "Engine: $digest 12.2.3.4"
    "AS delta VDM: $digest 1.2.3.9"
    'NIS engine:'
    '============ AccumulatePackages ============'
    'Path:*C:\Secret\package'
    '============ PackageDiscovery ============'
    'Package files discovered:'
    'Directory: C:\Secret\payload'
    "1.2.3.9_to_1.2.3.10_mpasdlta.vdm._p: $digest"
    ($package+':')
    'AM BDD:'
    'Engine: Not included'
    'AS delta VDM: 1.2.3.10'
    '============ PatchApplication ============'
    'Patched mpasdlta.vdm to 1.2.3.10'
    '============ Update ============'
    'Product name: Microsoft Windows Defender (RS1+)'
    'Package files:'
    'Directory: C:\Secret\payload'
    ($package+':')
    "1.2.3.9_to_1.2.3.10_mpasdlta.vdm._p: $digest"
    "mpasdlta.vdm: $digest 1.2.3.10"
    'SignatureLocation changed from C:\Secret\previous to C:\Secret\next'
    'Signatures updated from C:\Secret\payload'
    '============ ValidateUpdate ============'
    $success
    'Original:    Updated to:'
    'AS delta VDM: 1.2.3.9 1.2.3.10'
    'DeltaUpdateFailure set to 0'
    'BddUpdateFailure set to 0'
    $end
    $separator
)
$main=Join-Path $src 'MpSigStub.log'
$back=$main+'.bak'
$block=$fixture -join [Environment]::NewLine
$failed='MpSigStub failed to update Microsoft Windows Defender (RS1+). Error 0x80070005'
$historic=@(
    'MpSigStub successfully updated out of scope'
    $block.Replace($success,$failed).Replace('Failure set to 0','Failure set to 1')
    $block.Replace($success,'').Replace('AS delta VDM: 1.2.3.9 1.2.3.10','AS delta VDM: 1.2.3.9 1.2.3.1')
    $block.Replace($end,'End time: 2026-03-01 08:57:00Z')
    $block.Replace('BddUpdateFailure set to 0','BddUpdateFailure set to 1')
    $block.Replace($success,"$success`n$failed")
    $block.Replace('Status: Active',"Status: Active`nStatus: Inactive")
    $block.Replace('SignatureLocation changed from C:\Secret\previous to C:\Secret\next',('z'*8300))
    $block.Replace($success,'Command: MpSigStub successfully updated Microsoft Windows Defender (RS1+) using the AM BDD package.')
    $block.Replace($end,'').TrimEnd('-')
)
[IO.File]::WriteAllLines($main,$fixture,[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines($back,$historic,[Text.UnicodeEncoding]::new($false,$false))
$direct=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
Check-Signature ($null -ne $direct.PSObject.Properties['SignatureHistory']) 'detailed history available'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=Join-Path $dir 'fixture.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($src,$zip)
$import=Import-MsDefenderSupportBundle -Path $zip -OutputPath (Join-Path $dir 'bundle')
$saved=Get-Content -LiteralPath $import.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
foreach ($cab in $direct,$saved.CABIntelligence) {
    $h=$cab.SignatureHistory
    Check-Signature ($h.Sources.Count -eq 2 -and $h.Attempts.Count -eq 10) 'backup included and records cannot cross members'
    $source=@($h.Sources|Where-Object Copy -eq 'Current')[0]
    $archive=@($h.Sources|Where-Object Copy -eq 'Backup')[0]
    Check-Signature ($source.Sha256 -eq (Get-FileHash -LiteralPath $main).Hash -and $archive.Sha256 -eq (Get-FileHash -LiteralPath $back).Hash) 'source digest linked'
    $x=@($h.Attempts|Where-Object SourceId -eq $source.Id)[0]
    $y=@($h.Attempts|Where-Object SourceId -eq $archive.Id)
    Check-Signature ($x.StartLine -eq 2 -and $x.EndLine -eq 41 -and $x.Seconds -eq 12 -and $x.Outcome -eq 'Updated' -and $x.SuccessLine -eq 36) 'precise evidence and time'
    Check-Signature ($x.StartUtc -and $x.EndUtc -and $x.Administrator -eq 'Yes' -and $x.StubVersion -eq '2.3.4.5' -and $x.PayloadVersion -eq '3.4.5.6' -and $x.CommandStub -eq '2.3.4.5' -and $x.WindowsUpdateStub) 'allowlisted metadata'
    Check-Signature ($x.ProductStatus -eq 'Active' -and $x.ProductId -eq '66666666-7777-8888-9999-000000000000' -and $x.EngineVersion -eq '12.2.3.4') 'product snapshot'
    Check-Signature ($x.Package -eq 'AM BDD' -and $x.PackageId -eq $package -and $x.UpdateId -eq $package -and $x.ResultPackage -eq 'AM BDD' -and $x.LocationChanged -and $x.SignaturesUpdated) 'package, location and result'
    Check-Signature ($x.PhaseCount -eq 6 -and $x.Validated -eq 1 -and $x.Downgrades -eq 0 -and $x.Mismatches -eq 0 -and $x.DeltaFailure -eq 0 -and $x.BddFailure -eq 0) 'phase counts and flag scope'
    $items=@($h.Components|Where-Object AttemptId -eq $x.Id)
    $delta=@($items|Where-Object Component -eq 'AS delta VDM')[0]
    Check-Signature ($items.Count -eq 3 -and $delta.Installed -eq '1.2.3.9' -and $delta.Sha256 -eq $digest -and $delta.InventoryLine -eq 12 -and $delta.Target -eq '1.2.3.10') 'inventory with exact version labels'
    Check-Signature ($delta.Original -eq '1.2.3.9' -and $delta.Updated -eq '1.2.3.10' -and $delta.ValidationLine -eq 38 -and $delta.Change -eq 'Upgrade' -and -not $delta.Mismatch) 'compare numeric version components'
    $files=@($h.Files|Where-Object AttemptId -eq $x.Id)
    Check-Signature ($files.Count -eq 4 -and $files[0].Stage -eq 'PackageDiscovery' -and $files[0].FromVersion -eq '1.2.3.9' -and $files[0].ToVersion -eq '1.2.3.10' -and $files[0].Sha256 -eq $digest) 'discovered and applied files are distinct'
    Check-Signature ($files[1].Stage -eq 'PatchApplication' -and $files[1].Version -eq '1.2.3.10' -and $files[1].Name -eq 'mpasdlta.vdm' -and $files[3].Line -eq 32) 'patch evidence'
    Check-Signature ($y[0].Outcome -eq 'Failed' -and $y[0].ErrorCode -eq '0x80070005' -and $y[0].BddFailure -eq 1) 'failure marker and code'
    Check-Signature ($y[1].Outcome -eq 'Unconfirmed' -and $y[1].Downgrades -eq 1 -and $y[1].Mismatches -eq 1) 'zero flags do not imply success and disagreement stays visible'
    Check-Signature ($y[2].Outcome -eq 'Incomplete' -and $null -eq $y[2].Seconds -and $y[2].ClockIssue) 'backwards clock invalidates timing'
    Check-Signature ($y[3].Outcome -eq 'Conflict' -and $y[4].Outcome -eq 'Conflict' -and $y[5].Outcome -eq 'Conflict') 'contradictory status and repeated fields'
    Check-Signature ($y[6].Outcome -eq 'Incomplete' -and $archive.LongLines -eq 1) 'oversized record stays incomplete'
    Check-Signature ($y[7].Outcome -eq 'Unconfirmed' -and $y[8].Outcome -eq 'Incomplete' -and -not $y[8].EndLine) 'no inference from arguments or unfinished runs'
    Check-Signature ($h.Context.Count -eq 0 -and ($cab|ConvertTo-Json -Depth 20) -notmatch 'Secret|private.bin|cafe.f00d|/MpWUStub|zzz') 'keep paths and commands out of default history and legacy summary'
    Check-Signature ($cab.SignatureUpdateStub.ProductEngineVersion -eq '12.2.3.4' -and $cab.SignatureUpdateStub.StartTime -eq '2026-03-01 09:00:00Z') 'compatibility summary from one complete attempt'
}
$single=Import-MsDefenderSupportBundle -Path $main -OutputPath (Join-Path $dir 'single') -IncludeLogContext
$local=Get-Content -LiteralPath $single.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
$one=$local.CABIntelligence.SignatureHistory
Check-Signature ($one.Attempts.Count -eq 1 -and $one.Sources.Count -eq 1 -and $local.ReportMetadata.SourceSha256 -eq (Get-FileHash -LiteralPath $main).Hash) 'isolated single-log input'
Check-Signature ($one.Context.Count -ge 7 -and $one.Context[0].Text -eq 'Process: cafe.f00d' -and $one.Context[1].Text -match 'private.bin') 'explicit local context includes sensitive lines in order'
$dup=[IO.Directory]::CreateDirectory((Join-Path $src 'copy')).FullName
[IO.File]::Copy($main,(Join-Path $dup 'MpSigStub.log'))
$copies=(Get-MsDefenderCabIntelligence -ExtractedDirectory $src).SignatureHistory
Check-Signature ($copies.Attempts.Count -eq 10 -and $copies.Sources.Count -eq 3 -and @($copies.Sources|Where-Object DuplicateOf).Count -eq 1) 'retain byte-identical provenance without duplicate attempts'
# Exercise the line and attempt limits without opening additional shell sessions.
function Read-SyntheticSignatures([string]$Text,[bool]$Details=$false,[string]$Digest='') {
    $stream=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($Text))
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $reader=[DefenderEvidence.SignatureHistory]::new($Details)
        if (-not $Digest) {$Digest=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}
        $null=$reader.Read($stream,[Text.UTF8Encoding]::new($false,$true),'MpSigStub.log',$Digest)
        return $reader
    } finally { $sha.Dispose();$stream.Dispose() }
}
foreach ($marker in 'MpSigStub could not update Microsoft Windows Defender.','MpSigStub was unable to load files.','ERROR: package rejected','FAILURE: package rejected') {
    $fail=Read-SyntheticSignatures ($block.Replace($success,$marker))
    $both=Read-SyntheticSignatures ($block.Replace($success,"$success`n$marker"))
    Check-Signature ($fail.Attempts[0].Outcome -eq 'Failed' -and $fail.Sources[0].WarningLines -eq 1 -and $fail.Attempts[0].FailureLine -eq 36) 'explicit failure without an HRESULT'
    Check-Signature ($both.Attempts[0].Outcome -eq 'Conflict') 'independent failure marker invalidates a reported success'
}
$secret=$block.Replace('Process: cafe.f00d','Process: 0xDEADBEEF').Replace('C:\Secret','C:\failed\0xDEADBEEF')
$noCode=Read-SyntheticSignatures $secret
Check-Signature ($noCode.Sources[0].WarningLines -eq 0 -and $null -eq $noCode.Attempts[0].ErrorCode -and $noCode.Attempts[0].PayloadVersion -eq '3.4.5.6') 'raw context does not create warnings'
$keyLine=Read-SyntheticSignatures ($block.Replace($success,'ERROR: rejected -AccessKey 0xDEADBEEF hr=0x80070005'))
Check-Signature ($keyLine.Attempts[0].ErrorCode -eq '0x80070005' -and ($keyLine|ConvertTo-Json -Depth 10) -notmatch 'DEADBEEF') 'error code excludes hex credentials on diagnostic line'
foreach ($message in 'ERROR: cannot open C:\logs\batch;hr=0xDEADBEEF,part.txt hr=0x80070005',"ERROR: rejected -AccessKey 'prefix hr=0xDEADBEEF expired' hr=0x80070005",'WARNING: hr=0x80070005','Warning: hr=0x80070005') {
    $recheck=Read-SyntheticSignatures ($block.Replace($success,$message))
    Check-Signature ($recheck.Attempts[0].ErrorCode -eq '0x80070005' -and ($recheck|ConvertTo-Json -Depth 10) -notmatch 'DEADBEEF') 'opaque quoted and path tokens and consistent warning case'
}
$broken=Read-SyntheticSignatures ("Start time: 2026-03-08 01:42:00Z~Start time: $([char]0)bad~$success~End time: 2026-03-08 01:43:00Z".Replace('~',[char]10))
Check-Signature ($broken.Attempts.Count -eq 1 -and $broken.Attempts[0].Partial -and -not $broken.Attempts[0].SuccessLine -and -not $broken.Attempts[0].EndLine) 'damaged new record isolates subsequent signature results'
$realCode=Read-SyntheticSignatures ($secret.Replace($success,$failed))
Check-Signature ($realCode.Sources[0].WarningLines -eq 1 -and $realCode.Attempts[0].ErrorCode -eq '0x80070005' -and ($realCode|ConvertTo-Json -Depth 10) -notmatch 'DEADBEEF') 'hex command context cannot override a real error code or appear in the report'
$missing=$block.Replace('Microsoft Windows Defender (RS1+):','')
$wrong=Read-SyntheticSignatures ($missing.Replace('Product name: Microsoft Windows Defender (RS1+)','Product name: Microsoft Windows Defender (W6+)'))
Check-Signature ($wrong.Attempts[0].Outcome -eq 'Conflict' -and $wrong.Attempts[0].UpdateProduct -eq 'Microsoft Windows Defender (W6+)' -and $wrong.Attempts[0].ResultProduct -eq 'Microsoft Windows Defender (RS1+)') 'compare result with update product without initial inventory'
$repeat=Read-SyntheticSignatures ($missing.Replace('Product name: Microsoft Windows Defender (RS1+)',"Product name: Microsoft Windows Defender (RS1+)`nProduct name: Microsoft Windows Defender (W6+)"))
Check-Signature ($repeat.Attempts[0].Outcome -eq 'Conflict') 'repeated product name cannot hide a different target'
# Deliberately corrupt a late decoder block after a complete transaction.
$late=[byte[]]([Text.Encoding]::UTF8.GetBytes($block+("`n"*70000))+[byte]255)
$stream=[IO.MemoryStream]::new($late)
$sha=[Security.Cryptography.SHA256]::Create()
try {
    $reader=[DefenderEvidence.SignatureHistory]::new($false)
    $hash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')
    foreach ($name in 'MpSigStub.log','MpSigStub.log.bak') {
        $null=$reader.Read($stream,[Text.UTF8Encoding]::new($false,$true),$name,$hash)
    }
    Check-Signature ($reader.Sources[0].Status -eq 'Failed' -and $reader.Sources[1].DuplicateOf -eq 1 -and $reader.Attempts.Count -eq 1) 'do not double count a valid prefix of duplicate damaged logs'
} finally { $stream.Dispose();$sha.Dispose() }
$stale=Read-SyntheticSignatures $block $true ('0'*64)
Check-Signature ($stale.Sources[0].Status -eq 'Failed' -and -not $stale.Attempts.Count -and -not $stale.Context.Count) 'changed file between inventory and parsing'
$cr=Read-SyntheticSignatures ($fixture -join "`r")
Check-Signature ($cr.Attempts[0].EndLine -eq 41 -and $cr.Sources[0].Lines -eq 42) 'lone CR line numbering'
$edge=Read-SyntheticSignatures (("`n"*99999)+$block.Replace($separator,'').TrimStart())
Check-Signature ($edge.Sources[0].Status -eq 'Sampled' -and $edge.Sources[0].Lines -eq 100000 -and $edge.Attempts[0].Outcome -eq 'Incomplete') 'stop on the source line budget'
$attempts=Read-SyntheticSignatures (("$start`n$end`n")*4001)
Check-Signature ($attempts.Attempts.Count -eq 4000 -and $attempts.Sources[0].Limit -eq 'Attempt limit') 'bounded attempt count'
$hidden=Read-SyntheticSignatures ($block.Replace('Process: cafe.f00d',('Process: '+('q'*4100)))) $true
Check-Signature ($hidden.Sources[0].ContextOmitted -eq 1 -and $hidden.Attempts[0].Outcome -eq 'Updated') 'context byte limits do not remove structured records'
$badRecord=Read-SyntheticSignatures ($block.Replace('cafe.f00d',"caf`0e"))
Check-Signature ($badRecord.Sources[0].Malformed -eq 1 -and $badRecord.Attempts[0].Partial) 'NULs cannot turn damaged lines into trusted values'
foreach ($case in 'package','phase','inventory','wrongProduct','repeat','early') {
    $edit=switch ($case) {
        package {$block.Replace('using the AM BDD','using the AM BDE')}
        phase {$block.Replace($success,"============ Update ============`n$success")}
        inventory {$block.Replace('AS delta VDM: 1.2.3.9 1.2.3.10','AS delta VDM: 1.2.3.7 1.2.3.10')}
        wrongProduct {$block.Replace('Product name: Microsoft Windows Defender (RS1+)','Product name: Microsoft Windows Defender (W6+)')}
        repeat {$block.Replace($success,"$success`n$success")}
        early {$block.Replace($start,"$start`n$success").Replace("$success`nOriginal:","Original:").Replace("$success`r`nOriginal:","Original:")}
    }
    $review=Read-SyntheticSignatures $edit
    Check-Signature ($review.Attempts.Count -eq 1 -and $review.Attempts[0].Outcome -ne 'Updated') "conflict for $case"
}
$same=Read-SyntheticSignatures ($block.Replace("$digest 1.2.3.9","$digest 1.2.3.09").Replace("Original:    Updated to:","Original:    Updated to:`nEngine: 12.2.3.4 12.2.3.4"))
Check-Signature ($same.Attempts[0].Outcome -eq 'Updated' -and $same.Attempts[0].Validated -eq 2 -and -not $same.Attempts[0].Mismatches) 'equivalent numerical versions and stable components outside the package'
$skew=Read-SyntheticSignatures ($block.Replace("Original:    Updated to:","Original:    Updated to:`nEngine: 12.2.3.4 12.2.3.6"))
Check-Signature ($skew.Attempts[0].Outcome -eq 'Conflict') 'unlisted component changes remain visible'
$module=Get-Module MSDefender
$reader=[DefenderEvidence.SignatureHistory]::new($false)
$absent=[pscustomobject]@{File='MpSigStub.log';Sha256='A'*64;Location=(Join-Path $dir 'missing.txt')}
$null=& $module { param($r,$item) try { Read-DefenderDiagnosticLog $r $item } catch {} } $reader $absent
Check-Signature ($reader.Sources.Count -eq 1 -and $reader.Sources[0].Status -eq 'Failed' -and -not $reader.Sources[0].Verified) 'unavailable file retains a failed unverified source'
$raw=[IO.File]::ReadAllText($single.JsonReport)
$null=& $module {param($inputText) ConvertFrom-DefenderReportJson $inputText 'synthetic log'} $raw
foreach ($tamper in 'hidden','mislabel','relink','component','source','stage','line','secret','clock','timer','mismatch','invalidId','range','version','claim','miss','phaseGap','contextCollision','inventoryCollision','wrongHash','outerDigest','manifestDigest') {
    $old=ConvertFrom-Json -InputObject $raw
    $log=$old.CABIntelligence.SignatureHistory
    $a=$log.Attempts[0]
    switch ($tamper) {
        hidden {$log.IncludesContext=$false}
        mislabel {$a.Outcome='Failed'}
        relink {$a.SourceId=2}
        component {$log.Components[0].AttemptId=2}
        source {$log.Sources[0].Sha256='G'*64}
        stage {$log.Files[0].Stage='Not a phase'}
        line {$log.Files[0].Line=1}
        secret {$log.Context[0].Line=0}
        clock {$a.EndUtc='2026-03-01 08:00:00Z'}
        timer {$a.Seconds=9}
        mismatch {$a.Mismatches=1}
        invalidId {$a.Id=2}
        range {$a.SuccessLine=122}
        version {$log.Components[1].Updated='1.2.3.8'}
        claim {$a.SuccessLine=$null}
        wrongHash {$log.Sources[0].Sha256='A'*64}
        outerDigest {$old.ReportMetadata.SourceSha256='A'*64}
        manifestDigest {$old.CABIntelligence.Manifest.Files[0].Sha256='A'*64}
        phaseGap {$a.SuccessLine=$a.StartLine+1}
        contextCollision {$a.SuccessLine=$log.Context[1].Line}
        inventoryCollision {$a.SuccessLine=$log.Components[0].InventoryLine}
        miss {$log.Context[0].PSObject.Properties.Remove('Text')}
    }
    $changed=ConvertTo-Json -InputObject $old -Depth 30 -Compress
    $rejected=$false
    try { $null=& $module {param($t) ConvertFrom-DefenderReportJson $t 'synthetic log'} $changed }
    catch { $rejected=$_.Exception.Message -like '*Invalid signature history*' }
    Check-Signature $rejected "reject forged history $tamper"
}
Copy-Item -LiteralPath $single.JsonReport -Destination (Join-Path $OutputRoot 'signature-details.json') -Force
Copy-Item -LiteralPath $import.HtmlReport -Destination (Join-Path $OutputRoot 'signature.html') -Force
Copy-Item -LiteralPath $single.HtmlReport -Destination (Join-Path $OutputRoot 'signature-details.html') -Force
Write-Host "[PASS] $($checks.Count) signature history, attribution, recovery and privacy checks."
