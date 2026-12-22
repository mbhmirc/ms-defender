# Saved Windows Client Analyzer output. The dictionary lives only for one
# import. Neither the URI nor its hash is emitted, looked up or fetched.
function New-AnalyzerConnectivity([ValidateRange(1,10000)][int]$RowLimit=10000) {
    [pscustomobject]@{
        Aliases=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        Tests=[Collections.Generic.List[object]]::new()
        Attempts=[Collections.Generic.List[object]]::new()
        Certificates=[Collections.Generic.List[object]]::new()
        SecurityCenter=[Collections.Generic.List[object]]::new()
        RowLimit=$RowLimit;Remaining=$RowLimit;Rejected=0;Limited=$false
    }
}

function Get-AnalyzerTarget($State,[string]$Address) {
    $uri=$null
    if ($Address.Length -gt 2048 -or $Address -notmatch '\Ahttps?://[^\s\\@<>"\x00-\x1f]+\z' -or
        -not [uri]::TryCreate($Address,[UriKind]::Absolute,[ref]$uri) -or
        -not $uri.Host -or $uri.UserInfo) { $State.Rejected++;return }
    # A valid address always precedes a new row. Do not name one that is dropped.
    if ($State.Remaining -le 0) { return '' }
    if (-not $State.Aliases.ContainsKey($Address)) {
        $State.Aliases[$Address]='Target '+($State.Aliases.Count+1)
    }
    $State.Aliases[$Address]
}

function Read-AnalyzerConnectivity($State,[string]$Path,[string]$SourceFile,[string]$SourceHash) {
    $leaf=[IO.Path]::GetFileName($Path)
    if ($leaf -notin 'MDEClientAnalyzer.txt','MDEClientAnalyzer_User.txt','MDEClientAnalyzerResult.txt','URLCheckLog.txt') { return }
    $defaultContext=if ($leaf -eq 'MDEClientAnalyzer_User.txt') {'User log'} else {'Unspecified'}
    $context=$defaultContext
    $methods=@{
        'Default proxy'='Default proxy';'Proxy auto discovery (WPAD)'='WPAD';'Proxy disabled'='Proxy disabled'
        'Named proxy'='Named proxy';'Command line proxy'='Command line proxy'
    }
    $health=@{GOOD='Good';NOTMONITORED='Not monitored';POOR='Poor';SNOOZE='Snooze';UNKNOWN='Unknown'}
    $section=''
    $test=$null
    $lineNumber=0
    $chars=0
    $complete=$true
    $reader=Open-DefenderText $Path
    try {
        while ($null -ne ($raw=$reader.ReadLine())) {
            $lineNumber++
            $chars+=$raw.Length
            if ($lineNumber -gt 250000 -or $chars -gt 8MB) { $State.Limited=$true;$complete=$false;break }
            if ($raw.Length -gt 4096 -or $raw.IndexOf([char]0) -ge 0) {
                if ($test) { $State.Rejected++ }
                $test=$null
                continue
            }
            $line=$raw.Trim()
            if (-not $line) { continue }
            if ($line -match '^#{3,}') {
                $test=$null
                $context=$defaultContext
                $section=if ($line -match '^#+\s*Windows Security Center checks\s*#+$') {'Health'}
                    elseif ($line -match '^#+\s*MDE certificate chain validation\s*#+$') {'Certificates'} else {''}
                continue
            }
            if ($line -match '^Connectivity output,\s*running as (System|User):$') {
                $context=if ($Matches[1] -eq 'System') {'System'} else {'User'}
                $section=''
                $test=$null
                continue
            }
            if ($line -match '^Testing URL\s*:\s*(.*)$') {
                $address=$Matches[1]
                $section=''
                $test=$null
                $target=Get-AnalyzerTarget $State $address
                if ($null -eq $target) {continue}
                if (-not $target) { $State.Limited=$true;$complete=$false;break }
                $test=[pscustomobject]@{
                    Test=($State.Tests.Count+1);Target=$target;Context=$context
                    SourceFile=$SourceFile;SourceHash=$SourceHash;Line=$lineNumber
                    Methods=0;Succeeded200=0;Failed=0;Absent=0;Other=0;Status=$null
                }
                $State.Tests.Add($test)
                $State.Remaining--
                continue
            }
            if ($test -and $line -match '^([1-9])\s*-\s*([^:]{1,100}):\s*(.{0,1024})$') {
                if ($State.Remaining -le 0) { $State.Limited=$true;$complete=$false;break }
                $number=[int]$Matches[1]
                $key=$Matches[2].Trim()
                $message=$Matches[3].Trim()
                $method=$methods[$key]
                $code=$null
                $outcome='Other'
                if (-not $method) { $method='Unrecognised' }
                elseif ($message -match '^(Succeeded|Failed)\s*\((0x[0-9a-f]{1,8}|\d{1,10})\)$') {
                    $code=$Matches[2]
                    if ($Matches[1] -eq 'Failed') { $outcome='Failed' }
                    elseif ($code -eq '200') { $outcome='Succeeded200' }
                } elseif ($message -match "^Doesn't exist$" -or $message -eq 'Does not exist') { $outcome='Absent' }
                elseif ($message -eq 'Failed') { $outcome='Failed' }
                $test.Methods++
                $test.$outcome++
                $State.Attempts.Add([pscustomobject]@{
                    Test=$test.Test;Target=$test.Target;Context=$context;Number=$number;Method=$method
                    Outcome=if ($outcome -eq 'Succeeded200') {'Succeeded (200)'} else {$outcome}
                    Code=$code;Line=$lineNumber;SourceFile=$SourceFile;SourceHash=$SourceHash
                })
                $State.Remaining--
                if ($test.Methods -ge 9) { $test=$null }
                continue
            }
            $test=$null
            if ($section -eq 'Health' -and
                $line -match '^(Firewall|Auto-Update|Anti-Virus|Anti-Spyware|Internet Settings|User Account Control|WSC Service)\s*:\s*WSC_SECURITY_PROVIDER_HEALTH_(GOOD|NOTMONITORED|POOR|SNOOZE|UNKNOWN)$') {
                if ($State.Remaining -le 0) { $State.Limited=$true;$complete=$false;break }
                $State.SecurityCenter.Add([pscustomobject]@{
                    Area=$Matches[1];Health=$health[$Matches[2]]
                    Line=$lineNumber;SourceFile=$SourceFile;SourceHash=$SourceHash
                })
                $State.Remaining--
            }
            if ($section -eq 'Certificates') {
                $observation=if ($line -match '^The cert issuer for (\S+) is\s*:$') {'Issuer reported'}
                    elseif ($line -match '^The root issuer for (\S+) is\s*:$') {'Root reported'}
                    elseif ($line -match '^The root issuer for (\S+) was not detected$') {'Root missing'}
                    elseif ($line -match '^Failed to fetch root CA chain for (\S+) the CA issuer that was detected is:$') {'Chain fetch failed'}
                    elseif ($line -match '^Failed to check certificate issuer for (\S+)$') {'Issuer check failed'}
                    elseif ($line -match '^The issuer for (\S+) was fetched but was not expected\s*:$') {'Unexpected issuer'}
                    else {continue}
                $target=Get-AnalyzerTarget $State $Matches[1]
                if ($null -eq $target) {continue}
                if (-not $target) { $State.Limited=$true;$complete=$false;break }
                $State.Certificates.Add([pscustomobject]@{
                    Target=$target;Observation=$observation;Line=$lineNumber;SourceFile=$SourceFile;SourceHash=$SourceHash
                })
                $State.Remaining--
            }
        }
    } finally { $reader.Dispose() }
    $complete
}

function Complete-AnalyzerConnectivity($State) {
    if ($State.Remaining -eq $State.RowLimit -and -not $State.Limited -and -not $State.Rejected) {return $null}
    $with200=0
    foreach ($test in $State.Tests) {
        $test.Status=if ($test.Succeeded200) { $with200++;'200 recorded' }
            elseif (-not $test.Methods) {'No methods'}
            elseif ($test.Other) {'Review responses'}
            elseif ($test.Failed -eq $test.Methods) {'Failures only'}
            elseif ($test.Absent -eq $test.Methods) {'Methods absent'}
            else {'No 200 recorded'}
    }
    [pscustomobject]@{
        Targets=$State.Aliases.Count;With200=$with200;Rejected=$State.Rejected;Limited=$State.Limited;Limit=$State.RowLimit
        Tests=$State.Tests.ToArray();Attempts=$State.Attempts.ToArray()
        Certificates=$State.Certificates.ToArray();SecurityCenter=$State.SecurityCenter.ToArray()
    }
}
