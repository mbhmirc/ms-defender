function Resolve-ScheduledStart {
    param(
        [Nullable[datetime]]$ExplicitStart,
        [string]$TimeOfDay,
        [bool]$ExplicitStartSpecified,
        [bool]$TimeOfDaySpecified
    )

    if ($ExplicitStartSpecified -and $TimeOfDaySpecified) {
        throw "Use either -StartAt or -StartAtTime, not both."
    }

    if ($TimeOfDaySpecified) {
        $parsedTime = [TimeSpan]::Zero
        if ($TimeOfDay -notmatch '^(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$' -or -not [TimeSpan]::TryParse($TimeOfDay, [Globalization.CultureInfo]::InvariantCulture, [ref]$parsedTime)) {
            throw "StartAtTime must be a valid local time such as 23:30 or 23:30:00."
        }

        $now = Get-Date
        $candidate = [datetime]::Today.Add($parsedTime)
        if ($candidate -le $now.AddSeconds(5)) {
            $candidate = $candidate.AddDays(1)
        }

        return [PSCustomObject]@{
            StartAt   = $candidate
            Mode      = 'TimeOfDay'
            InputText = $TimeOfDay
        }
    }

    if ($ExplicitStartSpecified) {
        # Comparisons and waits use local ticks, so a UTC value needs converting first.
        if ($ExplicitStart.Kind -eq [DateTimeKind]::Utc) { $ExplicitStart = $ExplicitStart.ToLocalTime() }
        if ($ExplicitStart -le (Get-Date).AddSeconds(5)) {
            throw "StartAt must be in the future. Use -StartAtTime for the next daily occurrence."
        }

        return [PSCustomObject]@{
            StartAt   = $ExplicitStart
            Mode      = 'DateTime'
            InputText = $ExplicitStart.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
    }

    return $null
}
