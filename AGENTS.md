# Defender 2.0

This is the ms-defender PowerShell project.  Work from the repository root.  The module is in `MSDefender`, shared analysis lives under `analysis` and the standalone HTML uses `dashboard`.  Keep Windows PowerShell 5.1 and PowerShell 7 compatibility.  The HTML must work offline.

## Validation

- Check `git status -sb` and the current branch before editing.  Preserve any local work.
- On Windows, run `pwsh -NoProfile -File .\tests\Invoke-OfflineChecks.ps1` and `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-OfflineChecks.ps1`, as CI does.  The browser checks use `python tests/test_dashboard.py --fixtures tests/results/ci` with Chrome and the packages pinned in `tests/requirements.txt`, as CI installs them.
- Off Windows, run `pwsh -NoProfile -File tests/Invoke-PortableChecks.ps1`, as the Ubuntu job does.  It runs only the tests that need no Windows facility and does not replace the Windows checks.
- For live Windows testing, follow [the validation guide](docs/windows-validation.md).  State which machine ran the tests.  Keep generator activity, timed file attribution, custom scan completion and detection response separate in the results.
- The EICAR test is opt-in and may raise alerts.  The legacy `defender-test.ps1` and `defender-validation-loop.ps1`, their module commands `Test-MsDefenderPerformanceAudit` and `Invoke-MsDefenderValidationLoop`, and any `-ValidateExclusions` run (including `Invoke-MsDefenderPerformanceAudit` and `Invoke-MsDefenderSingleRun`) change exclusions.  None of them is part of the read-only policy checks.
- Keep real recordings, diagnostics, logs and support archives local.  Use synthetic data for committed fixtures and report only aggregate counts or test outcomes from endpoints.

See [the evidence matrix](docs/peer-review.md) for what has been tested and what remains open.  Regenerate the redacted `docs/demo.html` if the embedded dashboard changes.
