# Contributing

Read [AGENTS.md](AGENTS.md) first.  It holds the validation rules for this repository, and they apply to people and coding agents alike.  The [evidence matrix](docs/peer-review.md) shows what has been tested and what remains open.

## Ground rules

- **Windows PowerShell 5.1 and PowerShell 7.**  Every script and module file must run in both.  Do not use the ternary operator, `??`, `?.`, the `&&` and `||` pipeline chain operators or `ConvertFrom-Json -AsHashtable`.  C# passed to `Add-Type` must not use features newer than C# 5, because Windows PowerShell 5.1 compiles it with the .NET Framework compiler.
- **Offline HTML.**  The dashboard must work from a local file with no server, CDN or network request.
- **Synthetic fixtures only.**  Committed fixtures, screenshots and demos must use invented data.  Never commit host names, user names, paths, tenant identifiers or anything else taken from a real machine.
- **Keep evidence local.**  Real recordings, ETL files, support CABs, Client Analyzer results, event logs and generated reports stay on the machine that produced them, outside the checkout and synced folders.  In issues and pull requests, report only aggregate counts and test outcomes.
- **Small, focused pull requests.**  Change one thing at a time, match the surrounding style and avoid unrelated reformatting.  Keep source files ASCII.
- **Tests first.**  Add or extend an offline test that fails before the change and passes after it.  Add a new `tests/Test-*.ps1` script to `tests/Invoke-OfflineChecks.ps1` and to one of the two lists in `tests/Invoke-PortableChecks.ps1`.
- **Documentation.**  Update the README, the [field guide](docs/field-guide.md) and [CHANGELOG.md](CHANGELOG.md) when behaviour changes.  Regenerate the redacted `docs/demo.html` if the embedded dashboard changes.

## Run the offline checks

Run the gate from the repository root in both editions.  It needs no administrator rights or live recording.  It writes its results to `tests\results`, which Git ignores.

```powershell
pwsh -NoProfile -File .\tests\Invoke-OfflineChecks.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-OfflineChecks.ps1
```

Off Windows, the portable list runs the offline tests that need no Windows facility.  CI runs it on Ubuntu.  It does not replace the gate on Windows.

```powershell
pwsh -NoProfile -File tests/Invoke-PortableChecks.ps1
```

The browser test needs Python, installed Chrome and the packages pinned by hash in [`tests/requirements.txt`](tests/requirements.txt).  CI installs them on the Python version named in [the CI workflow](.github/workflows/ci.yml).  Run the test after the offline checks, which create its fixtures.  To change a package version, edit `tests/requirements.in` and regenerate `tests/requirements.txt` with the command in its header.

```powershell
python -m pip install --require-hashes -r tests/requirements.txt
python tests/test_dashboard.py --fixtures tests/results/ci
```

## Live Windows tests

Follow [the Windows validation guide](docs/windows-validation.md) and state which machine ran the tests.  Report generator activity, timed file attribution, custom scan completion and detection response separately.

The EICAR test is opt-in and can raise real alerts.  `defender-test.ps1`, `defender-validation-loop.ps1`, their module commands `Test-MsDefenderPerformanceAudit` and `Invoke-MsDefenderValidationLoop`, and `-ValidateExclusions` temporarily change Defender exclusions.  Run them only in an approved lab.  They are not part of the read-only checks.
