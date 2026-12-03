# SOC Authentication Triage Lab

A defensive SOC analyst exercise using 15 synthetic authentication events. The Python detector correlates failed logins and subsequent successful logins by account and source IP. The case report shows how an analyst uses event IDs to reconstruct the timeline, assign priority, and decide what to verify.

## Run the lab

Use Python 3.11 or later. The lab uses the standard library and processes a local CSV. From the repo root, run these commands in PowerShell.

```powershell
py -3 detect.py data/authentication.csv
py -3 -m unittest discover -s tests -v
```

On macOS or Linux, substitute `python3` for `py -3`.

The default run reads 15 events and produces three alerts. See [expected JSON](evidence/expected-alerts.json) and the [incident report](docs/incident-report.md).

## Detection logic

| Rule | Condition | Priority |
| --- | --- | --- |
| AUTH-01 | A failure brings the count to five for the same account and source IP within the preceding five minutes, including both endpoints. | Medium |
| AUTH-02 | A successful login follows at least five failures for the same account and source IP within the preceding five minutes. | High |

Success clears the failure history for that account and source IP. Events are sorted by timestamp. Equal timestamps retain CSV order. Each alert carries the contributing event IDs. The CSV expects unique event IDs, offset-aware timestamps, user names, IP addresses, and outcomes of `failure` or `success`.

## Reproduce and tune

1. Run the default detector and locate the raw CSV rows for each alert. Explain why Maya produces zero alerts and Ren produces one.
2. Run `py -3 detect.py data/authentication.csv --threshold 4 --minutes 1`. The bundled fixture yields zero alerts at these settings. Explain the change by checking the timestamps and failure counts.
3. Copy the fixture. Add a single synthetic success for Ren at 09:10:30 UTC from the same IP with a fresh event ID. Run with the default settings. Confirm that Ren now generates an AUTH-02 alert at 09:10:30. Record your output and re-triage the case.
4. Commit your own investigation notes using [the portfolio guide](docs/portfolio.md). Keep the supplied fixture and baseline evidence so a reviewer can reproduce the original result.

## Scope

The thresholds are illustrative. Shared IPs, password typos, and stale credentials can produce similar signals. Grouping by account and IP can miss activity spread across different accounts or sources. The dataset carries no MFA, device, or session telemetry, so the alerts alone cannot establish account takeover.
