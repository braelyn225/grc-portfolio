# Host Security Audit Tool

An offline Python lab for assessing a host inventory against seven illustrative security baseline checks. It identifies failed and unknown checks separately and assigns remediation guidance.

## Run locally

Requires Python 3.10+ and uses only the standard library.

```bash
python audit.py sample_hosts.json audit_report.json
python -m unittest -v
```

See [sample inventory](sample_hosts.json) and [reproducible example report](example_report.json).

## Sample assessment

| Measure | Result |
|---|---:|
| Synthetic hosts | 3 |
| Checks | 21 |
| Passed | 12 |
| Failed | 6 |
| Unknown evidence | 3 |
| Pass rate (known checks only) | 66.7% |
| Evidence coverage | 85.7% |

Baseline checks cover firewall, disk encryption, administrative MFA, endpoint protection, audit logging, patch recency (30 days) and backup recency (7 days). The thresholds are invented practice criteria, not an official CIS benchmark.

## Analyst walkthrough

- LAB-SRV-02 has missing encryption, missing administrative MFA, and overdue patches. Verify control evidence and record owners and remediation due dates.
- LAB-WKS-03 has firewall and logging failures and a backup older than the practice threshold. Missing fields require evidence collection rather than an assumed pass.
- Update a copy of the synthetic inventory, rerun the tool, and compare the old and new reports. Preserve both as sample audit evidence.

## Limitations

The tool reads an inventory snapshot; it does not scan hosts or prove controls are implemented. Results depend on the quality of supplied evidence. This is an AI-assisted practice lab, not a production security audit.
