# Cloud IAM Assessment

An offline Python lab that reviews a synthetic AWS-style IAM snapshot for selected identity governance findings: root and console MFA, active access-key age, and broad Allow policy patterns.

## Run locally

Requires Python 3.10+ and uses only the standard library. No AWS account, SDK, network access, or credentials are required.

```bash
python iam_review.py sample_iam.json iam_report.json
python -m unittest -v
```

See [synthetic IAM snapshot](sample_iam.json) and [example report](example_report.json).

## Sample results

| Measure | Result |
|---|---:|
| Synthetic IAM users | 3 |
| Findings | 2 |
| Broad policy candidates requiring review | 1 |
| Passing checks | 3 |
| Not applicable | 2 |
| Policy statements without selected wildcard pattern | 2 |

### Analyst walkthrough

- LAB-Admin has a console password without MFA and an active access key older than the 90-day practice threshold.
- Its example policy includes Allow with wildcard actions and resources. This is flagged for manual review rather than asserted to be unrestricted effective access.
- In a real authorized environment, verify evidence, use the approved IAM assessment process, prefer short-lived role credentials, and narrow access after stakeholder review.

## Design and limitations

The tool checks selected normalized data and AWS-style policy statement patterns rather than connected AWS account state. It does not interpret full IAM evaluation logic (including SCPs, resource policies, boundaries, groups, roles, explicit denies, or all conditions). A `NO_PATTERN` result is not proof of least privilege. The 90-day threshold is a sample GRC rule, not a universal compliance requirement. Real access keys, tokens, account details, and production evidence are not included.

This is an AI-assisted educational starter lab. Modify the sample conditions, rerun the assessment, and explain the output as part of interview preparation.
