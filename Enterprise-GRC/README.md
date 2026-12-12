# Enterprise Cybersecurity Governance, Risk & Compliance Program

**Portfolio simulation.** Northwisp Relay is fictional. All evidence, audit procedures, findings and management decisions are simulated.

## Should the COO schedule the external audit?

Defer. Three findings remain open. A delayed account shutdown and an overdue processor review both carry critical risk. Recovery also missed its time limit despite a successful integrity check.

## Review path

1. Read [the decision brief](Audit-Readiness.pdf) for scope, policy, risk appetite and the management request.
2. Open [the analyst workbook](GRC.xlsx). Compare initial and current scores in Risks. Trace the internal requirements in Tests to the individual observations in Evidence and assigned fixes in Actions.
3. Inspect the [synthetic evidence](Evidence.csv) and [follow-up log](Retest.csv). Run `python verify.py` with Python 3 from the extracted folder. The script uses only the standard library and checks the frozen CSV snapshot independently of Excel.
4. In a working copy, record new retests separately. Update action status and reassess likelihood and impact only after inspecting the new records. Regenerate CSV snapshots separately if the workbook changes.

## Analyst walkthrough

I compared five departure records with a four-hour limit. E05-03 took 19 hours, leaving a 15-hour excess access window. I escalated the exposure, requested session revocation and defined a five-exit retest. The case stays open until those records exist.

For F08, I checked the worst daily gap across all four log sources for seven consecutive days. All passed. I closed the finding but kept the risk high because a week provides limited assurance about peak loads.

## Portfolio description

Built a simulated SaaS audit readiness program spanning governance, supplier oversight, access management, monitoring, incident response and recovery. Evaluated 45 synthetic records against 13 internal controls, documented four findings and verified one remediation.

The [NIST CSF 2.0](https://doi.org/10.6028/NIST.CSWP.29) functions organize the case. Company-specific tests cover selected outcomes only.
