# AML Transaction Monitoring & Alert Prioritization | SAS

- SAS prototype on synthetic data covering 5 scenarios: structuring, large cash, pass-through, high-risk geography and velocity.
- Customers are scored on scenario hits, KYC risk rating and PEP status, then ranked HIGH / MEDIUM / LOW.
- Detection rate and false positives are validated against seeded cases to support threshold tuning.
- Produces an Excel alert report and SAR-style case narratives.

Tools: SAS (Base, PROC SQL, ODS)
Run: open aml_monitoring.sas in SAS Studio, set outpath, run all.
