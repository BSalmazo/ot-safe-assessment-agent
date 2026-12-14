# Security research

Use **Security Research** to look up a public CVE in the local cache or choose **Query official feed**. In the CLI, `otsafe research CVE-2024-12345 --source nvd` uses the cache. Add `--online` for an explicit public query. The NVD, CVE Services, CISA KEV and FIRST EPSS adapters use fixed official endpoints. The only variable sent is a validated public CVE reference. The cache uses a 24-hour lifetime, bounded responses and per-source rate limiting, and distinguishes cached, stale, unavailable and missing records.

`otsafe research-import productcert FILE --reference URL` imports local Siemens ProductCERT CSAF. `cisa_ics` and `vendor` accept normalized CSAF from permitted HTTPS origins. The importer records a digest and declared source URL. Vendor PDF and HTML documents require offline curation.

An advisory candidate requires evidence of the affected product, hardware revision or firmware. KEV and EPSS add public vulnerability context. The Siemens evaluator correlates normalized model, MLFB, hardware revision and firmware evidence. Reports distinguish advisory references, applicability candidates and confirmed findings.
