Scanner reports for small projects, at `/src` unless noted.

- `semgrep.json`, `trivy-secret.json`, `checkov.json`, `syft.json`: output of the real tools (semgrep 1.157.0,
  trivy 0.69.3, checkov 3.2.513, syft 1.42.3), shortened. The AWS key in it is made up.
- `trivy-vulnerabilities.json`: output of the real trivy 0.69.3 (Windows build), scanned on 2026-12-25
  with the vulnerability database of 2026-12-24. The project, at `../src`, was one `requirements.txt`
  with `PyYAML==5.3.1` and `requests==2.31.0`. The command was the one in `sentinel.yaml`:
  `trivy fs --format json --disable-telemetry --skip-version-check --secret-config .trivy-secrets.yml ../src`.
  Only `Description` (cut to 100 characters) and `References` (first link kept) were shortened.
  A newer database may list more CVEs: if you replace the report, change the tests, not the report.
