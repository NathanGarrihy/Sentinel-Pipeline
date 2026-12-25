Scanner reports for a small project at `/src`.

- `semgrep.json`, `trivy-secret.json`, `checkov.json`, `syft.json`: output of the real tools (semgrep 1.157.0,
  trivy 0.69.3, checkov 3.2.513, syft 1.42.3), shortened. The AWS key in it is made up.
- `trivy-vulnerabilities.json`: written by hand in trivy 0.69.3's format, because the vulnerability
  database could not be downloaded where these tests were written. Replace it with a real report.
