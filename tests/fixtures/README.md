Scanner reports for small projects, at `/src` unless noted.

- `semgrep.json`, `trivy-secret.json`, `checkov.json`, `syft.json`: output of the real tools (semgrep 1.157.0,
  trivy 0.69.3, checkov 3.2.513, syft 1.42.3), shortened. The AWS key in it is made up.
- `trivy-dependency-files.json`: output of the real trivy 0.69.3, not shortened, for five folders: `mixed`
  (`requirements.txt` with `packaging==24.0` and a bare `flask`), `uv` (`pyproject.toml` and `uv.lock`), `nolock` (only a
  `pyproject.toml`), `pom` (no dependencies) and `pom-no-version` (a dependency without a version). It shows what trivy
  leaves out without saying so: `flask`, and all of `nolock`.
- `trivy-more-ecosystems.json`: output of the real trivy 0.69.3 for small .NET, PHP, Ruby, Dart, Elixir, Swift, CocoaPods,
  Scala, Conan and conda projects, each in a folder with a lock file (`-lock`) and mostly also in one without (`-none`).
  Only the names and versions of the packages were kept. The folders without a lock file don't appear at all. Nor does
  `gems.locked`, nor, in `Directory.Packages.props`, the package `Viavar`, whose version was `$(V)`.
- `trivy-lock-files.json`: output of the real trivy 0.69.3 for projects whose lock files were made by the real uv, Poetry,
  npm, Yarn 1, pnpm 9, Bun and Cargo, all up to date. Only names, versions and relationships were kept. Trivy leaves
  packages out without saying so: `idna` in `uvmember` and `poetry2`, `fsevents` in `pnpm`, `itoa` and `cc` in `cargo`.
  (Trivy 0.77.0 lists `idna` and `itoa`; it still leaves out `fsevents` and `cc`.)
- `trivy-vulnerabilities.json`: output of the real trivy 0.69.3 (Windows build), scanned on 2026-12-25
  with the vulnerability database of 2026-12-24. The project, at `../src`, was one `requirements.txt`
  with `PyYAML==5.3.1` and `requests==2.31.0`. The command was the one in `sentinel.yaml`:
  `trivy fs --format json --disable-telemetry --skip-version-check --secret-config .trivy-secrets.yml ../src`.
  Only `Description` (cut to 100 characters) and `References` (first link kept) were shortened.
  A newer database may list more CVEs: if you replace the report, change the tests, not the report.
