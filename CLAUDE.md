# CLAUDE.md - Sentinel Project Context

## 1. Project Vision
Sentinel is a **Policy-Enforced Delivery Control Plane**. 
It runs security scanners, judges their findings against a policy, and writes the decisions down as **Policy Decision Records (PDR)** in a signed evidence bundle that can be checked again later.

**Target Audience:** High-Assurance Swiss Industries (FinTech, Pharma, Defense).

## 2. Tech Stack (Strict Version)
- **Language:** Python 3.12+ (Typed, Strict Mode)
- **CLI Framework:** Typer (with `rich` for UI)
- **Configuration:** Pydantic models + `sentinel.yaml`
- **Testing:** Pytest + Pytest-Mock
- **Linter:** Ruff (enforce PEP8)
- **Types:** mypy, strict, on `src/`
- **Infrastructure:** Terraform, AWS (only the optional evidence store)

Before finishing a change: `ruff check . && mypy && pytest`. For a change in `infra/`, or to the workflow steps that use the store, also `docker compose --file infra/test/compose.yml run --rm workflow`, then `down --volumes`.

## 3. Architecture Rules (Non-Negotiable)

### Rule A: The "Secure Execution" Contract
* **No Raw Subprocesses:** All external tool execution MUST occur via the `sentinel.core.executor` module.
* **Interface:** The executor must implement a Protocol (Interface) to allow mocking.
* **Result Object:** Every execution returns a strict `ExecutionResult` containing the `stdout`, `stderr`, `exit_code`, and a **SHA256 hash** of the output, byte for byte. A missing tool or a timeout is a result too (exit code 127 / 124), never an exception.
* **Clean working folder:** Scanners run in a temporary folder that holds only the policy files, never in the scanned folder. Scanners read settings from their working folder, and from environment variables, which are therefore filtered (`scanner_environment`).

### Rule B: The "Policy Decision Record" (PDR)
Sentinel does not just "scan." It generates PDRs.
* The fields are defined, with their meaning, in `models/pdr.py`. None has a default.
* `decision`: "PASS" | "FAIL" | "WARNING_ACCEPTED", from the parsed findings and the policy. The exit code only tells "ran" from "broke", and broke is FAIL.
* Accepted findings give WARNING_ACCEPTED, never PASS, and the record names who accepted each one and why.
* `judge()` in `core/pdr_factory.py` is a pure function: `sentinel verify` runs it again on the bundle. Anything a decision depends on must therefore be in the bundle.
* **Fail closed:** output that is not clearly a complete, clean report is a FAIL. Unknown severity counts as over the threshold.
* **Nothing checked is not a pass:** dependencies that no scanner read are a finding (`unscanned-dependencies`), and so are a folder that Trivy never enters (`unscanned-folder`), source code of which a code scanner read no file at all (`unscanned-source`), a Python file whose first statement semgrep can miss (`byte-order-mark`), and text in UTF-16, in which Trivy finds no secrets (`utf-16-text`); other gaps are notes.

### Rule C: Evidence Bundle Structure
The `evidence.zip` must follow this structure:

/
├── manifest.json                  # Root of Trust (hash of every file except the next two) and verdict
├── signature.cosign-bundle.json   # Cosign 3 bundle over manifest.json (if signed); no other format
├── signing_status.json            # Information only; `verify` does not trust it
├── pdr/                           # Policy Decision Records
│   └── pdr-semgrep.json
├── raw/                           # Raw tool outputs (The "Evidence")
│   ├── inventory.json             # What there was to check, listed by Sentinel, not by a scanner
│   ├── semgrep-output.json
│   ├── trivy-database.json        # How old its vulnerability data was (only scanners that have any)
│   └── semgrep-stderr.txt
└── policy/                        # The policy files that judged
    ├── sentinel.yaml
    └── .semgrep.yml

### Rule D: Configuration
Scanners and the policy (thresholds, accepted risks, VEX) are defined in sentinel.yaml. Unknown keys are errors.

Pre-Flight Check: `scan` and `verify-env` check that the scanners in sentinel.yaml and the signing tool are in $PATH. `verify` needs only cosign, and only for signed bundles; `admit` always needs it.

### Rule E: Policy authority
Code that is being judged must not influence how it is judged. In CI, Sentinel, `sentinel.yaml` and the rule files come from the base branch (`--policy-from`), and a job that runs pull request code never holds a signing token. A job that starts an image starts only the digest that `sentinel admit` let in, and can neither sign nor log in anywhere. A new scanner needs a check for settings files and ignore comments it would obey in the scanned code.

## 4. Module map
| Module | Job |
| :--- | :--- |
| `core/policy.py` | Reads the policy files once, hashes them |
| `core/orchestrator.py`, `core/executor.py` | Run the scanners |
| `core/parsers/` | Scanner report → findings, or an error |
| `core/inventory.py` | Lists what there is to check; which of it did no scanner read? |
| `core/pdr_factory.py` | `judge()`: findings + policy → decision; builds the PDR |
| `core/vex.py` | Does an OpenVEX statement excuse this finding? |
| `core/bundler.py` | Manifest, signature, zip |
| `core/verifier.py` | Checks a bundle and judges it again |
| `core/statement.py` | Bundle → the statement that is signed about an image built from that code |
| `core/admission.py` | Does this bundle belong to this image? For `sentinel admit`, which must fail closed |
| `core/report.py` | Bundle → Markdown for people. Text from the bundle only ever goes into `_code()` |

`tests/redteam/` attacks the real CLI with fake scanners, and runs the scripts of `deploy.yml`. Fix the code, not those tests.

`infra/` is the evidence store, in Terraform. Each role has one permission and is bound to one workflow file on `main`. moto, the imitation of AWS that tests it, ignores conditions and trust policies, so `infra/test/check.py` must look at those itself.

`demo/` is a tiny web app, so that there is something to deploy. It has no dependencies, because the gate judges it together with Sentinel.
