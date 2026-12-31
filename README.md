# 🛡️ SENTINEL PIPELINE
**Policy-Enforced, Evidence-Producing Software Delivery**

Sentinel runs security scanners, judges their findings against a policy file, and blocks the release or lets it through. It writes down each decision, with the evidence and the policy behind it, in a bundle that can be signed and checked again later.

## 🛑 The Problem
CI pipelines often fail audits, and sometimes fail at security, because they:
* Run scans without recording the decision rationale. A scanner that exits 0 with ten criticals in its report looks like a pass.
* Block builds without preserving evidence for auditors.
* Conflate **Execution Authority** (the CI) with **Policy Authority** (the Rules): a pull request can edit the rules that judge it.

## ✅ The Solution: PDRs & Gatekeepers
```mermaid
flowchart LR
    P["Policy (base branch)<br/>sentinel.yaml, rules, VEX"] --> J
    C["Code to judge<br/>(pull request)"] --> S["Scanners<br/>semgrep, trivy, checkov, syft"]
    P --> S
    S -->|raw reports| J["judge()"]
    J --> R["Decision records<br/>PASS / WARNING_ACCEPTED / FAIL"]
    R --> B["evidence.zip<br/>records + raw reports + policy + manifest"]
    B -->|cosign| G["signed bundle"]
    I["signed image<br/>its statement names the bundle"] --> A
    G --> A["sentinel admit<br/>signatures, hashes, judge() again,<br/>do image and bundle belong together?"]
    A -->|yes| D["deploy"]
    A -->|no| N["nothing starts"]
```

* **Decisions come from findings.** The exit code only says whether the scanner ran. A scanner that crashed, timed out or printed something unexpected is a FAIL.
* **"Nothing found" is not "nothing checked".** Sentinel makes its own list of the files that declare dependencies. If no scanner read one of them, for example a `pyproject.toml` without a lock file, that is a FAIL. So is a code scanner that read no file at all, although there is source code. If it read some, code in a language that no rule covers is only noted in the record.
* **Risks can be accepted, but not silently.** An entry in `sentinel.yaml` names one finding, one package or file, a reason, an approver and an expiry date. An [OpenVEX](https://openvex.dev) statement by a trusted author works too. Both give `WARNING_ACCEPTED`, and the record says who accepted what, and why.
* **Each Policy Decision Record (PDR)** holds hashes of what was scanned, of the policy and of the raw report, the command that ran, the date of the vulnerability data, the findings that count, and the reason in one sentence.
* **The bundle can be re-judged.** `sentinel verify` recomputes every hash, repeats every decision from the raw reports and the policy inside the bundle, and checks the signature.
* **Nothing is deployed on trust.** `sentinel admit` lets a container image out only if evidence of its own says that the gate let its code through. In this repository, [`deploy.yml`](#may-this-image-be-deployed) asks it after each merge.

## Try it in two minutes
Use the [Docker image](#with-docker), or install the tools. For the second you need Python 3.12+, and [semgrep](https://semgrep.dev), [trivy](https://trivy.dev) and [syft](https://github.com/anchore/syft) in your `PATH` (checkov is optional; the versions CI uses are in `.github/actions/install-scanners`).

```bash
pip install -e .

mkdir -p /tmp/demo && echo 'eval(input())' > /tmp/demo/app.py
sentinel --skip-preflight scan /tmp/demo --skip-signing     # FAIL, exit 1
sentinel verify evidence.zip                                # consistent, but unsigned: exit 3
```

To accept the finding, add this at the end of `sentinel.yaml` (in line with `fail_on:`) and scan again. The gate says `WARNING_ACCEPTED` and exits 0.

```yaml
    accepted_risks:
      - id: dangerous-eval
        package: app.py        # package name, or file path if the finding is not about a package
        reason: Demo only.
        approver: Your Name
        expires: 2027-03-31    # last day it holds; after that, FAIL
```

Dependencies that no scanner read are a finding too, called `unscanned-dependencies`, with the file's path as its `package`. Fix it with a lock file, or by pinning every line of `requirements.txt` with `==`. If neither is possible yet, accept it in the same way.

`unscanned-folder` means that Trivy never enters that folder: it skips `dev`, `proc` and `sys` at the top of whatever it scans, and says nothing about it. A leaked key in there would go unseen. Rename the folder, or accept the finding with the folder's name as its `package`.

`unscanned-source` means that the code scanner read nothing. Either no rule covers your language: add rules, or accept it with `package: .`. Or semgrep left the choice of files to git: put `--no-git-ignore` in its command.

`utf-16-text` means that a file has text in UTF-16, which Windows PowerShell 5.1 writes with `>` and `>>`. Trivy finds no leaked key in it, and says nothing about it. Save the file as UTF-8, or accept the finding with the file's path as its `package`.

`byte-order-mark` means that a Python file starts with an invisible mark (the bytes `EF BB BF`), which some Windows editors add. Semgrep can miss the first statement after it, and says nothing about it. Save the file as "UTF-8" without "BOM", or accept the finding with the file's path as its `package`.

To see a signature checked without a CI identity, use a key pair (this needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1.6 or newer):

```bash
cosign generate-key-pair
sentinel scan /tmp/demo --signing-key cosign.key
sentinel verify evidence.zip --key cosign.pub --target /tmp/demo
```

`verify` exits 0 only if the bundle is intact, signed by the signer you named, and its gate let the release through. Otherwise: 1 not intact or wrong signature, 3 unsigned or no signer named, 4 genuine but the gate said FAIL, 5 genuine but too old.

Keep cosign up to date wherever you verify: `verify` asks the one in your `PATH`. Up to 3.1.2 and 2.6.4 it had [a flaw](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98) that let a forger bring the key to check a forged signature with. Sentinel refuses the old signature format that this needs, but 3.1.6 closed more holes.

Before a release, also use `--target`, or a genuine bundle about other code would do, and `--max-age DAYS`, or an old one would. For a container image, use [`sentinel admit`](#may-this-image-be-deployed) instead. `--max-age` also refuses a bundle that rests on an accepted risk that has expired since. An auditor who looks at an old bundle leaves it out; expired acceptances are then only pointed out.

Write the bundle outside the scanned folder (`-o`) if you want to use `--target` afterwards, or the bundle itself changes the folder's hash.

For people, `sentinel report evidence.zip -o report.md` writes the same as a readable report: the verdict, each decision with its reason, what blocked, and who accepted what until when. It doesn't check the signature. The workflows show it on the summary page of each run.

### Where the evidence is kept
Each merge to `main` leaves a release named `evidence-<commit>-<run>` with the signed `evidence.zip`, also if the gate said FAIL. Workflow artifacts would be gone after 90 days; releases stay until somebody deletes them. To check an old one, install Sentinel from the commit its tag points to, which is the version that wrote it. That version may not refuse the old signature format, so use cosign 3.1.6 or newer; it checks all of them.

```bash
git checkout evidence-<commit>-<run> && pip install .
sentinel verify evidence.zip --issuer https://token.actions.githubusercontent.com \
  --identity https://github.com/<owner>/<repo>/.github/workflows/evidence.yml@refs/heads/main
```

Switch on **Settings → Releases → Enable release immutability** first: it only covers releases made afterwards. Then nobody can change the file or move the tag. An administrator can still delete a whole release. If you must prove that nothing is missing, also keep the bundles where nobody can delete them, as below. In a public repository the evidence is public too.

### Storage that refuses deletion
`infra/` describes such a store in AWS, for [Terraform](https://developer.hashicorp.com/terraform/install) 1.17: an S3 bucket with Object Lock in compliance mode. Until its time is up, nobody can change or delete a bundle, short of closing the whole AWS account. No password is kept on GitHub. Instead, two workflows on `main` can each take one role: `evidence.yml` can only add bundles, and `deploy.yml` can only read them.

```bash
cd infra && terraform init
terraform apply -var region=eu-central-2 -var bucket=<name> -var retention_days=1 \
  -var repository=<owner>/<repo> -var repository_id=<number> -var repository_owner_id=<number>
```

`https://api.github.com/repos/<owner>/<repo>` shows both numbers, as `id` and as `id` under `owner`. Enter the four outputs on GitHub under **Settings → Secrets and variables → Actions → Variables**. From then on, each merge to `main` also stores its bundle there, as `evidence/<SHA-256>.zip`.

* **Start with one day.** Nobody can lift this lock early. Raise `retention_days` when everything works; bundles that are already there keep their date.
* **This has only been tried on an imitation of AWS**, [moto](https://github.com/getmoto/moto), which `infra/test` uses for each pull request. It doesn't look at all rules, so the test reads some of them in the policies. Try it in a real account before you rely on it.
* **If the account already knows GitHub**, run `terraform import aws_iam_openid_connect_provider.github <its ARN>` before `apply`, with the same `-var` options. There can only be one.
* **The lock keeps what is there. It doesn't tell you what never arrived**, so watch for failed runs.

### With Docker
The image holds Sentinel, the four scanners and cosign, in the versions CI uses (linux/amd64). Each merge to `main` that the gate lets through publishes it, signed by the same workflow as the evidence. Check the signature once, then use the image by its digest, so that it stays the one you checked (with cosign 3; cosign 2 finds no signature):

```bash
IMAGE=ghcr.io/nathangarrihy/sentinel-pipeline
DIGEST=$(cosign verify "$IMAGE:latest" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/NathanGarrihy/Sentinel-Pipeline/.github/workflows/evidence.yml@refs/heads/main \
  | jq -r '.[0].critical.image."docker-manifest-digest"')
SENTINEL="$IMAGE@$DIGEST"

# Or build it yourself
docker build -t sentinel . && SENTINEL=sentinel
```

```bash
mkdir -p out
docker run --rm --user "$(id -u):$(id -g)" \
  -v sentinel-cache:/cache -v /tmp/demo:/code:ro -v "$PWD/out:/out" \
  "$SENTINEL" scan /code -o /out/evidence.zip --skip-signing
```

* **The signature says where the image comes from, not that it has no flaws.** See [what it does not prove](#what-it-does-not-prove).
* **It is only rebuilt when something is merged**, and what it is made of is pinned, so it doesn't get security fixes by itself.
* **The policy is this repository's**, unless you mount your own folder with `-v /path/to/policy:/policy:ro`. A policy inside `/code` is never used.
* **Scan a clean checkout**, without `.venv` or `node_modules`. A scanner that takes longer than its `timeout_seconds` (5 minutes unless set) is stopped, and that is a FAIL. The first scan also downloads Trivy's vulnerability database (150 MB, kept in `sentinel-cache`). Use one volume per user: only the user who made the database can update it.
* **Docker Desktop on Windows** shows every mounted file as executable, so `input_hash` differs from the one CI computes for the same code. Use `verify --target` in the same setup as the scan.

### What an image says about itself
Beside its signature, each image carries a signed statement: the commit it was built from, what the gate said about that commit, and the SHA-256 of the evidence bundle. The bundle is in the release `evidence-<commit>-<run>`, whose notes give the same SHA-256. The tiny web app in `demo/`, published as `ghcr.io/nathangarrihy/sentinel-pipeline/demo`, has a statement too. It is only there so that there is something to deploy.

```bash
cosign verify-attestation "$SENTINEL" \
  --type https://github.com/NathanGarrihy/Sentinel-Pipeline/release-statement/v1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/NathanGarrihy/Sentinel-Pipeline/.github/workflows/evidence.yml@refs/heads/main \
  | jq '.payload | @base64d | fromjson | .predicate'
```

For an image of your own, let Sentinel write the statement after the scan, and sign it with the same `--type`:

```bash
sentinel statement evidence.zip --commit "$(git rev-parse HEAD)" > statement.json
cosign attest --type https://github.com/NathanGarrihy/Sentinel-Pipeline/release-statement/v1 \
  --predicate statement.json <image>@sha256:<digest>
```

The statement is about the source code, so it does not say that the image has no flaws. That the image was built from this commit is the word of whoever signed it; for the images here, that is the workflow.

### May this image be deployed?
```bash
sentinel --policy-from <folder with your policy> admit <image>@sha256:<digest> \
  --evidence evidence.zip --max-age 30 \
  --issuer https://token.actions.githubusercontent.com \
  --identity https://github.com/<owner>/<repo>/.github/workflows/evidence.yml@refs/heads/main
```

`admit` exits 0 only if the signer you name signed three things that belong together: the image, the evidence bundle, and a statement on the image that names this very bundle by its SHA-256. The bundle must also pass everything that `verify` checks, its gate must have let the code through, and that must not be longer ago than `--max-age`. The other exit codes mean the same as those of `verify`: 1, 4 and 5.

* **Images are only named by digest.** A tag could point to another image a moment later. For the same reason, deploy the digest that was admitted, not a tag.
* **One no is enough.** If the signer also says about this image that the gate said FAIL, it is refused, whichever bundle you bring.
* **With `--policy-from`, exactly this policy must have judged.** After a change of the policy, code has to be judged again before its image gets in. Without it, any policy will do that the signer used.
* **It only helps if nobody can go around it.** Run it in the one place that has the right to deploy, and take Sentinel and the policy from a branch that only reviewed changes reach.

`.github/workflows/deploy.yml` is an example. After each merge to `main`, or by hand for a digest that you enter, it asks the demo image which evidence it rests on, and fetches that. Then it makes sure that the gate can say no, with an image that nobody here has judged. Only then does it admit the demo and start it, by digest. The demo is hosted nowhere, so it just has to answer once on the runner.

It admits images for seven days, because the policy accepts no older vulnerability data. To go back further, revert the change on `main`: then the older code is judged anew. Under **Settings → Environments → demo** on GitHub, allow only `main`, and add reviewers if somebody should approve each deployment.

## Policy
Everything is in `sentinel.yaml`; a misspelt key is an error.

| Setting | Meaning |
| :--- | :--- |
| `scanners[].required` | `false` makes a scanner advisory: its FAIL is recorded, but doesn't block. At least one must be required |
| `scanners[].timeout_seconds` | The scanner is stopped after this long, and that is a FAIL. Default 300. Trivy has a limit of its own, also 5 minutes: to give it longer, add `--timeout 15m` to its command too |
| `policy.fail_on` | Lowest severity that blocks, per scanner type. Default `high`. Unknown severity always blocks |
| `policy.accepted_risks` | See above. All five fields are mandatory |
| `policy.max_database_age_days` | Blocks if Trivy's vulnerability data is older than this many days, or of unknown age (`stale-vulnerability-data`). Not set: the date is only noted in the record. This repository uses 7 |
| `policy.vex.files`, `trusted_authors` | OpenVEX 0.2.0 documents, and whose statements count. Only `not_affected`, with a justification, for the exact package version |
| `policy.vex.require_proof` | Also demand the evidence file that the statement names by hash (`proveit:evidence-sha256=…`, `proveit:approved-by=…`). It goes into the bundle |

## 🏗️ The Trust Model
| Domain | Trust Level | Responsibility |
| :--- | :--- | :--- |
| **Pull request** | Untrusted | Supplies the code to be judged, and nothing else. |
| **Base branch** | Trusted | Supplies Sentinel, the policy, the rules and the scanner versions (`--policy-from`). |
| **CI Runner** | Trusted for one job | Runs the scan. Only jobs on `main` can sign. |
| **Evidence bundle, image** | Checked, not trusted | `sentinel verify` or `sentinel admit` before relying on them. |
| **Deploy job** | Trusted to say no | Takes Sentinel and the policy from `main`. Starts only what was admitted, and has no token that can sign. |

Scanners also take settings from environment variables. Those are not passed on (`TRIVY_SEVERITY` and the like; Sentinel prints which ones), because the record would not show them. Put them in the scanner's command. Variables that only say where to download from, or who is asking, still work.

A pull request can't weaken the gate by editing `sentinel.yaml` or the rules, with ignore files (`.semgrepignore`, `.trivyignore`, `trivy.yaml`, `.checkov.yaml`) or with `nosemgrep` comments. A policy change takes effect once it is merged.

### Which lock files count
A file that declares dependencies needs one of these beside it, read by Trivy. Where it says "or above", one in a folder further up will do.

| Project | Declared in | Answered for by |
| :--- | :--- | :--- |
| Python | `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, `requirements*.txt` or `.in` | `uv.lock` (or above), `poetry.lock`, `Pipfile.lock`, `pylock.toml`, or `requirements.txt` with every line pinned |
| npm | `package.json` | the lock file of npm, Yarn, pnpm or Bun (or above) |
| Java, Scala | `pom.xml`, `build.gradle(.kts)`, `build.sbt` | itself, `gradle.lockfile`, `build.sbt.lock` (or above) |
| .NET | `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`, `paket.dependencies` | `packages.lock.json` (set `RestorePackagesWithLockFile`); `packages.config` itself; nothing for `paket.dependencies` |
| Go, Rust | `go.mod`, `Cargo.toml` | itself, `Cargo.lock` (or above) |
| PHP, Ruby | `composer.json`, `Gemfile`, `gems.rb`, `*.gemspec` | `composer.lock`, `Gemfile.lock` (Trivy doesn't read `gems.locked`) |
| Dart, Elixir | `pubspec.yaml`, `mix.exs` | `pubspec.lock`, `mix.lock` (or above) |
| Swift, CocoaPods, Conan | `Package.swift`, `Podfile`, `conanfile.txt` or `.py` | `Package.resolved`, `Podfile.lock`, `conan.lock` |
| Committed packages | `*.jar`, `*.war`, `*.ear`, `*.aar`, `*.whl`, `*.egg`, `*.nupkg`, `*.gem` | nothing: Trivy doesn't open them. The Gradle and Maven wrappers, in their usual place, don't count |
| conda | `environment.yml` | nothing: Trivy lists the packages but has no vulnerability data for them |

The lock file must also have the packages that the project declares. If the record says that some were not seen in it, the lock file is out of date, or Trivy left them out, which it does without saying so. Seen with 0.77.0: `optionalDependencies` with pnpm. Accept the finding, after a look at those packages. Older versions leave out more, such as what only a member of a uv workspace needs.

### What it does not prove
* **A pull request can edit the workflow file itself.** Nothing inside the repository can stop that. `.github/CODEOWNERS` names who must review, but it only blocks a merge if a ruleset on `main` requires a pull request and review from code owners. Anyone who can bypass that ruleset can bypass the gate. An organisation can also run the workflow from an organisation ruleset.
* **A signature says who made the bundle, not that the scan was good.** If the runner or a scanner is compromised, the evidence is too. `verify` can't recompute the exit codes, the time, or (without `--target`) the hash of what was scanned.
* **The gate doesn't judge its own tools.** Semgrep, checkov and what they need are locked by checksum in `.github/actions/install-scanners`, so nobody can slip in another version, but Trivy doesn't read those lists. On 2026-12-30 it knew of a critical flaw in orjson, which checkov 3.2.513 brings along, and a high one in mcp, which semgrep 1.190.0 does. No release of orjson fixes it, and semgrep demands that version of mcp. These scans should not reach either flaw: orjson's is in writing JSON, and checkov's AWS checks only use it to read; mcp's is in the login of an MCP client, which a scan doesn't start.
* **The Docker image has known flaws.** On 2026-12-31 Trivy listed 1 critical and 69 high ones in it. 54 high ones are in Debian's packages, without a fix. 12 high ones are in the libraries that the programs trivy 0.77.0, syft 1.58.0 and cosign 3.1.7 are built with, and have a fix in a newer library. The rest are those of orjson and mcp above. Nobody has checked which of them a scan can reach. The gate doesn't look at the image.
* **An unsigned bundle proves nothing about its origin.** Pull request bundles are unsigned, because code from a branch must not run beside a signing token. Bundles from `main` are signed keyless; verify those with `--issuer https://token.actions.githubusercontent.com` and `--identity https://github.com/<owner>/<repo>/.github/workflows/evidence.yml@refs/heads/main`.
* **PASS means the scanners found nothing over the threshold.** They miss things, and the rules in `.semgrep.yml` are a small Python set. Code that semgrep can't parse is noted in the record, not blocked.
* **Unread dependencies are only noticed for the kinds of project in the [table above](#which-lock-files-count)**, only in a folder (not an image), and only if the policy runs an `sca` scanner. Development-only dependencies (`devDependencies`, `dependency-groups`, `require-dev`, extras called `dev`, `test`, `docs` and the like) are not checked, nor are Cargo's `build-dependencies`, which Trivy leaves out. Dependencies that a project file pulls in from yet another file (an MSBuild `Import`, a Gradle `apply from`) are only noticed if the project file itself names one too. That a lock file has every declared package is checked by name, not by version, and only for Python, npm, Cargo, Composer and .NET projects. A lock file that is out of date in another way is not detected, and `node_modules`, `.venv` and a `vendor` folder filled by Composer are not searched.
* **A single file as the target is not looked into.** `byte-order-mark`, `utf-16-text` and the findings for unread files only come up when a folder is scanned.
* **Bundles from an older format** need the Sentinel version that wrote them; `verify` says so.
* **An accepted code finding covers its rule in the whole file.** A second `eval` in the same file is accepted too.
* **`author` in a VEX file is only text.** What makes it count is that the file is in the policy folder, which only reviewed changes reach. The statement's product is not checked against yours, only the vulnerable package is.
* **For an image given by tag, `input_hash` covers the name, not the content.** The record says so (`reference-only`). Scan by digest to pin the content.
* **Trivy looks for secrets in most files, not all.** It leaves out `node_modules`, lock files, `go.mod`, `go.sum`, and pictures, PDFs and archives, by their extension. It also leaves out text with a control character in its first 300 bytes, which it takes for a binary file, and `.trivy-secrets.yml` at the top of the folder, which it takes for its own settings. `.trivy-secrets.yml` switches off the other exceptions that Trivy makes, such as `vendor`; use it in your own policy too. Semgrep's rules look at Python only.
* **`#checkov:skip` comments** are listed in the record, not blocked.
* **Rules fetched from a registry** (`--config p/python`) are not in the policy hash. Use rule files.

## 🚀 Technical Stack
* **Orchestration:** GitHub Actions
* **Application:** Python 3.12 CLI (Typer, Pydantic)
* **Evidence store (optional):** Terraform, AWS S3
* **Planned (not yet built):** FastAPI service
* **Security Tools:** Semgrep, Trivy, Syft, Checkov, Cosign

Development: `pip install -e ".[dev]"`, then `ruff check . && mypy && pytest`. `tests/redteam/` tries to get a bad release past the real CLI. `docker compose --file infra/test/compose.yml run --rm workflow` builds the evidence store in an imitation of AWS and attacks it.

`requirements.txt` locks the versions CI installs, and is what Trivy checks. After changing the dependencies in `pyproject.toml`, or to take newer versions, refresh it with [uv](https://docs.astral.sh/uv/): `uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes --upgrade -o requirements.txt`. The lists for the scanners and the build tools say at the top how to refresh them.
