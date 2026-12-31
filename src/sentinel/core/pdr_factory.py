"""PDR Factory — converts raw scan results into Policy Decision Records.

This module is the policy enforcement heart of Sentinel. For each scanner, `judge`:
  1. Routes the scanner's stdout through the appropriate parser.
  2. Drops findings below the policy's threshold (they are still counted).
  3. Sets aside findings that a named person or a trusted VEX statement has accepted.
  4. Adds a finding for each file whose declared dependencies no scanner read, for each folder
     that the scanner never enters, for each Python file with a byte order mark, for each
     file with text in UTF-16, and one if a code scanner read no file at all. Notes what else
     was left out. A person can accept such a finding like any other.
  5. Adds a finding if the vulnerability data was older than the policy allows.
  6. Decides: broken scan or anything left → FAIL, only accepted ones → WARNING_ACCEPTED,
     nothing over the threshold → PASS.

`judge` uses nothing but its arguments, so `sentinel verify` can run it again on the files in
an evidence bundle and check that it reaches the same decision.

Unknown scanner → FAIL PDR (safe by default, forces explicit parser registration).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime

from sentinel.core.config import AcceptedRisk, ScannerType
from sentinel.core.inventory import compare_dependencies, unchecked_sources
from sentinel.core.parsers.base import ParsedOutput, ScannerParser, clean
from sentinel.core.parsers.checkov import CheckovParser
from sentinel.core.parsers.semgrep import SemgrepParser
from sentinel.core.parsers.syft import SyftParser
from sentinel.core.parsers.trivy import TrivyParser, database_date
from sentinel.core.policy import Policy
from sentinel.core.vex import find_acceptance
from sentinel.models.finding import AcceptedFinding, Finding, Severity
from sentinel.models.inventory import Inventory
from sentinel.models.pdr import PDR_SCHEMA_VERSION, Decision, PolicyDecisionRecord
from sentinel.models.scan_result import ScanResult

# Registry mapping scanner names to their parser instances.
# Add an entry here whenever a new scanner is added to sentinel.yaml.
# Absence from this registry is intentionally an error — see judge().
_PARSERS: dict[str, ScannerParser] = {
    "semgrep": SemgrepParser(),
    "trivy": TrivyParser(),
    "checkov": CheckovParser(),
    "syft": SyftParser(),
}


UNSCANNED = "unscanned-dependencies"
UNSCANNED_FOLDER = "unscanned-folder"
UNSCANNED_SOURCE = "unscanned-source"
BYTE_ORDER_MARK = "byte-order-mark"
UTF_16_TEXT = "utf-16-text"
STALE_DATABASE = "stale-vulnerability-data"


@dataclass(frozen=True, slots=True)
class Judgement:
    """The part of a PDR that follows from the evidence and the policy alone."""

    decision: Decision
    reason: str
    finding_count: int = 0
    over_threshold: tuple[Finding, ...] = ()
    accepted: tuple[AcceptedFinding, ...] = ()
    notes: tuple[str, ...] = ()
    tool_version: str | None = None
    database_date: datetime | None = None


def judge(
    scan_result: ScanResult, policy: Policy, inventory: Inventory, today: date
) -> Judgement:
    """Decide on one scanner's output.

    Args:
        scan_result: What ran, on what, what it printed and how it exited.
        policy:      Thresholds, accepted risks and VEX documents.
        inventory:   What there was to check.
        today:       The day of the scan (UTC), for expiry dates.
    """
    parsed = _parse(scan_result)
    if parsed.parse_error is not None:
        said = clean(scan_result.result.stderr)[-300:]
        detail = f" It said: {said}" if said else ""
        return Judgement(
            Decision.FAIL, f"No verdict is possible: {parsed.parse_error}.{detail}"
        )

    threshold = getattr(policy.config.policy.fail_on, scan_result.scanner_type)
    blocking: list[Finding] = []
    accepted: list[AcceptedFinding] = []
    notes = list(parsed.notes)
    gaps, gap_notes = _gaps(scan_result.scanner_type, parsed, inventory)
    made = None
    if scan_result.database is not None:
        made = database_date(scan_result.database)
        max_age = policy.config.policy.max_database_age_days
        too_old, note = _database_age(scan_result.scanner_name, made, max_age, today)
        gaps += too_old
        gap_notes.append(note)
    findings = (*parsed.findings, *gaps)
    for reported in findings:
        if not reported.severity.reaches(threshold):
            continue
        finding = _relative_to(scan_result.target, reported)
        acceptance, remarks = _find_acceptance(finding, policy, today)
        notes += [remark for remark in remarks if remark not in notes]
        if acceptance:
            accepted.append(acceptance)
        else:
            blocking.append(finding)

    notes += gap_notes
    if blocking:
        decision = Decision.FAIL
        reason = f"Blocked by {len(blocking)} at or above '{threshold}': {_listing(blocking)}."
    elif accepted:
        decision = Decision.WARNING_ACCEPTED
        who = [f"{a.finding} accepted by {a.accepted_by}" for a in accepted]
        reason = f"Everything at or above '{threshold}' was accepted: {_listing(who)}."
    else:
        decision = Decision.PASS
        reason = f"The scan completed and found nothing at or above '{threshold}'."
    return Judgement(
        decision=decision,
        reason=f"Findings: {len(findings)}. {reason}",
        finding_count=len(findings),
        over_threshold=tuple(blocking),
        accepted=tuple(accepted),
        notes=tuple(notes),
        tool_version=parsed.tool_version,
        database_date=made,
    )


def _database_age(
    scanner_name: str, made: datetime | None, max_age_days: int | None, today: date
) -> tuple[list[Finding], str]:
    """Judge the age of the vulnerability data: (findings, note).

    A scanner finds nothing about flaws that were published after its data was made.
    """
    if made is None:
        note = "the scanner did not say how old its vulnerability data is"
        fresh = False
    else:
        day = made.astimezone(UTC).date()
        note = f"vulnerability data of {day}"
        # Data of tomorrow can come from a clock that is a little ahead. Later is nonsense.
        fresh = -1 <= (today - day).days <= (max_age_days or 0)
    if max_age_days is None or fresh:
        return [], note
    note += f", and the policy allows {max_age_days} days"
    return [Finding(id=STALE_DATABASE, severity=Severity.UNKNOWN, package=scanner_name)], note


def _parse(scan_result: ScanResult) -> ParsedOutput:
    if not any(scan_result.target in argument for argument in scan_result.command[1:]):
        return ParsedOutput(parse_error="the command does not name the target ({target})")
    parser = _PARSERS.get(scan_result.scanner_name)
    if parser is None:
        return ParsedOutput(
            parse_error=f"no parser registered for scanner '{scan_result.scanner_name}'"
        )
    return parser.parse(stdout=scan_result.result.stdout, exit_code=scan_result.result.exit_code)


def _gaps(
    kind: ScannerType, parsed: ParsedOutput, inventory: Inventory
) -> tuple[list[Finding], list[str]]:
    """What this kind of scanner should have read but didn't: (findings, notes)."""
    read = parsed.files_read
    if kind is ScannerType.SAST:
        notes = []
        gaps = [(BYTE_ORDER_MARK, path) for path in inventory.marked]
        if gaps:
            notes.append(
                f"start with a byte order mark, which can hide the first statement from the "
                f"scanner: {_listing(inventory.marked, 10)}. Save them as UTF-8 without it"
            )
        missed = unchecked_sources(inventory, read or {})
        if missed:
            notes.append(f"not checked by any rule: {', '.join(missed)}")
        # Either no rule fits this code, or the scanner looked in the wrong place. Its report
        # is the same for both, so a person has to say which. "." is the whole target.
        if missed and not read:
            gaps.append((UNSCANNED_SOURCE, "."))
        return _unrated(gaps), notes
    if kind is not ScannerType.SCA:
        return [], []
    if inventory.kind != "folder":
        return [], ["the target is not a folder, so nobody looked for unread dependency files"]

    unread, answered_for, missing = compare_dependencies(inventory, read or {}, parsed.packages)
    notes = [f"dependency files read: {_listing(read, 10) if read else 'none'}"]
    if answered_for:
        notes.append(f"not read, a lock file answers for them: {_listing(answered_for, 10)}")
    if unread:
        notes.append(
            f"declared dependencies that were not, or not fully, read: {_listing(unread, 10)}. "
            "Add a lock file or pin every version, and don't commit packages themselves"
        )
    for path, packages in missing.items():
        notes.append(
            f"{path} declares packages that the scanner did not see in the lock file: "
            f"{_listing(packages, 10)}. Update the lock file; if it is up to date, the scanner "
            "left them out"
        )
    if inventory.skipped:
        notes.append(f"folders not searched for them: {_listing(inventory.skipped, 10)}")
    if inventory.out_of_reach:
        notes.append(
            f"folders that the scanner never enters: {', '.join(inventory.out_of_reach)}. "
            "Rename them"
        )
    if inventory.utf_16:
        notes.append(
            "text in UTF-16, in which the scanner finds no secrets: "
            f"{_listing(inventory.utf_16, 10)}. Save it as UTF-8"
        )
    gaps = [(UNSCANNED, path) for path in unread]
    gaps += [(UNSCANNED_FOLDER, folder) for folder in inventory.out_of_reach]
    gaps += [(UTF_16_TEXT, path) for path in inventory.utf_16]
    return _unrated(gaps), notes


def _unrated(gaps: Iterable[tuple[str, str]]) -> list[Finding]:
    """UNKNOWN always blocks: nobody can rate what nobody looked at."""
    return [Finding(id=id_, severity=Severity.UNKNOWN, package=place) for id_, place in gaps]


def _relative_to(target: str, finding: Finding) -> Finding:
    """Scanners run on an absolute path; policy files should not have to mention it."""
    return finding.model_copy(update={"package": finding.package.removeprefix(f"{target}/")})


def _find_acceptance(
    finding: Finding, policy: Policy, today: date
) -> tuple[AcceptedFinding | None, list[str]]:
    """An accepted risk that has not expired, else a VEX statement, else nothing."""
    settings = policy.config.policy
    risks = [risk for risk in settings.accepted_risks if _covers(risk, finding)]
    for risk in risks:
        if today <= risk.expires:
            return AcceptedFinding(
                finding=finding,
                source="accepted_risk",
                accepted_by=risk.approver,
                reason=risk.reason,
                expires=risk.expires,
            ), []
    expired = [
        f"acceptance of {finding} by {risk.approver} expired on {risk.expires}" for risk in risks
    ]
    acceptance, remarks = find_acceptance(finding, settings.vex, policy.files, today)
    return acceptance, expired + remarks


def _covers(risk: AcceptedRisk, finding: Finding) -> bool:
    return risk.package == finding.package and risk.id in (finding.id, *finding.aliases)


def _listing(items: Iterable[object], limit: int = 5) -> str:
    texts = [str(item) for item in items]
    more = f" and {len(texts) - limit} more" if len(texts) > limit else ""
    return ", ".join(texts[:limit]) + more


def evidence_path(scanner_name: str) -> str:
    """Where the bundle keeps a scanner's raw output."""
    return f"raw/{scanner_name}-output.json"


def build_pdr(
    scan_result: ScanResult,
    policy: Policy,
    target_hash: tuple[str, str],
    inventory: Inventory,
    now: datetime | None = None,
) -> PolicyDecisionRecord:
    """Build a single PolicyDecisionRecord from a scanner's ScanResult.

    Args:
        scan_result: The ScanResult produced by the orchestrator for one scanner.
        policy:      The policy that judges it.
        target_hash: (kind, hash) from `hash_target`, taken before the scan.
        inventory:   From `take_inventory`, taken before the scan.
        now:         Time of the decision; defaults to the current time.
    """
    now = now or datetime.now(UTC)
    name, result = scan_result.scanner_name, scan_result.result
    judgement = judge(scan_result, policy, inventory, now.date())
    kind, input_hash = target_hash
    return PolicyDecisionRecord(
        schema_version=PDR_SCHEMA_VERSION,
        scanner=name,
        scanner_type=scan_result.scanner_type,
        tool_version=judgement.tool_version,
        command=scan_result.command,
        exit_code=result.exit_code,
        database_date=judgement.database_date,
        target=scan_result.target,
        input_hash=input_hash,
        input_hash_kind=kind,
        policy_version=policy.config.policy_version,
        policy_sha256=policy.sha256,
        evidence_path=evidence_path(name),
        evidence_sha256=result.output_hash,
        decision=judgement.decision,
        reason=judgement.reason,
        finding_count=judgement.finding_count,
        over_threshold=judgement.over_threshold,
        accepted=judgement.accepted,
        notes=judgement.notes,
        timestamp=now,
    )


def build_all_pdrs(
    scan_results: list[ScanResult],
    policy: Policy,
    target_hash: tuple[str, str],
    inventory: Inventory,
) -> list[PolicyDecisionRecord]:
    """Build a PDR for every scan result, in the same order."""
    return [build_pdr(result, policy, target_hash, inventory) for result in scan_results]


def overall_verdict(policy: Policy, pdrs: Iterable[PolicyDecisionRecord]) -> Decision:
    """The gate's answer. Only `required` scanners can block; others are advisory."""
    decisions = {pdr.scanner: pdr.decision for pdr in pdrs}
    required = [scanner.name for scanner in policy.config.scanners if scanner.required]
    if any(decisions.get(name) in (None, Decision.FAIL) for name in required):
        return Decision.FAIL
    if Decision.WARNING_ACCEPTED in decisions.values():
        return Decision.WARNING_ACCEPTED
    return Decision.PASS
