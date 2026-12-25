"""PDR Factory — converts raw scan results into Policy Decision Records.

This module is the policy enforcement heart of Sentinel. For each scanner, `judge`:
  1. Routes the scanner's stdout through the appropriate parser.
  2. Drops findings below the policy's threshold (they are still counted).
  3. Sets aside findings that a named person or a trusted VEX statement has accepted.
  4. Decides: broken scan or anything left → FAIL, only accepted ones → WARNING_ACCEPTED,
     nothing over the threshold → PASS.

`judge` uses nothing but its arguments, so `sentinel verify` can run it again on the files in
an evidence bundle and check that it reaches the same decision.

Unknown scanner → FAIL PDR (safe by default, forces explicit parser registration).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime

from sentinel.core.config import AcceptedRisk
from sentinel.core.parsers.base import ParsedOutput, ScannerParser, clean
from sentinel.core.parsers.checkov import CheckovParser
from sentinel.core.parsers.semgrep import SemgrepParser
from sentinel.core.parsers.syft import SyftParser
from sentinel.core.parsers.trivy import TrivyParser
from sentinel.core.policy import Policy
from sentinel.core.vex import find_acceptance
from sentinel.models.finding import AcceptedFinding, Finding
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


def judge(scan_result: ScanResult, policy: Policy, today: date) -> Judgement:
    """Decide on one scanner's output.

    Args:
        scan_result: What ran, on what, what it printed and how it exited.
        policy:      Thresholds, accepted risks and VEX documents.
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
    for reported in parsed.findings:
        if not reported.severity.reaches(threshold):
            continue
        finding = _relative_to(scan_result.target, reported)
        acceptance, remarks = _find_acceptance(finding, policy, today)
        notes += [remark for remark in remarks if remark not in notes]
        if acceptance:
            accepted.append(acceptance)
        else:
            blocking.append(finding)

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
        reason=f"Findings: {parsed.finding_count}. {reason}",
        finding_count=parsed.finding_count,
        over_threshold=tuple(blocking),
        accepted=tuple(accepted),
        notes=tuple(notes),
        tool_version=parsed.tool_version,
    )


def _parse(scan_result: ScanResult) -> ParsedOutput:
    if not any(scan_result.target in argument for argument in scan_result.command[1:]):
        return ParsedOutput(parse_error="the command does not name the target ({target})")
    parser = _PARSERS.get(scan_result.scanner_name)
    if parser is None:
        return ParsedOutput(
            parse_error=f"no parser registered for scanner '{scan_result.scanner_name}'"
        )
    return parser.parse(stdout=scan_result.result.stdout, exit_code=scan_result.result.exit_code)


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
    now: datetime | None = None,
) -> PolicyDecisionRecord:
    """Build a single PolicyDecisionRecord from a scanner's ScanResult.

    Args:
        scan_result: The ScanResult produced by the orchestrator for one scanner.
        policy:      The policy that judges it.
        target_hash: (kind, hash) from `hash_target`, taken before the scan.
        now:         Time of the decision; defaults to the current time.
    """
    now = now or datetime.now(UTC)
    name, result = scan_result.scanner_name, scan_result.result
    judgement = judge(scan_result, policy, now.date())
    kind, input_hash = target_hash
    return PolicyDecisionRecord(
        schema_version=PDR_SCHEMA_VERSION,
        scanner=name,
        scanner_type=scan_result.scanner_type,
        tool_version=judgement.tool_version,
        command=scan_result.command,
        exit_code=result.exit_code,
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
    scan_results: list[ScanResult], policy: Policy, target_hash: tuple[str, str]
) -> list[PolicyDecisionRecord]:
    """Build a PDR for every scan result, in the same order."""
    return [build_pdr(result, policy, target_hash) for result in scan_results]


def overall_verdict(policy: Policy, pdrs: Iterable[PolicyDecisionRecord]) -> Decision:
    """The gate's answer. Only `required` scanners can block; others are advisory."""
    decisions = {pdr.scanner: pdr.decision for pdr in pdrs}
    required = [scanner.name for scanner in policy.config.scanners if scanner.required]
    if any(decisions.get(name) in (None, Decision.FAIL) for name in required):
        return Decision.FAIL
    if Decision.WARNING_ACCEPTED in decisions.values():
        return Decision.WARNING_ACCEPTED
    return Decision.PASS
