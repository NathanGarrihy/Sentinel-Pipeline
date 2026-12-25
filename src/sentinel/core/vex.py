"""Decides whether an OpenVEX document excuses a finding.

VEX is how a maintainer or analyst says "we ship this package, but the vulnerability does not
affect us". That can hide a real problem, so a statement only counts if all of this holds:

    - the document parses as OpenVEX 0.2.0 and its author is trusted by the policy;
    - it names this vulnerability (or an alias) and this package *version*, by package URL;
    - its status is not_affected, with one of the five OpenVEX justifications;
    - no trusted statement that is as recent says anything else about the same finding, and
      every document could be read (an unreadable one might be the retraction);
    - with require_proof, it carries ProveIt's markers and the evidence file matches its hash.

`author` is only text in the file. What makes it trustworthy is that the file sits in the
policy folder, where only people who may change the policy can put it.
"""

import re
from collections.abc import Mapping
from datetime import UTC, date, datetime
from typing import Literal
from urllib.parse import parse_qsl, unquote

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from sentinel.core.config import NonBlank, VexConfig
from sentinel.core.hashing import sha256_hex
from sentinel.core.parsers.base import clean
from sentinel.core.policy import evidence_name
from sentinel.models.finding import AcceptedFinding, Finding


class _VexModel(BaseModel):
    model_config = ConfigDict(frozen=True)


class Vulnerability(_VexModel):
    name: NonBlank
    aliases: list[NonBlank] = []


class Component(_VexModel):
    id: str = Field(default="", alias="@id")
    identifiers: dict[str, str] = {}

    @property
    def purls(self) -> list[str]:
        return [self.id, self.identifiers.get("purl", "")]


class Product(Component):
    subcomponents: list[Component] = []


class Statement(_VexModel):
    vulnerability: Vulnerability
    products: list[Product] = []
    status: Literal["not_affected", "affected", "fixed", "under_investigation"]
    justification: (
        Literal[
            "component_not_present",
            "vulnerable_code_not_present",
            "vulnerable_code_not_in_execute_path",
            "vulnerable_code_cannot_be_controlled_by_adversary",
            "inline_mitigations_already_exist",
        ]
        | None
    ) = None
    impact_statement: str = ""
    status_notes: str = ""
    timestamp: AwareDatetime | None = None


class Document(_VexModel):
    context: Literal["https://openvex.dev/ns/v0.2.0"] = Field(alias="@context")
    author: NonBlank
    timestamp: AwareDatetime
    statements: list[Statement]


def find_acceptance(
    finding: Finding, config: VexConfig, files: Mapping[str, bytes], today: date
) -> tuple[AcceptedFinding | None, list[str]]:
    """Look for a VEX statement that excuses the finding.

    Args:
        finding: A finding over the threshold.
        config:  The policy's `vex` section.
        files:   The policy files, which include the VEX documents and their evidence.
        today:   The day of the scan (UTC). Statements from the future are not believed.

    Returns:
        (acceptance or None, notes). The notes say why a document or statement about this
        finding was not honoured.
    """
    notes: list[str] = []
    candidates: list[tuple[datetime, str, str, Statement]] = []
    for name in config.files:
        try:
            document = Document.model_validate_json(files[name])
        except (ValidationError, KeyError) as exc:
            detail = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else "missing"
            invalid = f"{name} is not a valid OpenVEX 0.2.0 document: {clean(detail)}"
            return None, [f"no VEX document is used, because {invalid}"]
        about_this = [s for s in document.statements if _is_about(s, finding)]
        if about_this and document.author not in config.trusted_authors:
            notes.append(f"{name} ignored for {finding}: author is not in trusted_authors")
            continue
        candidates += [
            (s.timestamp or document.timestamp, name, document.author, s) for s in about_this
        ]

    if not candidates:
        return None, notes
    latest = max(when for when, *_ in candidates)
    current = [candidate[1:] for candidate in candidates if candidate[0] == latest]
    if latest.astimezone(UTC).date() > today:
        return None, [*notes, f"{current[0][0]} not honoured for {finding}: dated in the future"]
    problems = [
        f"{name} not honoured for {finding}: {problem}"
        for name, _, statement in current
        if (problem := _problem(statement, name, config, files)) is not None
    ]
    if problems:
        return None, notes + problems

    name, author, statement = current[0]
    approver = _marker(statement, "approved-by")
    detail = clean(statement.impact_statement)
    return AcceptedFinding(
        finding=finding,
        source="vex",
        accepted_by=f"{author} (approved by {approver})" if approver else author,
        reason=f"{statement.justification}: {detail}" if detail else str(statement.justification),
        document=name,
    ), notes


def _is_about(statement: Statement, finding: Finding) -> bool:
    names = {statement.vulnerability.name, *statement.vulnerability.aliases}
    if names.isdisjoint({finding.id, *finding.aliases}):
        return False
    # If a product lists subcomponents, the statement is about those, not the whole product.
    return any(
        purl_matches(purl, finding.purl)
        for product in statement.products
        for component in (product.subcomponents or [product])
        for purl in component.purls
    )


def _problem(
    statement: Statement, name: str, config: VexConfig, files: Mapping[str, bytes]
) -> str | None:
    """Why this statement, which is about the finding, does not excuse it."""
    if statement.status != "not_affected":
        return f"its status is {statement.status}"
    if statement.justification is None:
        return "it gives no justification"
    if not config.require_proof:
        return None
    expected = _marker(statement, "evidence-sha256").partition(" ")[0]
    if not expected or not _marker(statement, "approved-by"):
        return "the policy requires proof and the ProveIt markers are missing"
    evidence = files.get(evidence_name(name))
    if evidence is None:
        return f"evidence file {evidence_name(name)} is missing"
    if sha256_hex(evidence) != expected:
        return f"evidence file {evidence_name(name)} does not match the hash in the statement"
    return None


def _marker(statement: Statement, key: str) -> str:
    """The value of `proveit:<key>=` in status_notes: up to the next marker or line end."""
    values = re.findall(rf"proveit:{key}=(.*?)(?=\sproveit:|$)", statement.status_notes, re.M)
    return clean(values[0]) if len(values) == 1 else ""


def purl_matches(stated: str, found: str) -> bool:
    """True if a package URL in a VEX document covers the package URL of a finding.

    Type, namespace, name and version (with its epoch, for rpm and deb) must be equal. Other
    qualifiers, such as `arch=amd64`, only have to match if the VEX document states them.
    No version means no match.
    """
    left, right = _split_purl(stated), _split_purl(found)
    if left is None or right is None:
        return False
    return left[:2] == right[:2] and left[2].items() <= right[2].items()


def _split_purl(purl: str) -> tuple[tuple[str, ...], tuple[str, str], dict[str, str]] | None:
    """Split into (type + path segments, epoch and version, qualifiers), or None if incomplete."""
    base, _, subpath = purl.partition("#")
    base, _, query = base.partition("?")
    path, _, version = base.rpartition("@")
    if not path.startswith("pkg:") or not version or "/" in version:
        return None
    kind, *segments = [unquote(part) for part in path.removeprefix("pkg:").strip("/").split("/")]
    if not segments:
        return None
    kind = kind.lower()
    if kind == "pypi":
        segments = [re.sub(r"[-_.]+", "-", part).lower() for part in segments]
    qualifiers = dict(parse_qsl(query, keep_blank_values=True))
    if subpath:
        qualifiers["#subpath"] = subpath
    epoch = qualifiers.pop("epoch", "0")
    return (kind, *segments), (epoch, unquote(version)), qualifiers
