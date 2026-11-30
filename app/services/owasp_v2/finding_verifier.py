"""OWASP Pipeline V2 — Evidence-Based Finding Verifier & Deduplicator.

Validates candidate ParsedFindings and assigns one of the five supported
verification statuses:
  - CONFIRMED
  - POTENTIAL
  - INFORMATIONAL
  - FALSE_POSITIVE
  - UNVERIFIED

Rejects keyword-only assertions without concrete proof, merges corroborating
detections across multiple tools, and preserves exact provenance linking every
finding to its originating tool execution record(s).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from app.services.owasp_v2.result_parser import ParsedFinding

logger = logging.getLogger("sentinel.owasp_v2.verifier")

_CONFIDENCE_RANK = {
    "CONFIRMED": 4,
    "POTENTIAL": 3,
    "UNVERIFIED": 2,
    "INFORMATIONAL": 1,
    "FALSE_POSITIVE": 0,
}

_SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}


@dataclass
class VerifiedFinding:
    """Verified, deduplicated finding ready for OWASP classification and persistence."""

    technical_issue_type: str
    issue_category: str
    title: str
    description: str
    severity: str
    verification_status: str  # CONFIRMED, POTENTIAL, INFORMATIONAL, FALSE_POSITIVE, UNVERIFIED
    confidence_score: str     # CERTAIN, FIRM, TENTATIVE
    primary_tool: str
    originating_execution_ids: list[str] = field(default_factory=list)
    contributing_tools: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    requires_manual_review: bool = False


def _is_evidence_sufficient(cand: ParsedFinding) -> bool:
    """Ensure every non-informational finding contains non-empty evidence fields."""
    if not cand.tool_execution_id:
        return False
    if cand.initial_confidence == "INFORMATIONAL":
        return True
    if not cand.evidence:
        return False
    # Filter out non-zero empty values
    meaningful = [v for v in cand.evidence.values() if v not in (None, "", [], {})]
    return len(meaningful) > 0


def _check_false_positive_indicators(cand: ParsedFinding) -> bool:
    """Detect common false-positive patterns in raw evidence."""
    ev_str = str(cand.evidence).lower()
    if any(fp in ev_str for fp in (
        "0 vulnerabilities found",
        "no vulnerabilities detected",
        "not vulnerable",
        "does not appear to be injectable",
        "connection refused",
        "could not resolve host",
    )):
        return True
    return False


def verify_and_deduplicate(candidates: list[ParsedFinding]) -> list[VerifiedFinding]:
    """Verify evidence quality, classify verification status, and deduplicate findings."""
    grouped: dict[str, VerifiedFinding] = {}

    for cand in candidates:
        if _check_false_positive_indicators(cand):
            status = "FALSE_POSITIVE"
        elif not _is_evidence_sufficient(cand):
            status = "UNVERIFIED"
        else:
            status = cand.initial_confidence

        # Skip noise-only false positives from active issue stream while logging count
        if status == "FALSE_POSITIVE":
            logger.debug("[V2] Filtered FALSE_POSITIVE candidate from %s: %s", cand.tool_name, cand.title)
            continue

        conf_map = {
            "CONFIRMED": "CERTAIN",
            "POTENTIAL": "FIRM",
            "UNVERIFIED": "TENTATIVE",
            "INFORMATIONAL": "CERTAIN",
        }
        conf_score = conf_map.get(status, "TENTATIVE")

        dedup_key = cand.technical_issue_type.upper().strip()
        existing = grouped.get(dedup_key)

        if existing is None:
            grouped[dedup_key] = VerifiedFinding(
                technical_issue_type=dedup_key,
                issue_category=cand.issue_category,
                title=cand.title,
                description=cand.description,
                severity=cand.severity,
                verification_status=status,
                confidence_score=conf_score,
                primary_tool=cand.tool_name,
                originating_execution_ids=[cand.tool_execution_id],
                contributing_tools=[cand.tool_name],
                evidence={
                    **cand.evidence,
                    "originating_executions": [
                        {"tool": cand.tool_name, "execution_id": cand.tool_execution_id}
                    ],
                },
                cve_ids=list(cand.cve_ids),
                cwe_ids=list(cand.cwe_ids),
                remediation=cand.remediation,
                references=list(cand.references),
                requires_manual_review=cand.requires_manual_review,
            )
        else:
            # Corroborate across tools and escalate confidence/severity if stronger
            if cand.tool_execution_id not in existing.originating_execution_ids:
                existing.originating_execution_ids.append(cand.tool_execution_id)
                orig = list(existing.evidence.get("originating_executions") or [])
                orig.append({"tool": cand.tool_name, "execution_id": cand.tool_execution_id})
                existing.evidence["originating_executions"] = orig

            if cand.tool_name not in existing.contributing_tools:
                existing.contributing_tools.append(cand.tool_name)

            if _CONFIDENCE_RANK.get(status, 0) > _CONFIDENCE_RANK.get(existing.verification_status, 0):
                existing.verification_status = status
                existing.confidence_score = conf_score

            if _SEVERITY_RANK.get(cand.severity, 0) > _SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = cand.severity

            existing.cve_ids = sorted(set(existing.cve_ids) | set(cand.cve_ids))
            existing.cwe_ids = sorted(set(existing.cwe_ids) | set(cand.cwe_ids))
            existing.references = list(dict.fromkeys([*existing.references, *cand.references]))
            existing.requires_manual_review = existing.requires_manual_review or cand.requires_manual_review

    # Sort highest severity & confidence first
    results = sorted(
        grouped.values(),
        key=lambda vf: (_SEVERITY_RANK.get(vf.severity, 0), _CONFIDENCE_RANK.get(vf.verification_status, 0)),
        reverse=True,
    )
    return results

