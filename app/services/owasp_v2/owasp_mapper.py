"""OWASP Pipeline V2 — OWASP Classification Engine (2003–2025).

Classifies verified findings across all 8 official OWASP Top 10 editions
(2003, 2004, 2007, 2010, 2013, 2017, 2021, 2025), using OWASP Top 10:2025
as the primary current classification.

Classification is driven by technical vulnerability semantics and evidence
via `LineageScannerAlgorithm`, NOT solely by which scanner tool produced it,
and explicitly distinguishes automatically detectable flaws from items
requiring manual review.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.taxonomy.lineage import LineageScannerAlgorithm, OWASP_2025_CATEGORIES

ALL_OWASP_EDITIONS: tuple[str, ...] = ("2025", "2021", "2017", "2013", "2010", "2007", "2004", "2003")

_CATEGORY_TO_2025: dict[str, tuple[str, str]] = {
    "access_control": ("A01:2025", "Broken Access Control"),
    "misconfiguration": ("A02:2025", "Security Misconfiguration"),
    "supply_chain": ("A03:2025", "Software Supply Chain Failures"),
    "cryptographic": ("A04:2025", "Cryptographic Failures"),
    "injection": ("A05:2025", "Injection"),
    "insecure_design": ("A06:2025", "Insecure Design"),
    "authentication": ("A07:2025", "Authentication Failures"),
    "integrity": ("A08:2025", "Software or Data Integrity Failures"),
    "logging_alerting": ("A09:2025", "Security Logging and Alerting Failures"),
    "exceptional_conditions": ("A10:2025", "Mishandling of Exceptional Conditions"),
}


@dataclass
class ClassifiedEditionMapping:
    """One edition-specific OWASP classification entry."""

    edition: str
    category_code: str
    category_title: str
    justification: str
    detection_mode: str  # AUTOMATED or MANUAL_REVIEW_REQUIRED


@dataclass
class OWASPClassificationResult:
    """Complete 2003-2025 OWASP classification for a VerifiedFinding."""

    primary_2025_code: str
    primary_2025_title: str
    theme_id: str
    theme_name: str
    lineage_rationale: str
    detection_mode: str  # AUTOMATED vs MANUAL_REVIEW_REQUIRED
    edition_mappings: list[ClassifiedEditionMapping] = field(default_factory=list)
    historical_evolution: list[dict[str, str]] = field(default_factory=list)


_EDITION_CONTEXT: dict[str, str] = {
    "2025": "Evaluated against OWASP Top 10:2025 current risk taxonomy and modern cloud/API threat posture.",
    "2021": "Mapped to OWASP Top 10:2021 structural model (introducing Insecure Design & SSRF as dedicated categories).",
    "2017": "Mapped to OWASP Top 10:2017 baseline (prior to 2021 category consolidation of Data Exposure & Access Control).",
    "2013": "Mapped to OWASP Top 10:2013 historical standard for enterprise web security benchmarking.",
    "2010": "Mapped to OWASP Top 10:2010 legacy classification (tracking early CSRF, injection, and transport flaws).",
    "2007": "Mapped to OWASP Top 10:2007 legacy baseline (pre-merge insecure communications and cryptographic storage).",
    "2004": "Mapped to OWASP Top 10:2004 early web application flaw classification.",
    "2003": "Mapped to the inaugural OWASP Top 10:2003 standard for cross-decade compliance lineage.",
}


def _build_edition_justification(
    edition: str,
    c_code: str,
    c_title: str,
    title: str,
    description: str,
    contributing_tools: list[str],
    detection_mode: str,
    theme_name: str,
) -> str:
    """Produce a distinct, edition-specific classification justification."""
    tools_str = ", ".join(contributing_tools) if contributing_tools else "automated scanner"
    ed_note = _EDITION_CONTEXT.get(edition, f"Mapped to OWASP Top 10 ({edition}).")
    return (
        f"[{detection_mode}] Under OWASP Top 10 ({edition}), {c_code} ({c_title}) applies because "
        f"'{title}' exhibits {theme_name.lower()} indicators observed by {tools_str}. "
        f"{ed_note} ({description[:140].rstrip('.')}.)"
    )


def classify_verified_finding(
    technical_issue_type: str,
    issue_category: str,
    title: str,
    description: str,
    contributing_tools: list[str],
    requires_manual_review: bool = False,
) -> OWASPClassificationResult:
    """Classify a verified finding across OWASP Top 10:2003–2025 (2025 primary)."""
    code_2025, title_2025 = _CATEGORY_TO_2025.get(
        issue_category, ("A02:2025", OWASP_2025_CATEGORIES["A02:2025"])
    )

    # Determine semantic hint for LineageScannerAlgorithm based on issue_category + issue_type
    semantic_issue = f"{technical_issue_type}_{issue_category.upper()}"
    if issue_category == "injection":
        semantic_issue = f"INJECTION_{technical_issue_type}"
    elif issue_category == "access_control":
        semantic_issue = f"ACCESS_CONTROL_{technical_issue_type}"
    elif issue_category == "cryptographic":
        semantic_issue = f"CRYPTO_TLS_{technical_issue_type}"
    elif issue_category == "supply_chain":
        semantic_issue = f"OUTDATED_SUPPLY_CHAIN_{technical_issue_type}"
    elif issue_category == "authentication":
        semantic_issue = f"AUTH_SESSION_{technical_issue_type}"
    elif issue_category == "integrity":
        semantic_issue = f"INTEGRITY_{technical_issue_type}"
    elif issue_category == "insecure_design":
        semantic_issue = f"DESIGN_ARCHITECTURE_{technical_issue_type}"
    elif issue_category == "logging_alerting":
        semantic_issue = f"LOGGING_ALERTING_{technical_issue_type}"
    elif issue_category == "exceptional_conditions":
        semantic_issue = f"EXCEPTION_ERROR_LEAK_{technical_issue_type}"

    lineage = LineageScannerAlgorithm.resolve_lineage(
        rule_id=f"OWASP-V2-{code_2025.split(':')[0]}",
        technical_issue_type=semantic_issue,
        base_mappings={"2025": f"{code_2025}-{title_2025}"},
    )

    # Enforce explicit primary 2025 category from evidence-based issue_category
    primary_code = code_2025
    primary_title = title_2025

    detection_mode = (
        "MANUAL_REVIEW_REQUIRED"
        if (requires_manual_review or issue_category in ("insecure_design", "logging_alerting"))
        else "AUTOMATED"
    )

    edition_mappings: list[ClassifiedEditionMapping] = []
    multi = dict(lineage.get("multi_edition_mappings") or {})
    multi["2025"] = f"{primary_code}-{primary_title}"

    seen_pairs: set[tuple[str, str]] = set()
    for edition in ALL_OWASP_EDITIONS:
        raw_str = multi.get(edition)
        if not raw_str or "Not Present" in raw_str or "Dropped" in raw_str:
            continue
        for entry in [c.strip() for c in raw_str.split(",") if c.strip()]:
            if "-" in entry:
                c_code, c_title = entry.split("-", 1)
            elif " " in entry:
                c_code, c_title = entry.split(" ", 1)
            else:
                c_code, c_title = entry, entry

            c_code = c_code.strip()[:50]
            c_title = c_title.strip()[:255]
            if (edition, c_code) in seen_pairs:
                continue
            seen_pairs.add((edition, c_code))

            edition_mappings.append(
                ClassifiedEditionMapping(
                    edition=edition,
                    category_code=c_code,
                    category_title=c_title,
                    justification=_build_edition_justification(
                        edition=edition,
                        c_code=c_code,
                        c_title=c_title,
                        title=title,
                        description=description,
                        contributing_tools=contributing_tools,
                        detection_mode=detection_mode,
                        theme_name=lineage["theme_name"],
                    ),
                    detection_mode=detection_mode,
                )
            )

    return OWASPClassificationResult(
        primary_2025_code=primary_code,
        primary_2025_title=primary_title,
        theme_id=lineage["theme_id"],
        theme_name=lineage["theme_name"],
        lineage_rationale=lineage["lineage_rationale"],
        detection_mode=detection_mode,
        edition_mappings=edition_mappings,
        historical_evolution=lineage["evolution"],
    )
