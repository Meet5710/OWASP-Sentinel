"""OWASP Pipeline V2 — Phase & Dependency Manager.

Implements the exact 15-phase sequential assessment pipeline with explicit
inter-phase dependencies so later phases only run once prerequisite discovery
phases have completed and never launch tools missing required context.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class PipelinePhase(enum.IntEnum):
    """Exact 15 phases of OWASP Pipeline V2 in execution order."""

    TARGET_VALIDATION = 1
    NETWORK_RECON = 2
    SUBDOMAIN_DISCOVERY = 3
    PORT_AND_SERVICE_ENUM = 4
    TECHNOLOGY_IDENTIFICATION = 5
    WEB_CONTENT_ENUMERATION = 6
    SECURITY_MISCONFIG_ASSESSMENT = 7
    VULNERABILITY_DETECTION = 8
    INJECTION_ASSESSMENT = 9
    AUTHENTICATION_ASSESSMENT = 10
    CRYPTOGRAPHIC_ASSESSMENT = 11
    SPECIALIZED_ASSESSMENT = 12
    FINDING_VERIFICATION = 13
    OWASP_CLASSIFICATION = 14
    FINAL_REPORT_GENERATION = 15


@dataclass(frozen=True)
class PhaseSpec:
    """Metadata and dependency constraints for a pipeline phase."""

    phase: PipelinePhase
    title: str
    description: str
    depends_on: tuple[PipelinePhase, ...] = field(default_factory=tuple)
    is_tool_phase: bool = True
    requires_explicit_auth_for_intrusive: bool = False


PHASE_SPECS: dict[PipelinePhase, PhaseSpec] = {
    PipelinePhase.TARGET_VALIDATION: PhaseSpec(
        phase=PipelinePhase.TARGET_VALIDATION,
        title="Target Validation",
        description="SSRF guard, DNS resolution, URL parsing, HTTP/HTTPS reachability & TLS probe.",
        depends_on=(),
        is_tool_phase=False,
    ),
    PipelinePhase.NETWORK_RECON: PhaseSpec(
        phase=PipelinePhase.NETWORK_RECON,
        title="Network Reconnaissance",
        description="WHOIS ownership, network boundary, and internet-scale fast port checks.",
        depends_on=(PipelinePhase.TARGET_VALIDATION,),
    ),
    PipelinePhase.SUBDOMAIN_DISCOVERY: PhaseSpec(
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY,
        title="Subdomain Discovery",
        description="Passive and DNS-based subdomain enumeration for domain targets.",
        depends_on=(PipelinePhase.TARGET_VALIDATION,),
    ),
    PipelinePhase.PORT_AND_SERVICE_ENUM: PhaseSpec(
        phase=PipelinePhase.PORT_AND_SERVICE_ENUM,
        title="Port & Service Enumeration",
        description="Active TCP port, service version, banner, and NFS export discovery.",
        depends_on=(PipelinePhase.TARGET_VALIDATION, PipelinePhase.NETWORK_RECON),
    ),
    PipelinePhase.TECHNOLOGY_IDENTIFICATION: PhaseSpec(
        phase=PipelinePhase.TECHNOLOGY_IDENTIFICATION,
        title="Technology Identification",
        description="HTTP probing, web stack fingerprinting, CMS detection, and WAF identification.",
        depends_on=(PipelinePhase.TARGET_VALIDATION, PipelinePhase.PORT_AND_SERVICE_ENUM),
    ),
    PipelinePhase.WEB_CONTENT_ENUMERATION: PhaseSpec(
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION,
        title="Web Content Enumeration",
        description="Directory/file discovery and JS-aware endpoint crawling.",
        depends_on=(PipelinePhase.TECHNOLOGY_IDENTIFICATION,),
    ),
    PipelinePhase.SECURITY_MISCONFIG_ASSESSMENT: PhaseSpec(
        phase=PipelinePhase.SECURITY_MISCONFIG_ASSESSMENT,
        title="Security Misconfiguration Assessment",
        description="Web server hardening, security headers, default files, and exposed config checks.",
        depends_on=(PipelinePhase.TECHNOLOGY_IDENTIFICATION, PipelinePhase.WEB_CONTENT_ENUMERATION),
    ),
    PipelinePhase.VULNERABILITY_DETECTION: PhaseSpec(
        phase=PipelinePhase.VULNERABILITY_DETECTION,
        title="Vulnerability Detection",
        description="Template, signature, and CMS-specific vulnerability scanning.",
        depends_on=(PipelinePhase.TECHNOLOGY_IDENTIFICATION, PipelinePhase.WEB_CONTENT_ENUMERATION),
    ),
    PipelinePhase.INJECTION_ASSESSMENT: PhaseSpec(
        phase=PipelinePhase.INJECTION_ASSESSMENT,
        title="Injection Assessment",
        description="Controlled SQL, NoSQL, XSS, and OS command injection verification.",
        depends_on=(PipelinePhase.WEB_CONTENT_ENUMERATION,),
        requires_explicit_auth_for_intrusive=True,
    ),
    PipelinePhase.AUTHENTICATION_ASSESSMENT: PhaseSpec(
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT,
        title="Authentication Assessment",
        description="SMB/WinRM/JWT authentication posture and session token audits.",
        depends_on=(PipelinePhase.PORT_AND_SERVICE_ENUM, PipelinePhase.TECHNOLOGY_IDENTIFICATION),
        requires_explicit_auth_for_intrusive=True,
    ),
    PipelinePhase.CRYPTOGRAPHIC_ASSESSMENT: PhaseSpec(
        phase=PipelinePhase.CRYPTOGRAPHIC_ASSESSMENT,
        title="Cryptographic Assessment",
        description="TLS protocol versions, cipher suites, and certificate validation checks.",
        depends_on=(PipelinePhase.PORT_AND_SERVICE_ENUM,),
    ),
    PipelinePhase.SPECIALIZED_ASSESSMENT: PhaseSpec(
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        title="Specialized & OSINT Assessment",
        description="Parameter discovery, archive URL mining, exploit advisories, and applicability gating.",
        depends_on=(PipelinePhase.TECHNOLOGY_IDENTIFICATION,),
    ),
    PipelinePhase.FINDING_VERIFICATION: PhaseSpec(
        phase=PipelinePhase.FINDING_VERIFICATION,
        title="Finding Verification & Deduplication",
        description="Evidence-based validation and deduplication across all tool outputs.",
        depends_on=(PipelinePhase.SPECIALIZED_ASSESSMENT,),
        is_tool_phase=False,
    ),
    PipelinePhase.OWASP_CLASSIFICATION: PhaseSpec(
        phase=PipelinePhase.OWASP_CLASSIFICATION,
        title="OWASP Top 10 Classification",
        description="Evidence-based classification across OWASP Top 10 editions (2003-2025, 2025 primary).",
        depends_on=(PipelinePhase.FINDING_VERIFICATION,),
        is_tool_phase=False,
    ),
    PipelinePhase.FINAL_REPORT_GENERATION: PhaseSpec(
        phase=PipelinePhase.FINAL_REPORT_GENERATION,
        title="Final Report & Coverage Generation",
        description="Calculate separated Tool Execution and OWASP Assessment Coverage and finalize report.",
        depends_on=(PipelinePhase.OWASP_CLASSIFICATION,),
        is_tool_phase=False,
    ),
}


class DependencyManager:
    """Validates phase prerequisites and tool-level dependency satisfaction."""

    def __init__(self) -> None:
        self.completed_phases: set[PipelinePhase] = set()
        self.failed_phases: set[PipelinePhase] = set()

    def mark_phase_completed(self, phase: PipelinePhase) -> None:
        self.completed_phases.add(phase)

    def are_phase_dependencies_met(self, phase: PipelinePhase) -> tuple[bool, str]:
        spec = PHASE_SPECS[phase]
        missing = [dep.name for dep in spec.depends_on if dep not in self.completed_phases]
        if missing:
            return False, f"Prerequisite phase(s) not completed: {', '.join(missing)}"
        return True, "Dependencies satisfied"

    def ordered_phases(self) -> list[PhaseSpec]:
        return [PHASE_SPECS[p] for p in sorted(PipelinePhase)]

