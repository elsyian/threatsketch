"""The STRIDE rule set, expressed as data.

Each rule says *what it applies to* (a component or a flow), *when* it fires
(a small dictionary of conditions interpreted by :mod:`threatsketch.engine`),
and what to tell the reader. Adding a rule should never need new code unless
it needs a new kind of condition.

``ncsc`` names the NCSC cyber security design principle category the
mitigations support; ``attack`` lists MITRE ATT&CK techniques an attacker
would plausibly use against the weakness. Rules about missing *detection*
(audit logging) deliberately have no technique: a logging gap is not itself
an attacker behaviour, and mapping it to e.g. T1070 (Indicator Removal)
would be misleading.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

STRIDE: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)

# Ordered from least to most severe.
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

# NCSC cyber security design principle categories, worded as the NCSC publishes them:
# https://www.ncsc.gov.uk/collection/cyber-security-design-principles
ESTABLISH_CONTEXT = "Establish the context"
COMPROMISE_DIFFICULT = "Making compromise difficult"
DISRUPTION_DIFFICULT = "Making disruption difficult"
DETECTION_EASIER = "Making compromise detection easier"
REDUCE_IMPACT = "Reducing the impact of compromise"

DATA_STORES = ["database", "storage"]
SERVICES = ["web_app", "api", "service"]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    applies_to: str  # "component" or "flow"
    when: Mapping[str, Any]
    description: str
    mitigations: tuple[str, ...]
    ncsc: str
    attack: tuple[str, ...] = ()
    # Bump severity one level when the flow carries "restricted" data.
    escalate_on_restricted: bool = False


RULES: tuple[Rule, ...] = (
    # --- Spoofing ----------------------------------------------------------
    Rule(
        id="TS-S-001",
        title="Unauthenticated access to an API",
        category="Spoofing",
        severity="high",
        applies_to="flow",
        when={"target_type": ["api"], "authenticated": False},
        description="{source} calls {target} over {protocol} without authenticating, so anyone who can "
        "reach the API can pretend to be {source}.",
        mitigations=(
            "Require authentication on every API route by default (e.g. OAuth 2.0 / OIDC tokens or mTLS).",
            "Make unauthenticated routes an explicit, reviewed exception.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1190",),
        escalate_on_restricted=True,
    ),
    Rule(
        id="TS-S-002",
        title="Unauthenticated connection to a data store",
        category="Spoofing",
        severity="critical",
        applies_to="flow",
        when={"target_type": DATA_STORES, "authenticated": False},
        description="{source} connects to {target} without authenticating. Any process that can reach "
        "{target} can read or change its data.",
        mitigations=(
            "Enforce authentication on the data store and disable anonymous/public access.",
            "Prefer short-lived, workload-bound credentials (e.g. IAM roles) over static passwords.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1530",),
    ),
    Rule(
        id="TS-S-003",
        title="User-facing app without multi-factor authentication",
        category="Spoofing",
        severity="medium",
        applies_to="component",
        when={"type": ["web_app"], "receives_from": ["user"], "missing_control": "mfa"},
        description="People sign in to {name} without MFA, so a phished or reused password is enough "
        "to take over an account.",
        mitigations=(
            "Offer MFA to all users and enforce it for privileged roles.",
            "Detect credential stuffing (impossible travel, high failure rates) and lock out gracefully.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1110", "T1078"),
    ),
    Rule(
        id="TS-S-004",
        title="Devices share credentials or lack a unique identity",
        category="Spoofing",
        severity="high",
        applies_to="component",
        when={"type": ["device"], "missing_control": "device_identity"},
        description="{name} has no unique per-device identity. Credentials pulled from one unit could "
        "be used to impersonate the whole fleet.",
        mitigations=(
            "Provision a unique key pair per device at manufacture, ideally in a secure element/TPM.",
            "Support revoking an individual device without affecting the rest of the fleet.",
        ),
        ncsc=REDUCE_IMPACT,
    ),
    # --- Tampering ---------------------------------------------------------
    Rule(
        id="TS-T-001",
        title="Sensitive data in transit is not integrity-protected",
        category="Tampering",
        severity="medium",
        applies_to="flow",
        when={"encrypted": False, "min_data": "confidential"},
        description="{Data} data travels from {source} to {target} over {protocol} without encryption, so "
        "anyone on the path can alter it undetected.",
        mitigations=(
            "Use TLS 1.2+ (or an equivalent authenticated channel) for this flow.",
            "Where TLS is impractical, sign messages so the receiver can verify integrity.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1565.002", "T1557"),
        escalate_on_restricted=True,
    ),
    Rule(
        id="TS-T-002",
        title="Untrusted input is not validated",
        category="Tampering",
        severity="high",
        applies_to="component",
        when={"type": ["web_app", "api"], "missing_control": "input_validation"},
        description="{name} does not declare input validation, leaving it open to injection attacks "
        "(SQL, command, template, deserialisation).",
        mitigations=(
            "Validate input against an allow-list schema at the edge of the component.",
            "Use parameterised queries and context-aware output encoding.",
            "Add SAST/DAST checks for injection to the CI pipeline.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1190",),
    ),
    Rule(
        id="TS-T-003",
        title="Public web app without a web application firewall",
        category="Tampering",
        severity="medium",
        applies_to="component",
        when={"type": ["web_app"], "public": True, "missing_control": "waf"},
        description="{name} is exposed to the internet without a WAF, so commodity scanning and "
        "exploit traffic reaches the application directly.",
        mitigations=(
            "Put a managed WAF with a maintained rule set in front of the app.",
            "Treat the WAF as defence in depth - it does not replace fixing the app.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1190",),
    ),
    Rule(
        id="TS-T-004",
        title="Unauthenticated writes to a message queue",
        category="Tampering",
        severity="medium",
        applies_to="flow",
        when={"target_type": ["queue"], "authenticated": False},
        description="{source} publishes to {target} without authenticating, so forged or replayed "
        "messages could drive downstream consumers.",
        mitigations=(
            "Require authenticated publishers with per-topic permissions.",
            "Have consumers validate message schema and, for sensitive actions, a signature.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1565",),
        escalate_on_restricted=True,
    ),
    Rule(
        id="TS-T-005",
        title="Unsigned firmware or software updates",
        category="Tampering",
        severity="high",
        applies_to="component",
        when={"type": ["device"], "missing_control": "signed_updates"},
        description="{name} installs updates without verifying a signature, so a compromised update "
        "channel could push malicious firmware.",
        mitigations=(
            "Sign update images and verify the signature (and version, to stop rollback) on the device.",
            "Keep signing keys in an HSM with a separate approval step for releases.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1195.002",),
    ),
    # --- Repudiation -------------------------------------------------------
    Rule(
        id="TS-R-001",
        title="Data store without audit logging",
        category="Repudiation",
        severity="medium",
        applies_to="component",
        when={"type": DATA_STORES, "missing_control": "audit_logging"},
        description="Access to {name} is not audit-logged, so it would be hard to prove who read or "
        "changed data after an incident.",
        mitigations=(
            "Enable data-access audit logs and ship them to a central, append-only store.",
            "Alert on unusual bulk reads or access outside normal service identities.",
        ),
        ncsc=DETECTION_EASIER,
    ),
    Rule(
        id="TS-R-002",
        title="Service without audit logging",
        category="Repudiation",
        severity="low",
        applies_to="component",
        when={"type": SERVICES, "missing_control": "audit_logging"},
        description="{name} does not record security-relevant events (logins, permission changes, "
        "admin actions), which weakens investigations.",
        mitigations=(
            "Log authentication, authorisation failures and admin actions with a user/request ID.",
            "Forward logs to a SIEM and keep them beyond the attacker's reach.",
        ),
        ncsc=DETECTION_EASIER,
    ),
    Rule(
        id="TS-R-003",
        title="Anonymous submission of sensitive data",
        category="Repudiation",
        severity="low",
        applies_to="flow",
        when={"source_type": ["user"], "authenticated": False, "min_data": "confidential"},
        description="{source} sends {data} data to {target} without being identified, so actions cannot "
        "be reliably attributed to a person.",
        mitigations=(
            "Tie sensitive actions to an authenticated session or a verified identity.",
            "Record request metadata (time, source, session) alongside the action.",
        ),
        ncsc=DETECTION_EASIER,
    ),
    # --- Information disclosure -------------------------------------------
    Rule(
        id="TS-I-001",
        title="Unencrypted flow crosses a trust boundary",
        category="Information Disclosure",
        severity="high",
        applies_to="flow",
        when={"crosses_boundary": True, "encrypted": False},
        description="{Data} data leaves one trust zone for another ({source} -> {target}) over "
        "{protocol} without encryption and can be read in transit.",
        mitigations=(
            "Encrypt the flow with TLS 1.2+ and verify certificates.",
            "If the protocol cannot do TLS, tunnel it (VPN/IPsec) across the boundary.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1040", "T1557"),
        escalate_on_restricted=True,
    ),
    Rule(
        id="TS-I-002",
        title="Data at rest is not encrypted",
        category="Information Disclosure",
        severity="high",
        applies_to="component",
        when={"type": DATA_STORES, "missing_control": "encryption_at_rest"},
        description="{name} does not encrypt stored data, so leaked snapshots, backups or disks expose "
        "everything in it.",
        mitigations=(
            "Turn on encryption at rest with a managed key (KMS) and restrict key usage.",
            "Make sure snapshots and backups inherit the same encryption.",
        ),
        ncsc=REDUCE_IMPACT,
        attack=("T1530",),
    ),
    Rule(
        id="TS-I-003",
        title="Sensitive data shared with a third party",
        category="Information Disclosure",
        severity="medium",
        applies_to="flow",
        when={"target_type": ["external_service"], "min_data": "confidential"},
        description="{Data} data is sent from {source} to the third party {target}. A breach on their "
        "side becomes your data breach.",
        mitigations=(
            "Minimise and, where possible, pseudonymise what is shared.",
            "Check the supplier's security assurances and contractual data-protection terms.",
        ),
        ncsc=REDUCE_IMPACT,
        escalate_on_restricted=True,
    ),
    Rule(
        id="TS-I-004",
        title="Secrets are not centrally managed",
        category="Information Disclosure",
        severity="medium",
        applies_to="component",
        when={"type": SERVICES, "missing_control": "secret_management"},
        description="{name} does not use a secret manager, so credentials tend to end up in code, "
        "config files or environment dumps.",
        mitigations=(
            "Load secrets at runtime from a vault/secret manager and rotate them automatically.",
            "Add secret scanning to the repository and CI pipeline.",
        ),
        ncsc=REDUCE_IMPACT,
        attack=("T1552",),
    ),
    # --- Denial of service -------------------------------------------------
    Rule(
        id="TS-D-001",
        title="Public endpoint without rate limiting",
        category="Denial of Service",
        severity="medium",
        applies_to="component",
        when={"type": ["web_app", "api"], "public": True, "missing_control": "rate_limiting"},
        description="{name} is internet-facing with no rate limiting, so a single client can exhaust "
        "it or the services behind it.",
        mitigations=(
            "Apply per-client rate limits and request size limits at the edge.",
            "Use a CDN/DDoS protection service and autoscaling with sensible ceilings.",
        ),
        ncsc=DISRUPTION_DIFFICULT,
        attack=("T1498", "T1499"),
    ),
    Rule(
        id="TS-D-002",
        title="Data store without backups",
        category="Denial of Service",
        severity="medium",
        applies_to="component",
        when={"type": DATA_STORES, "missing_control": "backups"},
        description="{name} has no declared backups, so ransomware, a bad migration or an accidental "
        "delete could mean permanent data loss.",
        mitigations=("Take automated backups, keep an immutable/offline copy and test restores regularly.",),
        ncsc=DISRUPTION_DIFFICULT,
        attack=("T1485", "T1486"),
    ),
    Rule(
        id="TS-D-003",
        title="Queue without dead-letter handling",
        category="Denial of Service",
        severity="low",
        applies_to="component",
        when={"type": ["queue"], "missing_control": "dead_letter_queue"},
        description="A malformed message on {name} could be retried forever and block consumers "
        "(a 'poison message').",
        mitigations=("Configure a dead-letter queue with a retry limit and alert when it is not empty.",),
        ncsc=DISRUPTION_DIFFICULT,
    ),
    Rule(
        id="TS-D-004",
        title="Dependency on an external service",
        category="Denial of Service",
        severity="low",
        applies_to="component",
        when={"type": ["external_service"]},
        description="The system depends on {name}, which you do not control. If it is slow or down, "
        "the features that rely on it fail too.",
        mitigations=(
            "Use timeouts, retries with backoff and circuit breakers around the integration.",
            "Decide (and document) how the system should degrade when the dependency is unavailable.",
        ),
        ncsc=DISRUPTION_DIFFICULT,
    ),
    # --- Elevation of privilege -------------------------------------------
    Rule(
        id="TS-E-001",
        title="Untrusted zone reaches a data store directly",
        category="Elevation of Privilege",
        severity="high",
        applies_to="flow",
        when={
            "crosses_boundary": True,
            "source_type": ["user", "external_service", "device"],
            "target_type": DATA_STORES,
        },
        description="{source} talks straight to {target} from another trust zone, skipping the "
        "application layer and its authorisation checks.",
        mitigations=(
            "Route access through an API that enforces authorisation, or use narrowly scoped, "
            "short-lived access grants (e.g. pre-signed URLs).",
            "Keep data stores on private networks with no direct route from untrusted zones.",
        ),
        ncsc=REDUCE_IMPACT,
        attack=("T1190",),
    ),
    Rule(
        id="TS-E-002",
        title="Remote administration protocol crosses a trust boundary",
        category="Elevation of Privilege",
        severity="high",
        applies_to="flow",
        when={"crosses_boundary": True, "protocol": ["ssh", "rdp", "telnet", "vnc", "winrm"]},
        description="{source} reaches {target} over {protocol}, an administrative protocol, from "
        "another trust zone. Stolen admin credentials would give direct control.",
        mitigations=(
            "Broker admin access through a hardened bastion or session manager with MFA.",
            "Grant admin access just-in-time and record sessions.",
        ),
        ncsc=COMPROMISE_DIFFICULT,
        attack=("T1021", "T1078"),
    ),
    Rule(
        id="TS-E-003",
        title="Service runs with more privilege than it needs",
        category="Elevation of Privilege",
        severity="medium",
        applies_to="component",
        when={"type": SERVICES, "missing_control": "least_privilege"},
        description="{name} does not declare least-privilege permissions, so a compromise of it "
        "probably gives an attacker more access than the service ever uses.",
        mitigations=(
            "Give the service its own identity with a minimal, reviewed permission set.",
            "Use infrastructure-as-code policy checks to catch wildcard permissions.",
        ),
        ncsc=REDUCE_IMPACT,
        attack=("T1078",),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def escalate(severity: str) -> str:
    """Return the next severity level up (capped at critical)."""
    index = SEVERITIES.index(severity)
    return SEVERITIES[min(index + 1, len(SEVERITIES) - 1)]
