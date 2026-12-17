"""Shared test fixtures."""

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"

# Make the package importable when tests are run from the repo root without installing.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_BASE = {
    "name": "Tiny app",
    "components": [
        {"id": "user", "type": "user", "public": True},
        {
            "id": "web",
            "name": "Web",
            "type": "web_app",
            "public": True,
            "controls": [
                "waf",
                "rate_limiting",
                "input_validation",
                "mfa",
                "audit_logging",
                "secret_management",
                "least_privilege",
            ],
        },
        {
            "id": "db",
            "name": "DB",
            "type": "database",
            "controls": ["encryption_at_rest", "backups", "audit_logging"],
        },
    ],
    "boundaries": [
        {"id": "internet", "components": ["user"]},
        {"id": "dc", "name": "Data centre", "components": ["web", "db"]},
    ],
    "flows": [
        {
            "from": "user",
            "to": "web",
            "protocol": "HTTPS",
            "data": "internal",
            "authenticated": True,
            "encrypted": True,
        },
        {
            "from": "web",
            "to": "db",
            "protocol": "TLS",
            "data": "confidential",
            "authenticated": True,
            "encrypted": True,
        },
    ],
}


def base_model() -> dict[str, Any]:
    """A well-controlled model that triggers no rules; tests mutate a copy."""
    return copy.deepcopy(_BASE)
