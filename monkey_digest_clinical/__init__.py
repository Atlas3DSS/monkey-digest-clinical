# SPDX-License-Identifier: Apache-2.0
"""Monkey Digest Clinical: library-first clinical & workers-comp toolkit.

Pure Python 3.10+ standard library only. Designed to be embedded inside any
clinical or workers'-compensation workbench with zero lock-in and zero cloud
egress. NOT medical or legal advice; clinician retains 100% clinical authority.
"""

from .digest import (
    DISCLAIMER,
    IntegrationAdapter,
    count_words_all_three,
    render_seat_digest,
)
from .fixtures import get_synthetic_case, synthetic_cases
from .ledger import (
    ALLOWED_ACTOR_ROLES,
    ALLOWED_AUDIT_EVENTS,
    ALLOWED_META_BOOL_KEYS,
    ALLOWED_META_ENUMS,
    ALLOWED_META_INT_KEYS,
    DEFAULT_ACTOR_SALT,
    MAX_JSON_DEPTH,
    MAX_RECEIPT_BYTES,
    RETENTION_DAYS_HIPAA,
    AuditReceipt,
    ClinicalAuditLedger,
    LedgerIntegrityError,
    canonical_json,
    canonical_sha256,
    check_json_depth,
    opaque_actor_id,
    safe_json_loads,
)
from .seat_wall import (
    CANONICAL_SEATS,
    DEFAULT_SEAT_WRITE_ALLOWLIST,
    POLICY_AXES,
    PolicyQueryResult,
    PolicyRule,
    SeatWallPolicy,
    check_object_depth,
    default_clinical_policy_rules,
    validate_case_payload,
)
from .slop_detector import ClinicalSlopAnalyzer, SlopFinding

__all__ = [
    "ALLOWED_ACTOR_ROLES",
    "ALLOWED_AUDIT_EVENTS",
    "ALLOWED_META_BOOL_KEYS",
    "ALLOWED_META_ENUMS",
    "ALLOWED_META_INT_KEYS",
    "AuditReceipt",
    "CANONICAL_SEATS",
    "ClinicalAuditLedger",
    "ClinicalSlopAnalyzer",
    "DEFAULT_ACTOR_SALT",
    "DEFAULT_SEAT_WRITE_ALLOWLIST",
    "DISCLAIMER",
    "IntegrationAdapter",
    "LedgerIntegrityError",
    "MAX_JSON_DEPTH",
    "MAX_RECEIPT_BYTES",
    "POLICY_AXES",
    "PolicyQueryResult",
    "PolicyRule",
    "RETENTION_DAYS_HIPAA",
    "SeatWallPolicy",
    "SlopFinding",
    "canonical_json",
    "canonical_sha256",
    "check_json_depth",
    "check_object_depth",
    "count_words_all_three",
    "default_clinical_policy_rules",
    "get_synthetic_case",
    "opaque_actor_id",
    "render_seat_digest",
    "safe_json_loads",
    "synthetic_cases",
    "validate_case_payload",
]

__version__ = "0.1.0"
