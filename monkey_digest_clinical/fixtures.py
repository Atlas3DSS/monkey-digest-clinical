# SPDX-License-Identifier: Apache-2.0
"""100% Generic Synthetic Clinical & Workers'-Compensation Test Fixtures.

Provides 10 synthetic cases (`PATIENT_SYNTH_001` .. `PATIENT_SYNTH_010`) with
invented 555 phone numbers, synthetic claim IDs (`WC-SYNTH-2026-001..010`), and
zero real patient or proprietary data. Exercises all 5 seats, HIPAA 45 CFR
164.512(l) / 164.502(b) boundaries, and slop shapes CS-01 through CS-05.
"""

from __future__ import annotations

import copy
from typing import Any


def _base_team() -> list[dict[str, str]]:
    """Build the default synthetic care-coordination contact roster.

    Returns:
        List of synthetic doctor, nurse, and adjuster contact dicts using
        invented 555 telephone numbers.
    """
    return [
        {"role": "doctor", "name": "Dr. A. Patel, MD", "phone": "555-0101"},
        {"role": "nurse", "name": "M. Rivera, RN", "phone": "555-0102"},
        {"role": "adjuster", "name": "K. Brooks, AIC", "phone": "555-0103"},
    ]


_SYNTHETIC_CASES: tuple[dict[str, Any], ...] = (
    {
        "case_id": "PATIENT_SYNTH_001",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-001",
            "injury_date": "2026-08-10",
            "claim_status": "open",
            "body_part": "Right shoulder rotator cuff",
            "body_part_plain": "Right shoulder",
            "accepted_condition": "Right shoulder strain",
        },
        "worker": {
            "display_name": "Worker SYNTH-001",
            "job_title": "Warehouse Picker",
        },
        "diagnosis": {
            "icd10": "M75.111",
            "description": "Incomplete right rotator cuff tear",
        },
        "wage_benefits": {
            "type": "TTD",
            "weekly_rate_usd": 640,
            "label": "Temporary Total Disability (TTD)",
        },
        "work_status": {
            "duty_level": "Full duty",
            "effective_from": "2026-12-01",
            "effective_through": "2026-12-30",
            "restrictions": [],
            "prior_restrictions": [
                "No lifting over 10 lbs",
                "No overhead reaching",
            ],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "2027-01-15",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-12-01",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Patient is NOT cleared for full duty. "
                    "Denies chest pain. Continue 10 lbs lifting cap."
                ),
                "summary": (
                    "Patient reports chest pain and improved "
                    "range of motion."
                ),
            }
        ],
        "authorizations": [
            {
                "id": "AUTH-001",
                "service": "Physical therapy 8 visits",
                "status": "Approved",
                "decided_date": "2026-11-18",
            }
        ],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-11-20",
            "told_to_worker": True,
            "detail": "Light packing bench",
        },
        "adjuster_notes": [
            {
                "date": "2026-12-02",
                "text": "Reserve review scheduled for Q1.",
            }
        ],
        "nurse_chart_notes": [
            {
                "date": "2026-12-02",
                "text": "Billable care coordination 0.4 hr.",
            }
        ],
        "records_reviews": [
            {
                "id": "RR-001",
                "status": "Draft",
                "summary": "Internal unsigned draft review",
            }
        ],
        "appointments": [
            {
                "date": "2026-12-22",
                "time": "10:00 AM",
                "kind": "Orthopedic follow-up",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_002",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-002",
            "injury_date": "2026-09-02",
            "claim_status": "open",
            "body_part": "Lumbar spine L4-L5",
            "body_part_plain": "Lower back",
            "accepted_condition": "Lumbar strain",
        },
        "worker": {
            "display_name": "Worker SYNTH-002",
            "job_title": "Delivery Driver",
        },
        "diagnosis": {
            "icd10": "M51.26",
            "description": "Lumbar intervertebral disc displacement",
        },
        "wage_benefits": {
            "type": "TPD",
            "weekly_rate_usd": 410,
            "label": "Temporary Partial Disability (TPD)",
        },
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-12-05",
            "effective_through": "2026-12-28",
            "restrictions": [
                "No lifting over 10 lbs",
                "May lift up to 35 lbs occasionally",
                "Stand max 2 hours",
                "Work up to 6 hours",
            ],
            "prior_restrictions": [
                "No lifting over 10 lbs",
                "No commercial driving",
            ],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "2027-02-01",
            "sent_to_employer": False,
            "released_to_worker": False,
            "last_sent_to_employer": {
                "duty_level": "Modified duty",
                "effective_from": "2026-11-05",
                "effective_through": "2026-12-05",
                "restrictions": [
                    "No lifting over 10 lbs",
                    "No commercial driving",
                ],
            },
            "last_released_to_worker": {
                "duty_level": "Modified duty",
                "effective_through": "2026-12-05",
                "restrictions": [
                    "No lifting over 10 lbs",
                    "No commercial driving",
                ],
            },
        },
        "clinical_notes": [
            {
                "date": "2026-12-05",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Steady lumbar progress. "
                    "No fracture seen on imaging."
                ),
            }
        ],
        "authorizations": [],
        "accommodation": {
            "answer": "No",
            "answered_date": "2026-12-04",
            "told_to_worker": False,
            "detail": "No seated dispatch shifts",
        },
        "adjuster_notes": [
            {
                "date": "2026-12-05",
                "text": "Internal wage-loss check pending.",
            }
        ],
        "nurse_chart_notes": [
            {
                "date": "2026-12-05",
                "text": "Billable provider call 0.3 hr.",
            }
        ],
        "records_reviews": [],
        "appointments": [
            {
                "date": "2026-12-28",
                "time": "2:00 PM",
                "kind": "Spine recheck",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_003",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-003",
            "injury_date": "2026-07-14",
            "claim_status": "open",
            "body_part": "Left knee meniscus",
            "body_part_plain": "Left knee",
            "accepted_condition": "Left knee sprain",
        },
        "worker": {
            "display_name": "Worker SYNTH-003",
            "job_title": "Assembly Technician",
        },
        "diagnosis": {
            "icd10": "S83.242A",
            "description": "Left medial meniscus tear",
        },
        "wage_benefits": {
            "type": "TTD",
            "weekly_rate_usd": 580,
            "label": "Temporary Total Disability (TTD)",
        },
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-12-01",
            "effective_through": "2026-12-31",
            "restrictions": [
                "Seated work only",
                "No kneeling or squatting",
            ],
            "prior_restrictions": [
                "Seated work only",
                "No kneeling or squatting",
            ],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "2027-01-30",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-12-01",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Persistent joint-line tenderness after 6 weeks of PT; "
                    "MRI ordered."
                ),
            }
        ],
        "authorizations": [
            {
                "id": "AUTH-003A",
                "service": "MRI left knee",
                "status": "Denied",
                "decided_date": "2026-12-03",
                "denial_reason": (
                    "Not medically necessary; does not meet guidelines."
                ),
            },
            {
                "id": "AUTH-003B",
                "service": "Physical therapy 6 visits",
                "status": "Pending",
                "requested_date": "2026-12-01",
            },
            {
                "id": "AUTH-003C",
                "service": "Physical therapy 6 visits",
                "status": "Under review",
                "requested_date": "2026-12-06",
            },
        ],
        "accommodation": {
            "answer": "Part",
            "answered_date": "2026-12-02",
            "told_to_worker": True,
            "detail": "4 hours seated inspection",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [
            {
                "id": "RR-003",
                "status": "Released",
                "summary": "Signed summary of prior therapy notes",
            }
        ],
        "appointments": [
            {
                "date": "2026-12-29",
                "time": "9:30 AM",
                "kind": "Orthopedic visit",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_004",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-004",
            "injury_date": "2026-05-19",
            "claim_status": "open",
            "body_part": "Cervical spine C5-C6",
            "body_part_plain": "Neck",
            "accepted_condition": "Cervical radiculopathy",
        },
        "worker": {
            "display_name": "Worker SYNTH-004",
            "job_title": "Maintenance Mechanic",
        },
        "diagnosis": {
            "icd10": "M54.12",
            "description": "Cervical radiculopathy",
        },
        "wage_benefits": {
            "type": "TTD",
            "weekly_rate_usd": 720,
            "label": "Temporary Total Disability (TTD)",
        },
        "work_status": {
            "duty_level": "Off work",
            "effective_from": "2026-11-25",
            "effective_through": "2026-12-25",
            "restrictions": [],
            "prior_restrictions": [],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-11-25",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Ongoing C6 sensory deficit; remains off work "
                    "pending EMG."
                ),
            }
        ],
        "ime_report": {
            "date": "2026-12-04",
            "examiner": "Dr. R. Chen, MD (IME)",
            "duty_opinion": "Full duty",
            "mmi_opinion": "At MMI",
            "causation_disputed": True,
            "summary": (
                "Attributes symptoms to degenerative changes; "
                "opines full duty and MMI."
            ),
        },
        "authorizations": [],
        "accommodation": {
            "answer": "No",
            "answered_date": "2026-11-26",
            "told_to_worker": True,
            "detail": "Worker off work",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [
            {
                "date": "2026-12-23",
                "time": "11:00 AM",
                "kind": "Neurology follow-up",
                "kind_plain": "Specialist visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_005",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-005",
            "injury_date": "2026-06-11",
            "claim_status": "open",
            "body_part": "Right wrist carpal tunnel",
            "body_part_plain": "Right wrist",
            "accepted_condition": "Right wrist tendinitis",
        },
        "worker": {
            "display_name": "Worker SYNTH-005",
            "job_title": "Packaging Operator",
        },
        "diagnosis": {
            "icd10": "M65.9",
            "description": "Right wrist tenosynovitis",
        },
        "wage_benefits": {
            "type": "TPD",
            "weekly_rate_usd": 390,
            "label": "Temporary Partial Disability (TPD)",
        },
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-10-15",
            "effective_through": "2026-11-15",
            "restrictions": [
                (
                    "No repetitive gripping due to right wrist herniation "
                    "and surgery risk"
                ),
                "No lifting over 15 lbs",
            ],
            "prior_restrictions": ["No lifting over 15 lbs"],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "2026-12-20",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-10-15",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Wrist brace helpful. Unrelated prior history of "
                    "anxiety and prenatal visit noted in chart."
                ),
            }
        ],
        "authorizations": [],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-10-16",
            "told_to_worker": True,
            "detail": "Label check station",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_006",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-006",
            "injury_date": "2026-10-01",
            "claim_status": "open",
            "body_part": "Left ankle sprain",
            "body_part_plain": "Left ankle",
            "accepted_condition": "Left ankle lateral sprain",
        },
        "worker": {
            "display_name": "Worker SYNTH-006",
            "job_title": "Stock Clerk",
        },
        "diagnosis": {
            "icd10": "S93.402A",
            "description": "Left ankle sprain",
        },
        "wage_benefits": {
            "type": "TPD",
            "weekly_rate_usd": 300,
            "label": "Temporary Partial Disability (TPD)",
        },
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-12-08",
            "effective_through": "2026-12-30",
            "restrictions": ["No ladders", "May lift up to 20 lbs"],
            "prior_restrictions": ["No ladders", "May lift up to 20 lbs"],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "2027-01-10",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-12-08",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Ankle swelling resolved. "
                    "Tolerating physical therapy well."
                ),
            }
        ],
        "authorizations": [
            {
                "id": "AUTH-006",
                "service": "Physical therapy 4 visits",
                "status": "Approved",
                "decided_date": "2026-12-01",
            }
        ],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-12-09",
            "told_to_worker": True,
            "detail": "Floor-level stocking",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [
            {
                "date": "2026-12-29",
                "time": "1:30 PM",
                "kind": "Follow-up visit",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_007",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-007",
            "injury_date": "2026-08-22",
            "claim_status": "open",
            "body_part": "Right elbow epicondylitis",
            "body_part_plain": "Right elbow",
            "accepted_condition": "Lateral epicondylitis",
        },
        "worker": {
            "display_name": "Worker SYNTH-007",
            "job_title": "Machine Operator",
        },
        "diagnosis": {
            "icd10": "M77.11",
            "description": "Right lateral epicondylitis",
        },
        "wage_benefits": {},
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-12-02",
            "effective_through": "2026-12-29",
            "restrictions": ["No lifting over 15 lbs"],
            "prior_restrictions": ["No lifting over 15 lbs"],
            "mmi_status": "At MMI",
            "expected_full_duty_date": "2027-01-05",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-12-02",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Patient cannot be placed at MMI yet; "
                    "doctor does not recommend surgery."
                ),
            }
        ],
        "authorizations": [
            {
                "id": "AUTH-007",
                "service": "Right elbow surgery",
                "status": "Pending",
                "requested_date": "2026-12-02",
            }
        ],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-12-03",
            "told_to_worker": True,
            "detail": "Quality audit desk",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [
            {
                "date": "2026-12-28",
                "time": "10:15 AM",
                "kind": "Elbow recheck",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_008",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-008",
            "injury_date": "2026-04-03",
            "claim_status": "closed",
            "body_part": "Left thumb contusion",
            "body_part_plain": "Left thumb",
            "accepted_condition": "Left thumb contusion",
        },
        "worker": {
            "display_name": "Worker SYNTH-008",
            "job_title": "Inventory Clerk",
        },
        "diagnosis": {
            "icd10": "S60.012A",
            "description": "Left thumb contusion",
        },
        "wage_benefits": {},
        "work_status": {
            "duty_level": "Full duty",
            "effective_from": "2026-06-15",
            "effective_through": "",
            "restrictions": [],
            "prior_restrictions": [],
            "mmi_status": "At MMI",
            "expected_full_duty_date": "2026-06-15",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-06-15",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Full painless grip strength restored. "
                    "Released to full duty at MMI."
                ),
            }
        ],
        "authorizations": [],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-06-15",
            "told_to_worker": True,
            "detail": "Returned to regular role",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_009",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-009",
            "injury_date": "2026-09-18",
            "claim_status": "open",
            "body_part": "Thoracic spine strain",
            "body_part_plain": "Upper back",
            "accepted_condition": "Thoracic paraspinal strain",
        },
        "worker": {
            "display_name": "Worker SYNTH-009",
            "job_title": "Line Cook",
        },
        "diagnosis": {
            "icd10": "S29.012A",
            "description": "Thoracic back wall muscle strain",
        },
        "wage_benefits": {
            "type": "TPD",
            "weekly_rate_usd": 350,
            "label": "Temporary Partial Disability (TPD)",
        },
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-12-07",
            "effective_through": "",
            "restrictions": ["May lift up to 40 lbs"],
            "prior_restrictions": ["May lift up to 15 lbs"],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-12-07",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Upper back soreness improving slowly with "
                    "home exercises."
                ),
            }
        ],
        "authorizations": [],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-12-08",
            "told_to_worker": True,
            "detail": "Prep station",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [
            {
                "date": "2026-12-30",
                "time": "3:00 PM",
                "kind": "Primary recheck",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
    {
        "case_id": "PATIENT_SYNTH_010",
        "synthetic": True,
        "claim": {
            "claim_number": "WC-SYNTH-2026-010",
            "injury_date": "2026-07-28",
            "claim_status": "open",
            "body_part": "Right knee patellar tendinitis",
            "body_part_plain": "Right knee",
            "accepted_condition": "Right patellar tendinitis",
        },
        "worker": {
            "display_name": "Worker SYNTH-010",
            "job_title": "Facilities Technician",
        },
        "diagnosis": {
            "icd10": "M76.51",
            "description": "Right patellar tendinitis",
        },
        "wage_benefits": {
            "type": "TTD",
            "weekly_rate_usd": 610,
            "label": "Temporary Total Disability (TTD)",
        },
        "work_status": {
            "duty_level": "Modified duty",
            "effective_from": "2026-12-03",
            "effective_through": "2026-12-27",
            "restrictions": ["No kneeling", "No lifting over 20 lbs"],
            "prior_restrictions": ["No kneeling", "No lifting over 20 lbs"],
            "mmi_status": "Not at MMI",
            "expected_full_duty_date": "2027-01-25",
            "sent_to_employer": True,
            "released_to_worker": True,
        },
        "clinical_notes": [
            {
                "date": "2026-12-03",
                "author": "Dr. A. Patel, MD",
                "text": (
                    "Tolerating eccentric knee program; "
                    "non-claim diabetes noted."
                ),
                "segregated_non_claim": True,
            }
        ],
        "authorizations": [
            {
                "id": "AUTH-010",
                "service": "Work conditioning 2 weeks",
                "status": "Denied",
                "decided_date": "2026-12-04",
                "appeal_deadline": "2027-01-03",
                "denial_reason": (
                    "Denied after visit of 2026-12-03: conservative care "
                    "incomplete per page 14 PT log."
                ),
            }
        ],
        "accommodation": {
            "answer": "Yes",
            "answered_date": "2026-12-04",
            "told_to_worker": True,
            "detail": "Bench repair",
        },
        "adjuster_notes": [],
        "nurse_chart_notes": [],
        "records_reviews": [],
        "appointments": [
            {
                "date": "2026-12-26",
                "time": "9:00 AM",
                "kind": "Sports medicine follow-up",
                "kind_plain": "Doctor visit",
                "provider": "Dr. A. Patel, MD",
            }
        ],
        "team": _base_team(),
    },
)


def synthetic_cases() -> dict[str, dict[str, Any]]:
    """Return fresh deep copies of all 10 synthetic clinical/WC fixtures.

    Returns:
        Dictionary mapping each ``PATIENT_SYNTH_001``..``PATIENT_SYNTH_010``
        case identifier to an independent deep-copied case dictionary.
    """
    return {c["case_id"]: copy.deepcopy(c) for c in _SYNTHETIC_CASES}


def get_synthetic_case(case_id: str) -> dict[str, Any]:
    """Return one deep-copied synthetic fixture by case identifier.

    Args:
        case_id: Synthetic case identifier (``PATIENT_SYNTH_001`` through
            ``PATIENT_SYNTH_010``).

    Returns:
        Deep copy of the requested synthetic case dictionary.

    Raises:
        KeyError: If ``case_id`` does not match any bundled fixture.
    """
    cases = synthetic_cases()
    if case_id not in cases:
        raise KeyError(f"Unknown synthetic case_id: {case_id!r}")
    return cases[case_id]
