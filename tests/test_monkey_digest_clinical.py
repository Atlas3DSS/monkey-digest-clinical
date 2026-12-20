# SPDX-License-Identifier: Apache-2.0
"""Stdlib and live TCP HTTP test suite for monkey-digest-clinical.

Covers:
  - All 5 canonical seats (doctor, nurse, adjuster, worker, employer)
  - HIPAA 45 CFR 164.512(l), 164.502(b), 164.502(e) & 42 CFR Part 2 walls
  - Strict bool checks, Unicode/obfuscated bleed, segregated note walls
  - EXP3R M2 hard-lane alias ban and order/permutation invariance
  - Clinical slop shapes CS-01..CS-05 (clause bounds and IME conflicts)
  - <=400w digests across 3 counters, PII redaction, HIGH overflow banners
  - IntegrationAdapter protocol structural conformance
  - A07 shared depth-32, NaN/Infinity, and duplicate-key rejection
  - OMNI-LEDGER-SEAM-01 chain-first state binding, canonical receipts,
    trigger audit, tail-truncation anchors, UTC normalization, per-deployment
    actor_salt, and closed zero-PHI <400B receipts
  - Live loopback TCP HTTP server security tests (CSRF 403, RFC 9110, A07)
  - AST stdlib-only import audit and public repository hygiene scan
"""

from __future__ import annotations

import ast
import contextlib
import copy
import http.client
import io
import json
import random
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from monkey_digest_clinical import (
    ALLOWED_ACTOR_ROLES,
    ALLOWED_AUDIT_EVENTS,
    CANONICAL_SEATS,
    DISCLAIMER,
    MAX_JSON_DEPTH,
    MAX_RECEIPT_BYTES,
    ClinicalAuditLedger,
    ClinicalSlopAnalyzer,
    IntegrationAdapter,
    LedgerIntegrityError,
    PolicyRule,
    SeatWallPolicy,
    SlopFinding,
    canonical_json,
    canonical_sha256,
    cli,
    count_words_all_three,
    default_clinical_policy_rules,
    get_synthetic_case,
    opaque_actor_id,
    render_seat_digest,
    safe_json_loads,
    synthetic_cases,
)
from monkey_digest_clinical.server import (
    ClinicalInspectorServer,
    _is_loopback_host,
    _origin_allowed,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_ROOT = REPO_ROOT / "monkey_digest_clinical"


class TestSeatWallAndHipaaM2(unittest.TestCase):
    """Tests for HIPAA seat-wall projections, M2 bitmask rules, and de-id."""
    def test_01_all_five_seats_filter_without_mutating_source(self) -> None:
        """Verify all five seats filter without mutating source."""
        policy = SeatWallPolicy()
        raw = get_synthetic_case("PATIENT_SYNTH_001")
        snap = json.dumps(raw, sort_keys=True)
        for seat in CANONICAL_SEATS:
            proj = policy.filter_case(raw, seat)
            self.assertEqual(proj["seat"], seat)
            self.assertEqual(proj["case_id"], "PATIENT_SYNTH_001")
        self.assertEqual(json.dumps(raw, sort_keys=True), snap)
        with self.assertRaises(ValueError):
            policy.filter_case(raw, "unknown_seat")

    def test_02_employer_seat_blocks_diagnosis_icd_auth_ttd_and_unsent_visits(
        self,
    ) -> None:
        """Verify employer seat blocks diagnosis icd auth ttd and unsent
        visits.
        """
        policy = SeatWallPolicy()
        for cid, case in synthetic_cases().items():
            emp = policy.filter_case(case, "employer")
            blob = json.dumps(emp).lower()
            for forbidden_key in (
                "diagnosis", "clinical_notes", "ime_report", "authorizations",
                "wage_benefits",
                "adjuster_notes",
                "nurse_chart_notes",
                "records_reviews",
            ):
                self.assertNotIn(
                    forbidden_key,
                    emp,
                    f"{cid} leaked {forbidden_key}",
                )
            icd = case["diagnosis"]["icd10"].lower()
            self.assertNotIn(icd, blob, f"{cid} leaked ICD {icd}")
            self.assertNotIn("billable", blob, cid)
            self.assertNotIn("temporary total disability", blob, cid)
            self.assertNotIn("dr. a. patel", blob, cid)

        emp2 = policy.filter_case(
            get_synthetic_case("PATIENT_SYNTH_002"),
            "employer",
        )
        self.assertNotIn("35 lbs", json.dumps(emp2))
        self.assertIn(
            "No lifting over 10 lbs",
            emp2["work_status"]["restrictions"],
        )

        emp5 = policy.filter_case(
            get_synthetic_case("PATIENT_SYNTH_005"),
            "employer",
        )
        self.assertEqual(
            emp5["work_status"]["clinical_bleed_stripped_count"],
            1,
        )
        self.assertNotIn("herniation", json.dumps(emp5).lower())
        self.assertNotIn("surgery", json.dumps(emp5).lower())

    def test_03_doctor_worker_adjuster_and_segregated_note_walls(self) -> None:
        """Verify doctor worker adjuster and segregated note walls."""
        policy = SeatWallPolicy()
        c1 = get_synthetic_case("PATIENT_SYNTH_001")
        doc1 = policy.filter_case(c1, "doctor")
        self.assertNotIn("wage_benefits", doc1)
        self.assertNotIn("adjuster_notes", doc1)
        self.assertNotIn("nurse_chart_notes", doc1)
        self.assertNotIn("told_to_worker", doc1["accommodation"])

        # PATIENT_SYNTH_010 has a segregated_non_claim note -> hidden from
        # doctor, tagged on nurse.
        c10 = get_synthetic_case("PATIENT_SYNTH_010")
        doc10 = policy.filter_case(c10, "doctor")
        self.assertEqual(doc10["segregated_notes_excluded_count"], 1)
        self.assertNotIn(
            "diabetes",
            json.dumps(doc10["clinical_notes"]).lower(),
        )
        nurse10 = policy.filter_case(c10, "nurse")
        seg_notes = [
            n for n in nurse10[
                "clinical_notes"
            ] if n.get("segregated_non_claim") is True
        ]
        self.assertEqual(len(seg_notes), 1)
        self.assertEqual(
            seg_notes[0].get("segregation_tag"),
            "NON_CLAIM_SEGREGATED_45_CFR_164_512_L",
        )

        adj1 = policy.filter_case(c1, "adjuster")
        self.assertNotIn("nurse_chart_notes", adj1)
        self.assertEqual(adj1["records_reviews"], [])

        c3 = get_synthetic_case("PATIENT_SYNTH_003")
        adj3 = policy.filter_case(c3, "adjuster")
        self.assertEqual(len(adj3["records_reviews"]), 1)

        c2 = get_synthetic_case("PATIENT_SYNTH_002")
        wrk2 = policy.filter_case(c2, "worker")
        self.assertNotIn("35 lbs", json.dumps(wrk2))
        self.assertIn(
            "updated at your recent visit",
            wrk2["work_status"]["update_waiting_notice"],
        )
        self.assertNotIn(
            "cannot accommodate",
            wrk2["accommodation"]["status"].lower(),
        )

        wrk3 = policy.filter_case(c3, "worker")
        self.assertIn(
            "part of your restrictions",
            wrk3["accommodation"]["status"].lower(),
        )

    def test_04_m2_hard_lane_alias_ban_type_validation_and_custom_rules(
        self,
    ) -> None:
        # Alias touching a HARD statutory axis or passing raw str instead of
        # sequence must raise ValueError.
        """Verify m2 hard lane alias ban type validation and custom rules."""
        with self.assertRaises(ValueError):
            SeatWallPolicy(soft_aliases={"seat": {"boss": ("employer",)}})
        with self.assertRaises(ValueError):
            SeatWallPolicy(
                soft_aliases={"seat": {"boss": "employer"}},
            )  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            SeatWallPolicy(soft_aliases={"data_class": {"dx": ("diagnosis",)}})
        with self.assertRaises(ValueError):
            SeatWallPolicy(
                soft_aliases={"workflow_lane": {"pa": "prior_auth"}},
            )  # type: ignore[dict-item]

        # Duplicate rule_id must be rejected.
        base_rules = default_clinical_policy_rules()
        dup_rule = PolicyRule(
            idx=len(base_rules),
            rule_id=base_rules[0].rule_id,
            lane="SOFT",
            statute_or_family="TEST",
            title="Duplicate ID",
            required_axes={"workflow_lane": frozenset({"rtw_tracking"})},
            excluded_axes={},
            base_priority=10,
        )
        with self.assertRaises(ValueError):
            SeatWallPolicy(rules=base_rules + (dup_rule,))

        # Soft-only alias is permitted on soft workflow_lane axis.
        pol = SeatWallPolicy(
            soft_aliases={"workflow_lane": {"pa_friction": ("prior_auth",)}}
        )
        q1 = pol.query_rules(
            {
                "seat": "employer",
                "data_class": "diagnosis",
                "workflow_lane": "rtw_tracking",
            }
        )
        q2 = pol.query_rules(
            {
                "workflow_lane": "rtw_tracking",
                "data_class": "diagnosis",
                "seat": "employer",
            }
        )
        self.assertEqual(q1, q2)
        self.assertIn("HARD-EMP-DX-BLOCK", q1.hard_ids)

        # Casing and whitespace canonicalization preserves hard rules; unknown
        # hard values fail closed.
        q_upper = pol.query_rules(
            {"seat": " EMPLOYER ", "data_class": "DIAGNOSIS"}
        )
        self.assertIn("HARD-EMP-DX-BLOCK", q_upper.hard_ids)
        q_unsent = pol.query_rules(
            {
                "seat": "Employer",
                "data_class": "Work_Status",
                "release_state": "UNSENT",
            }
        )
        self.assertIn("HARD-EMP-UNSENT-BLOCK", q_unsent.hard_ids)
        with self.assertRaises(ValueError):
            pol.query_rules(
                {"seat": "employer", "data_class": "unknown_hard_class"}
            )

        # Cangjie X abstention when no soft silo matches (hard bypass still
        # fires).
        q_abs = pol.query_rules(
            {
                "seat": "employer",
                "data_class": "diagnosis",
                "workflow_lane": "novel_unmapped",
            }
        )
        self.assertTrue(q_abs.cangjie_x_abstain)
        self.assertEqual(q_abs.soft_magic_eye, ())
        self.assertIn("HARD-EMP-DX-BLOCK", q_abs.hard_ids)

        # Soft alias fallback works ONLY on soft lane.
        q_alias = pol.query_rules(
            {"data_class": "authorizations", "workflow_lane": "pa_friction"}
        )
        self.assertTrue(q_alias.alias_fallback_used)
        self.assertIn("SOFT-PA-APPEAL", q_alias.soft_magic_eye)

        # Custom HARD PolicyRule is honored dynamically inside filter_case().
        block_ime_rule = PolicyRule(
            idx=len(base_rules),
            rule_id="HARD-DOC-IME-CUSTOM",
            lane="HARD",
            statute_or_family="CUSTOM",
            title="Block IME report from doctor slice",
            required_axes={
                "seat": frozenset({"doctor"}),
                "data_class": frozenset({"ime_report"}),
            },
            excluded_axes={},
            base_priority=99,
        )
        custom_pol = SeatWallPolicy(rules=base_rules + (block_ime_rule,))
        doc4 = custom_pol.filter_case(
            get_synthetic_case("PATIENT_SYNTH_004"),
            "doctor",
        )
        self.assertNotIn("ime_report", doc4)

        pol.record_soft_selection("SOFT-ACCOM-FOLLOWUP")
        with self.assertRaises(ValueError):
            pol.record_soft_selection("HARD-EMP-DX-BLOCK")

    def test_05_hipaa_part2_string_false_and_obfuscation_bypasses(
        self,
    ) -> None:
        """Verify hipaa 164 512l part2 string false and obfuscation bypasses
        closed.
        """
        pol = SeatWallPolicy()
        # 1. String "false"/"0"/"no" must NEVER evaluate truthy as
        # dispatched/released/told/segregated.
        for falsy_str in ("false", "0", "no", "False"):
            c2 = get_synthetic_case("PATIENT_SYNTH_002")
            c2["work_status"]["sent_to_employer"] = falsy_str
            c2["work_status"]["released_to_worker"] = falsy_str
            c2["accommodation"]["told_to_worker"] = falsy_str
            emp = pol.filter_case(c2, "employer")
            wrk = pol.filter_case(c2, "worker")
            self.assertNotIn("35 lbs", json.dumps(emp), falsy_str)
            self.assertNotIn("35 lbs", json.dumps(wrk), falsy_str)
            self.assertNotIn(
                "cannot accommodate",
                wrk["accommodation"]["status"].lower(),
                falsy_str,
            )

        # 2. Employer bleed & PII screening across ALL exposed fields + Part-2
        # + zero-width + dotted + 3-char ICD.
        hostile_restrictions = [
            "Avoid noisy areas due to PTSD and psychotherapy sessions",
            (
                "Morning shift off for methadone clinic and opioid addiction "
                "rehab"
            ),
            "Schedule around alcohol detox and AA counseling",
            "Leave needed for OB-GYN miscarriage and fertility IVF procedure",
            (
                "Break needed for AIDS antiretroviral HAART and Hep C / "
                "syphilis care"
            ),
            "Breaks for insulin-dependent diabetes and chemotherapy",
            "No lifting due to H\u200bIV",
            "No climbing after s\u200burgery and herni\u200bation",
            "Limited reach post s.u.r.g.e.r.y and H.I.V.",
            "Restriction codes B20 F32 F11 apply",
        ]
        c6 = get_synthetic_case("PATIENT_SYNTH_006")
        c6[
            "work_status"
        ]["restrictions"] = hostile_restrictions + ["No lifting over 15 lbs"]
        c6["work_status"]["duty_level"] = "Modified duty for M51.26 HIV B20"
        c6["accommodation"]["detail"] = (
            "Assign quiet desk for psychotherapy and 42 CFR Part 2 methadone "
            "clinic; SSN 123-45-6789"
        )
        c6["worker"]["display_name"] = "Worker SSN 123-45-6789"
        c6["worker"]["job_title"] = "Clerk on chemotherapy"
        emp6 = pol.filter_case(c6, "employer")
        self.assertEqual(
            emp6["work_status"]["restrictions"],
            ["No lifting over 15 lbs"],
        )
        blob = json.dumps(emp6).lower()
        for leak in (
            "ptsd",
            "psychotherapy",
            "methadone",
            "opioid",
            "detox",
            "miscarriage",
            "ivf",
            "haart",
            "syphilis",
            "diabetes",
            "chemotherapy",
            "hiv",
            "surgery",
            "herniation", "b20", "f32", "f11", "m51.26", "123-45-6789",
        ):
            self.assertNotIn(leak, blob, f"Employer slice leaked {leak!r}")

    def test_06_server_side_per_seat_write_allowlist_and_expanded_deid(
        self,
    ) -> None:
        """Verify server side per seat write allowlist and expanded deid."""
        pol = SeatWallPolicy()
        self.assertEqual(
            pol.check_write(
                "employer",
                {},
                {"accommodation_response": {"answer": "Yes"}},
            ),
            [],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {},
                {"authorization_decisions": {"x": "Approved"}},
            ),
            ["authorization_decisions"],
        )
        self.assertEqual(
            pol.check_write("worker", {}, {"clinical_orders": ["MRI"]}),
            ["clinical_orders"],
        )

        samples = [
            ("SSN 123\u200b-45-6789", "ssn"),
            ("123/45/6789", "ssn"),
            ("SS# 123456789", "ssn"),
            ("Call (208)703-1234 or 2087031234", "phone"),
            ("Birthdate: 1981-05-04", "dob"),
            ("DOB: 4 May 1981", "dob"),
            ("DOB: 1981/05/04", "dob"),
            ("MRN 1234", "mrn"),
            ("NPI 1234567890", "npi"),
            ("1428 Elm St", "address"),
            ("alice@home.org", "email"),
        ]
        for text, expected in samples:
            self.assertIn(
                expected,
                pol.check_deidentification(text),
                f"Missed {expected} in {text!r}",
            )
        self.assertEqual(
            pol.check_deidentification(
                "Synthetic contact 555-0142 for Worker SYNTH-001"
            ),
            [],
        )


class TestClinicalSlopAnalyzer(unittest.TestCase):
    """Tests for deterministic CS-01..CS-05 clinical slop shape checks."""
    def test_07_cs01_negation_newline_and_comma_clause_boundaries(
        self,
    ) -> None:
        """Verify cs01 negation newline and comma clause boundaries."""
        an = ClinicalSlopAnalyzer()
        f1 = an.analyze(get_synthetic_case("PATIENT_SYNTH_001"), seat="doctor")
        cs01_titles = [f.title.lower() for f in f1 if f.shape_id == "CS-01"]
        self.assertTrue(
            any("full-duty" in t for t in cs01_titles),
            cs01_titles,
        )
        self.assertTrue(
            any("chest pain" in t for t in cs01_titles),
            cs01_titles,
        )

        f7 = an.analyze(get_synthetic_case("PATIENT_SYNTH_007"), seat="doctor")
        cs01_7 = [f.title.lower() for f in f7 if f.shape_id == "CS-01"]
        self.assertTrue(any("not at mmi" in t for t in cs01_7), cs01_7)
        self.assertTrue(any("surgery" in t for t in cs01_7), cs01_7)

        # Internal newline inside negation clause must still fire CS-01.
        c_nl = get_synthetic_case("PATIENT_SYNTH_006")
        c_nl["work_status"]["duty_level"] = "Full duty"
        c_nl[
            "clinical_notes"
        ] = [{
            "date": "2026-12-10",
            "text": "Patient is NOT\ncleared for full duty.",
        }]
        f_nl = an.analyze(c_nl, seat="doctor")
        self.assertTrue(
            any(
                f.shape_id == "CS-01" and "full-duty" in f.title.lower()
                for f in f_nl
            )
        )

        # Negation in an earlier comma-separated clause must NOT false-positive
        # on affirmative full-duty clearance.
        c_comma = get_synthetic_case("PATIENT_SYNTH_006")
        c_comma["work_status"]["duty_level"] = "Full duty"
        c_comma[
            "clinical_notes"
        ] = [{
            "date": "2026-12-10",
            "text": "No swelling today, cleared for full duty.",
        }]
        f_comma = an.analyze(c_comma, seat="doctor")
        self.assertFalse(
            any(
                f.shape_id == "CS-01" and "full-duty" in f.title.lower()
                for f in f_comma
            )
        )

    def test_08_cs02_contradictory_lifting_and_silent_drop(self) -> None:
        """Verify cs02 contradictory lifting and silent drop."""
        an = ClinicalSlopAnalyzer()
        f2 = an.analyze(get_synthetic_case("PATIENT_SYNTH_002"), seat="nurse")
        cs02 = [f.title.lower() for f in f2 if f.shape_id == "CS-02"]
        self.assertTrue(any("contradictory lifting" in t for t in cs02), cs02)
        self.assertTrue(any("conflicting hourly" in t for t in cs02), cs02)
        self.assertTrue(
            any("silent restriction drop" in t for t in cs02),
            cs02,
        )

        f9 = an.analyze(get_synthetic_case("PATIENT_SYNTH_009"), seat="doctor")
        self.assertTrue(any(f.shape_id == "CS-02" for f in f9))

    def test_09_cs03_prior_auth_boilerplate_and_duplicates(self) -> None:
        """Verify cs03 prior auth boilerplate and duplicates."""
        an = ClinicalSlopAnalyzer()
        f3 = an.analyze(
            get_synthetic_case("PATIENT_SYNTH_003"),
            seat="adjuster",
        )
        cs03 = [f.title.lower() for f in f3 if f.shape_id == "CS-03"]
        self.assertTrue(any("boilerplate" in t for t in cs03), cs03)
        self.assertTrue(any("appeal-deadline" in t for t in cs03), cs03)
        self.assertTrue(any("duplicate pending" in t for t in cs03), cs03)

        f10 = an.analyze(
            get_synthetic_case("PATIENT_SYNTH_010"),
            seat="adjuster",
        )
        self.assertEqual([f for f in f10 if f.shape_id == "CS-03"], [])

    def test_10_cs04_pairwise_duty_tiers_and_mmi_word_boundaries(self) -> None:
        """Verify cs04 pairwise duty tiers and mmi word boundaries."""
        an = ClinicalSlopAnalyzer()
        f4 = an.analyze(get_synthetic_case("PATIENT_SYNTH_004"), seat="doctor")
        cs04 = [f.title.lower() for f in f4 if f.shape_id == "CS-04"]
        self.assertTrue(any("work-duty conflict" in t for t in cs04), cs04)
        self.assertTrue(any("mmi conflict" in t for t in cs04), cs04)
        self.assertTrue(any("causation" in t for t in cs04), cs04)

        # Pairwise duty conflicts: off work vs modified, full duty vs modified.
        for t_duty, i_duty in (
            ("Off work", "Modified duty"),
            ("Full duty", "Modified duty"),
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["duty_level"] = t_duty
            c[
                "ime_report"
            ] = {
                "date": "2026-12-10",
                "duty_opinion": i_duty,
                "mmi_opinion": "Not at MMI",
            }
            res = an.analyze(c, seat="doctor")
            self.assertTrue(
                any(
                    f.shape_id == "CS-04" and "work-duty" in f.title.lower()
                    for f in res
                ),
                (t_duty, i_duty),
            )

        # MMI polarity: Pre-MMI / No MMI yet vs At MMI must fire; "Noted to be
        # at MMI" vs "At MMI" must NOT fire.
        for t_mmi, i_mmi, expect_conflict in (
            ("Pre-MMI", "At MMI", True),
            ("No MMI yet", "Reached MMI", True),
            ("Noted to be at MMI", "At MMI", False),
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["mmi_status"] = t_mmi
            c[
                "ime_report"
            ] = {
                "date": "2026-12-10",
                "duty_opinion": "Modified duty",
                "mmi_opinion": i_mmi,
            }
            res = an.analyze(c, seat="doctor")
            got = any(
                f.shape_id == "CS-04" and "mmi conflict" in f.title.lower()
                for f in res
            )
            self.assertEqual(got, expect_conflict, (t_mmi, i_mmi))

    def test_11_cs05_part2_psychotherapy_string_false_and_rtw(self) -> None:
        """Verify cs05 part2 psychotherapy string false and rtw."""
        an = ClinicalSlopAnalyzer()
        f5 = an.analyze(get_synthetic_case("PATIENT_SYNTH_005"), seat="nurse")
        cs05 = [f.title.lower() for f in f5 if f.shape_id == "CS-05"]
        self.assertTrue(
            any("bleed in work restriction" in t for t in cs05),
            cs05,
        )
        self.assertTrue(any("unrelated non-claim" in t for t in cs05), cs05)
        self.assertTrue(any("expired work status" in t for t in cs05), cs05)

        # String "false" on segregated_non_claim must NOT suppress CS-05;
        # Part-2/PTSD/miscarriage/syphilis must trigger.
        c_part2 = get_synthetic_case("PATIENT_SYNTH_006")
        c_part2["clinical_notes"] = [{
            "date": "2026-12-10",
            "text": (
                "History of psychotherapy, PTSD, schizophrenia, methadone "
                "opioid addiction, miscarriage, and syphilis."
            ),
            "segregated_non_claim": "false",
        }]
        f_p2 = an.analyze(c_part2)
        self.assertTrue(
            any(
                f.shape_id == "CS-05"
                and "unrelated non-claim" in f.title.lower()
                for f in f_p2
            )
        )

        self.assertEqual(
            an.analyze(get_synthetic_case("PATIENT_SYNTH_006"), seat="doctor"),
            [],
        )
        self.assertEqual(
            an.analyze(get_synthetic_case("PATIENT_SYNTH_008"), seat="doctor"),
            [],
        )

    def test_12_100_trial_permutation_and_malformed_fail_closed(self) -> None:
        """Verify 100 trial permutation invariance and malformed payload fail
        closed.
        """
        rng = random.Random(20261215)
        an = ClinicalSlopAnalyzer()
        pol = SeatWallPolicy()

        # Build a rich multi-item case combining notes, auths, restrictions,
        # appointments, and team.
        rich = get_synthetic_case("PATIENT_SYNTH_003")
        rich["work_status"]["restrictions"] = [
            "No lifting over 10 lbs",
            "May lift up to 35 lbs occasionally",
            "Seated work only",
            "No kneeling or squatting",
        ]
        rich[
            "work_status"
        ]["prior_restrictions"] = ["No climbing", "No lifting over 10 lbs"]
        rich["clinical_notes"] = [
            {
                "id": "N-1",
                "date": "2026-11-20",
                "text": "Patient denies chest pain.",
                "summary": "Reports chest pain.",
            },
            {
                "id": "N-2",
                "date": "2026-12-01",
                "text": "Surgery declined at this visit.",
                "summary": "Stable.",
            },
            {
                "id": "N-3",
                "date": "2026-12-05",
                "text": "Routine therapy follow-up.",
                "summary": "Improving.",
            },
        ]

        baseline_an = {
            seat: [
                f.to_dict() for f in an.analyze(rich, seat=seat)
            ] for seat in CANONICAL_SEATS
        }
        baseline_dg = {
            seat: render_seat_digest(
                rich,
                seat,
                fmt="markdown",
            ) for seat in CANONICAL_SEATS
        }

        for trial in range(100):
            perm = copy.deepcopy(rich)
            rng.shuffle(perm["authorizations"])
            rng.shuffle(perm["clinical_notes"])
            rng.shuffle(perm["work_status"]["restrictions"])
            rng.shuffle(perm["work_status"]["prior_restrictions"])
            rng.shuffle(perm["team"])
            for seat in CANONICAL_SEATS:
                got_an = [f.to_dict() for f in an.analyze(perm, seat=seat)]
                got_dg = render_seat_digest(perm, seat, fmt="markdown")
                self.assertEqual(
                    got_an,
                    baseline_an[seat],
                    f"analyze variance on trial {trial} seat {seat}",
                )
                self.assertEqual(
                    got_dg,
                    baseline_dg[seat],
                    f"digest variance on trial {trial} seat {seat}",
                )

        # Malformed payloads must fail closed with ValueError (never
        # AttributeError or str-chopping).
        malformed_cases: list[object] = [
            None,
            "not-a-dict",
            {"claim": None, "work_status": None},
            {"clinical_notes": ["raw string"]},
            {"authorizations": [None]},
            {"team": [None]},
            {
                "work_status": {
                    "sent_to_employer": True,
                    "restrictions": "No lifting over 10 lbs",
                },
            },
        ]
        for bad in malformed_cases:
            with self.assertRaises(ValueError, msg=repr(bad)):
                pol.filter_case(bad, "employer")  # type: ignore[arg-type]
            with self.assertRaises(ValueError, msg=repr(bad)):
                an.analyze(bad)  # type: ignore[arg-type]


class TestDigestAndAdapter(unittest.TestCase):
    """Tests for <=400w digests, WCAG HTML escaping, and adapter protocol."""
    def test_13_all_50_digests_under_400_words_three_counters(self) -> None:
        """Verify all 50 case seat markdown digests under 400 words all three
        counters.
        """
        for cid, case in synthetic_cases().items():
            for seat in CANONICAL_SEATS:
                md = render_seat_digest(case, seat, fmt="markdown")
                wc = count_words_all_three(md)
                for counter_name, val in wc.items():
                    self.assertLessEqual(
                        val,
                        400,
                        f"{cid}/{seat} {counter_name}={val} > 400",
                    )
                self.assertIn("certifies_zero_unknowns: false", md)
                self.assertIn(DISCLAIMER, md)
                self.assertIn("## Three PVF-T Verification Questions", md)
                if seat == "employer":
                    self.assertNotIn(case["diagnosis"]["icd10"], md)
                    self.assertNotIn("billable", md.lower())

    def test_14_digest_pii_redaction_and_high_alert_overflow_and_word_ceiling(
        self,
    ) -> None:
        # 1. Minimum Necessary PII redaction across Markdown, JSON, and HTML
        # digests.
        """Verify digest pii redaction and high alert overflow and word
        ceiling.
        """
        c = get_synthetic_case("PATIENT_SYNTH_001")
        c["claim"]["claim_number"] = "WC-SSN-123-45-6789"
        c["diagnosis"]["description"] = (
            "Strain DOB 1981-05-04 MRN 9948210 at 1428 Elm St"
        )
        c[
            "work_status"
        ]["restrictions"] = ["Call (208)703-1234 or alice@home.org"]
        for seat in ("doctor", "employer", "worker"):
            for fmt in ("markdown", "json", "html"):
                out = render_seat_digest(c, seat, fmt=fmt)
                for pii in (
                    "123-45-6789",
                    "1981-05-04",
                    "208)703-1234",
                    "9948210",
                    "1428 Elm St",
                    "alice@home.org",
                ):
                    self.assertNotIn(
                        pii,
                        out,
                        f"PII {pii!r} leaked in {seat}/{fmt}",
                    )

        # 2. High-volume HIGH alerts (24 HIGH + 1 MEDIUM) must emit
        # non-suppressible overflow banner & exact counts.
        many_findings = [
            SlopFinding(
                shape_id="CS-01",
                severity="HIGH",
                title=f"Dropped negation #{i}",
                anchor=f"clinical_note[N{i:02d}] (2026-12-01)",
                excerpt=f"Patient NOT cleared for full duty item {i}.",
                explanation="Negation dropped.",
                verification_question=f"Verify negation #{i}?",
            )
            for i in range(24)
        ] + [
            SlopFinding(
                shape_id="CS-02",
                severity="MEDIUM",
                title="Minor hour drift",
                anchor="work_status.restrictions",
                excerpt="4 vs 6 hours",
                explanation="Hour drift.",
                verification_question="Confirm daily hours?",
            )
        ]
        c_big = get_synthetic_case("PATIENT_SYNTH_006")
        c_big["case_id"] = " ".join(f"LONGTOKEN{i}" for i in range(180))
        md_400 = render_seat_digest(
            c_big,
            "doctor",
            fmt="markdown",
            max_words=400,
            findings=many_findings,
        )
        self.assertLessEqual(max(count_words_all_three(md_400).values()), 400)
        self.assertIn("ALERT OVERFLOW:", md_400)
        self.assertIn("additional HIGH safety alert(s)", md_400)

        # Tight max_words=220 and max_words=140 must enforce ceiling AND
        # preserve accurate omitted HIGH count.
        for cap in (220, 140):
            md_tight = render_seat_digest(
                c_big,
                "doctor",
                fmt="markdown",
                max_words=cap,
                findings=many_findings,
            )
            self.assertLessEqual(
                max(count_words_all_three(md_tight).values()),
                cap,
                f"exceeded max_words={cap}",
            )
            self.assertIn("ALERT OVERFLOW:", md_tight)
            self.assertIn("additional HIGH safety alert(s)", md_tight)

        js_ov = json.loads(
            render_seat_digest(
                c_big,
                "doctor",
                fmt="json",
                max_words=400,
                findings=many_findings,
            )
        )
        self.assertEqual(js_ov["findings_high_total"], 24)
        self.assertEqual(js_ov["omitted_high_count"], 20)
        self.assertEqual(js_ov["omitted_total_count"], 21)
        self.assertIn("20 additional HIGH", js_ov["overflow_notice"])

        html_ov = render_seat_digest(
            c_big,
            "doctor",
            fmt="html",
            max_words=400,
            findings=many_findings,
        )
        self.assertIn('role="alert"', html_ov)
        self.assertIn("20 additional HIGH", html_ov)

    def test_15_wcag_html_digest_zero_cdn_and_escapes_xss(self) -> None:
        """Verify wcag html digest zero cdn and escapes xss."""
        case = get_synthetic_case("PATIENT_SYNTH_001")
        case["claim"]["claim_number"] = '<script>alert("xss")</script>'
        out_html = render_seat_digest(case, "doctor", fmt="html")
        self.assertNotIn("<script>", out_html)
        self.assertNotIn("http://", out_html)
        self.assertNotIn("https://", out_html)
        self.assertIn("Skip to main content", out_html)
        self.assertIn("#FAF8F4", out_html)
        self.assertIn("#1A1D21", out_html)
        self.assertIn("min-height:44px", out_html)
        self.assertIn("certifies_zero_unknowns: false", out_html)

    def test_16_integration_adapter_protocol_structural_conformance(
        self,
    ) -> None:
        """Verify integration adapter protocol structural conformance."""
        class MiniHostAdapter:
            """Minimal structural IntegrationAdapter implementation for
            testing."""
            def load_case(self, case_id: str) -> dict:
                """Return a synthetic case fixture by case_id."""
                return get_synthetic_case(case_id)

            def emit_audit(
                self,
                event: str,
                seat: str,
                case_id: str,
                state_obj,
            ) -> dict:
                """Emit a synthetic audit receipt dictionary for testing."""
                return {"event": event, "seat": seat, "case_id": case_id}

            def render_digest(
                self,
                case_id: str,
                seat: str,
                fmt: str = "markdown",
            ) -> str:
                """Render a seat-scoped digest for the given case_id."""
                return render_seat_digest(
                    self.load_case(case_id),
                    seat,
                    fmt=fmt,
                )

        adapter = MiniHostAdapter()
        self.assertIsInstance(adapter, IntegrationAdapter)
        js = json.loads(
            adapter.render_digest("PATIENT_SYNTH_003", "adjuster", fmt="json")
        )
        self.assertEqual(len(js["verification_questions"]), 3)
        self.assertFalse(js["certifies_zero_unknowns"])


class TestA07AndOmniLedgerSeam01(unittest.TestCase):
    """Tests for A07 safe JSON parsing and content-bound audit ledgers."""
    def test_17_a07_shared_depth_32_nan_and_duplicate_key_rejection(
        self,
    ) -> None:
        """Verify a07 shared depth 32 nan and duplicate key rejection."""
        self.assertEqual(MAX_JSON_DEPTH, 32)
        ok_depth = '{"a":' * 32 + "1" + "}" * 32
        self.assertIsInstance(safe_json_loads(ok_depth), dict)
        too_deep = '{"a":' * 33 + "1" + "}" * 33
        with self.assertRaises(LedgerIntegrityError):
            safe_json_loads(too_deep)
        for bad in (
            '{"x": NaN}',
            '{"x": Infinity}',
            '{"x": -Infinity}',
            '{"k": 1, "k": 2}',
            '{"a": "bad\x00nul"}',
        ):
            with self.assertRaises(LedgerIntegrityError):
                safe_json_loads(bad)

    def test_18_zero_phi_closed_allowlist_receipts_and_actor_salt(
        self,
    ) -> None:
        """Verify zero phi closed allowlist receipts and actor salt."""
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(
                td,
                actor_salt="deployment-secret-salt-99",
            )
            # Distinct per-deployment salt changes actor token vs default salt.
            self.assertNotEqual(
                opaque_actor_id(
                    "clinician@example.org",
                    salt="deployment-secret-salt-99",
                ),
                opaque_actor_id("clinician@example.org"),
            )
            # Raw PHI smuggling or non-allowlisted fields in event, seat,
            # case_ref, nonce, and meta must ALL fail closed.
            bad_calls = [
                dict(
                    event="alice@clinic.org",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60001",
                ),
                dict(
                    event="view",
                    seat="SSN 123-45-6789",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60002",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="SSN 123-45-6789",
                    state_obj={},
                    nonce="a1b2c3d4e5f60003",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="123-45-6789",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60005",
                    meta={"p_dob": "DOB 1981-05-04"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60006",
                    meta={"tel": "2087031234"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60007",
                    meta={"dx": "HIV positive"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60008",
                    meta={"flag": "2087031234"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="d1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60009",
                    meta={"flag": "1981-05-04"},
                ),
            ]
            for kwargs in bad_calls:
                with self.assertRaises(LedgerIntegrityError, msg=repr(kwargs)):
                    led.append(**kwargs)

            # Timezone-aware non-UTC datetime converts accurately to UTC Z
            # timestamp.
            pst = timezone(timedelta(hours=-8))
            r_utc = led.append(
                event="case_viewed",
                seat="doctor",
                actor="clinician@example.org",
                case_ref="PATIENT_SYNTH_006",
                state_obj={"ok": 1},
                nonce="a1b2c3d4e5f60010",
                now_utc=datetime(2026, 12, 14, 16, 0, 0, tzinfo=pst),
            )
            self.assertEqual(r_utc.ts, "2026-12-15T00:00:00Z")
            self.assertLess(r_utc.receipt_bytes, MAX_RECEIPT_BYTES)

    def test_19_ledger_tamper_state_binding_triggers_truncation(self) -> None:
        """Verify ledger tamper state binding canonicality triggers and
        truncation.
        """
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            s1 = {"duty": "Off work"}
            s2 = {"duty": "Modified duty"}
            r1 = led.append(
                event="save",
                seat="doctor",
                actor="d1",
                case_ref="CASE-0001",
                state_obj=s1,
                nonce="a1b2c3d4e5f60001",
            )
            r2 = led.append(
                event="save",
                seat="doctor",
                actor="d1",
                case_ref="CASE-0001",
                state_obj=s2,
                nonce="a1b2c3d4e5f60002",
            )
            self.assertTrue(
                led.verify_chain(
                    expected_tip_sha256=r2.entry_sha256,
                    min_entries=2,
                )["ok"]
            )
            self.assertTrue(
                led.verify_state_binding(
                    "CASE-0001",
                    s2,
                    expected_tip_sha256=r2.entry_sha256,
                    min_entries=2,
                )["ok"]
            )

            # 1. Forged content_sha256 in SQLite MUST fail
            # verify_state_binding() (chain checked FIRST!).
            forged = {"duty": "Full duty"}
            with sqlite3.connect(str(led.db_path)) as conn:
                conn.execute(
                    "UPDATE audit_events SET content_sha256=? WHERE seq=2",
                    (canonical_sha256(forged),),
                )
                conn.commit()
            res_bind = led.verify_state_binding("CASE-0001", forged)
            self.assertFalse(res_bind["ok"])
            self.assertEqual(res_bind["reason"], "chain_integrity_failed")

        # 2. Non-canonical receipt_json rewrite must fail verify_chain().
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            led.append(
                event="save",
                seat="doctor",
                actor="d1",
                case_ref="CASE-0001",
                state_obj={"a": 1},
                nonce="a1b2c3d4e5f60001",
            )
            with sqlite3.connect(str(led.db_path)) as conn:
                raw_r = conn.execute(
                    "SELECT receipt_json FROM audit_events WHERE seq=1"
                ).fetchone()[0]
                non_canon = json.dumps(
                    json.loads(raw_r),
                    indent=2,
                    sort_keys=False,
                )
                conn.execute(
                    "UPDATE audit_events SET receipt_json=? WHERE seq=1",
                    (non_canon,),
                )
                conn.commit()
            ver = led.verify_chain()
            self.assertFalse(ver["ok"])
            self.assertTrue(
                any("non-canonical" in x for x in ver["issues"]),
                ver["issues"],
            )

        # 3. Injected SQLite trigger must fail verify_chain().
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            led.append(
                event="save",
                seat="doctor",
                actor="d1",
                case_ref="CASE-0001",
                state_obj={"a": 1},
                nonce="a1b2c3d4e5f60001",
            )
            with sqlite3.connect(str(led.db_path)) as conn:
                conn.execute(
                    (
                        "CREATE TRIGGER evil_noop AFTER INSERT ON "
                        "audit_events BEGIN SELECT 1; END;"
                    )
                )
                conn.commit()
            ver = led.verify_chain()
            self.assertFalse(ver["ok"])
            self.assertTrue(
                any("unexpected_sqlite_trigger" in x for x in ver["issues"]),
                ver["issues"],
            )

        # 4. Silent tail truncation detected via expected_tip_sha256 /
        # min_entries.
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            led.append(
                event="save",
                seat="doctor",
                actor="d1",
                case_ref="CASE-0001",
                state_obj={"a": 1},
                nonce="a1b2c3d4e5f60001",
            )
            r2 = led.append(
                event="save",
                seat="doctor",
                actor="d1",
                case_ref="CASE-0001",
                state_obj={"a": 2},
                nonce="a1b2c3d4e5f60002",
            )
            with sqlite3.connect(str(led.db_path)) as conn:
                conn.execute("DELETE FROM audit_events WHERE seq=2")
                conn.commit()
            ver_trunc = led.verify_chain(
                expected_tip_sha256=r2.entry_sha256,
                min_entries=2,
            )
            self.assertFalse(ver_trunc["ok"])
            self.assertTrue(
                any("truncation_detected" in x for x in ver_trunc["issues"])
            )
            self.assertTrue(
                any("tip_mismatch" in x for x in ver_trunc["issues"])
            )

    def test_20_ledger_jsonl_export_and_cli_roundtrip(self) -> None:
        """Verify ledger jsonl export and cli roundtrip."""
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "ledger-append",
                    "--ledger-dir",
                    td,
                    "--event",
                    "audit_check",
                    "--seat",
                    "nurse",
                    "--actor",
                    "rn-1",
                    "--case-id",
                    "PATIENT_SYNTH_001",
                    "--nonce",
                    "a1b2c3d4e5f60020",
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(
                    cli.main(["ledger-verify", "--ledger-dir", td]),
                    0,
                )
            out_jsonl = Path(td) / "export.jsonl"
            ClinicalAuditLedger(td).export_jsonl(out_jsonl)
            lines = out_jsonl.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertLess(len(lines[0].encode("utf-8")), MAX_RECEIPT_BYTES)


class TestLiveLoopbackHttpServer(unittest.TestCase):
    """Tests for live loopback HTTP server security and API contracts."""
    def setUp(self) -> None:
        """Start an ephemeral loopback inspector server in a background thread.
        """
        self.srv = ClinicalInspectorServer(("127.0.0.1", 0))
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever,
            daemon=True,
        )
        self.thread.start()

    def tearDown(self) -> None:
        """Shut down the loopback server and clean up its temporary directory.
        """
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=5)

    def _req(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        """Send an HTTP request to the live test server and return status/body.
        """
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {"Host": f"127.0.0.1:{self.port}"}
            if body is not None:
                hdrs["Content-Type"] = "application/json"
                hdrs["Content-Length"] = str(len(body))
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_21_non_loopback_bind_refused_and_unit_origin_host_validators(
        self,
    ) -> None:
        """Verify non loopback bind refused and unit origin host validators."""
        with self.assertRaises(ValueError):
            ClinicalInspectorServer(("0.0.0.0", 0))
        for bad_host in (
            "evil.example.com",
            "127.0.0.1:evil.example.com",
            "127.0.0.1:8791.evil.com",
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "localhost@evil.com",
        ):
            self.assertFalse(_is_loopback_host(bad_host), bad_host)
        for ok_host in (
            "127.0.0.1",
            "127.0.0.1:8791",
            "localhost:8000",
            "[::1]:8791",
        ):
            self.assertTrue(_is_loopback_host(ok_host), ok_host)
        for bad_origin in (
            "https://127.0.0.1:80@evil.example.com",
            "http://127.0.0.1:8791.evil.com",
            "http://localhost:80@evil.com",
            "http://[::1]@evil.com",
            "null",
            "http://127.0.0.1:8791/path",
            "javascript://127.0.0.1",
        ):
            self.assertFalse(_origin_allowed(bad_origin), bad_origin)

    def test_22_http_health_index_and_seat_isolation(self) -> None:
        """Verify http health index and seat isolation."""
        st, raw = self._req("GET", "/health")
        self.assertEqual(st, 200)
        data = json.loads(raw)
        self.assertEqual(data["status"], "ok")
        self.assertFalse(data["certifies_zero_unknowns"])

        st_idx, html_raw = self._req("GET", "/")
        self.assertEqual(st_idx, 200)
        html_txt = html_raw.decode("utf-8")
        self.assertNotIn("http://", html_txt)
        self.assertNotIn("https://", html_txt)
        self.assertIn("Skip to main content", html_txt)

        st_emp, emp_raw = self._req(
            "GET",
            "/api/case/PATIENT_SYNTH_001?seat=employer",
        )
        self.assertEqual(st_emp, 200)
        self.assertNotIn("M75.111", emp_raw.decode("utf-8"))
        self.assertNotIn("billable", emp_raw.decode("utf-8").lower())

    def test_23_http_csrf_spoofed_host_origin_403_malformed_400_and_413(
        self,
    ) -> None:
        # Host spoofing on GET and POST -> 403
        """Verify http csrf spoofed host origin 403 malformed 400 and 413."""
        for bad_host in (
            "evil.example.com",
            "127.0.0.1:evil.example.com",
            "127.0.0.1:99999",
        ):
            st_g, _ = self._req("GET", "/health", headers={"Host": bad_host})
            self.assertEqual(st_g, 403, f"GET Host={bad_host}")
            st_p, _ = self._req(
                "POST",
                "/api/analyze",
                body=b'{"case_id":"PATIENT_SYNTH_001"}',
                headers={"Host": bad_host},
            )
            self.assertEqual(st_p, 403, f"POST Host={bad_host}")

        # Cross-origin & userinfo/IPv6-malformed Origin CSRF attacks on GET and
        # POST -> clean 403 (zero crashes!)
        for bad_orig in (
            "https://evil.example.com",
            "https://127.0.0.1:80@evil.example.com",
            "http://127.0.0.1:8791.evil.com",
            "http://localhost:80@evil.com",
            "http://[::1]@evil.com",
            "null",
        ):
            st_g, _ = self._req("GET", "/health", headers={"Origin": bad_orig})
            self.assertEqual(st_g, 403, f"GET Origin={bad_orig}")
            st_p, _ = self._req(
                "POST",
                "/api/analyze",
                body=b'{"case_id":"PATIENT_SYNTH_001"}',
                headers={"Origin": bad_orig},
            )
            self.assertEqual(st_p, 403, f"POST Origin={bad_orig}")

        # Oversized body > 32 KiB -> 413
        st, _ = self._req("POST", "/api/analyze", body=b" " * (33 * 1024))
        self.assertEqual(st, 413)

        # Malformed case payloads -> clean 400 (never RemoteDisconnected!)
        for endpoint in ("/api/analyze", "/api/digest"):
            for bad_case in (
                b'{"seat":"doctor","case":{"claim":null,"work_status":null}}',
                (
                    b'{"seat":"employer","case":{"work_status":{"restrictions"'
                    b':"No lifting"}}}'
                ),
            ):
                st_m, _ = self._req("POST", endpoint, body=bad_case)
                self.assertEqual(st_m, 400, f"{endpoint} {bad_case!r}")

        # A07 deep nesting bomb & NaN & dup keys -> 400
        for bad in (
            ('{"a":' * 70 + "1" + "}" * 70).encode("utf-8"),
            b'{"case_id":"PATIENT_SYNTH_001","x":NaN}',
            b'{"case_id":"PATIENT_SYNTH_001","case_id":"PATIENT_SYNTH_002"}',
        ):
            st, _ = self._req("POST", "/api/analyze", body=bad)
            self.assertEqual(st, 400)

        # Valid ledger append + verify over live HTTP.
        payload = json.dumps({
            "event": "digest_viewed", "seat": "doctor", "actor": "md-7",
            "case_id": "PATIENT_SYNTH_006", "nonce": "a1b2c3d4e5f60023",
        }).encode("utf-8")
        st_a, raw_a = self._req("POST", "/api/ledger/append", body=payload)
        self.assertEqual(st_a, 200)
        self.assertLess(json.loads(raw_a)["receipt_bytes"], MAX_RECEIPT_BYTES)
        st_v, raw_v = self._req("GET", "/api/ledger/verify")
        self.assertEqual(st_v, 200)
        self.assertTrue(json.loads(raw_v)["ok"])


class TestCleanroomHygieneAndAstStdlib(unittest.TestCase):
    """Tests for stdlib-only AST imports and public repository hygiene."""
    def test_24_ast_zero_third_party_dynamic_or_outbound_network_imports(
        self,
    ) -> None:
        """Verify ast zero third party dynamic or outbound network imports."""
        stdlib = set(sys.stdlib_module_names)
        banned_calls = {"__import__", "exec", "eval", "compile"}
        banned_outbound = {
            "urllib.request",
            "http.client",
            "socket",
            "ftplib",
            "smtplib",
            "ssl",
            "subprocess",
        }
        for py in sorted(PKG_ROOT.rglob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(
                            top,
                            stdlib | {"monkey_digest_clinical"},
                            f"{py}: non-stdlib import {top}",
                        )
                        self.assertNotEqual(
                            top,
                            "importlib",
                            f"{py}: dynamic importlib banned",
                        )
                        self.assertNotIn(
                            alias.name,
                            banned_outbound,
                            f"{py}: outbound/exec module {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(
                            top,
                            stdlib | {"monkey_digest_clinical"},
                            f"{py}: non-stdlib from-import {top}",
                        )
                        self.assertNotEqual(
                            top,
                            "importlib",
                            f"{py}: dynamic importlib banned",
                        )
                        self.assertNotIn(
                            node.module,
                            banned_outbound,
                            f"{py}: outbound/exec module {node.module}",
                        )
                elif isinstance(
                    node,
                    ast.Call,
                ) and isinstance(node.func, ast.Name):
                    self.assertNotIn(
                        node.func.id,
                        banned_calls,
                        f"{py}: banned call {node.func.id}",
                    )

    def test_25_public_repo_hygiene_ascii_paths_cdn_and_readme(
        self,
    ) -> None:
        """Verify ASCII hygiene, zero local paths, zero CDNs, and README."""
        user_home = str(Path.home())
        cdn_re = re.compile(
            r"https?://(?:cdn|fonts|unpkg|cdnjs|jsdelivr)", re.I
        )
        axiom_re = re.compile(
            r"<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->"
            r".*?<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->",
            re.S,
        )
        for fpath in sorted(REPO_ROOT.rglob("*")):
            if (
                not fpath.is_file()
                or ".git" in fpath.parts
                or "__pycache__" in fpath.parts
            ):
                continue
            raw = fpath.read_text(encoding="utf-8")
            rel = fpath.relative_to(REPO_ROOT)
            if rel.as_posix() != "LICENSE":
                check_raw = (
                    axiom_re.sub("", raw)
                    if rel.as_posix() == "README.md"
                    else raw
                )
                non_ascii = [ch for ch in check_raw if ord(ch) > 127]
                self.assertEqual(
                    non_ascii,
                    [],
                    f"{rel} contains non-ASCII chars",
                )
            self.assertNotIn(
                user_home,
                raw,
                f"{rel} contains local user home path",
            )
            if fpath.is_relative_to(PKG_ROOT):
                self.assertIsNone(
                    cdn_re.search(raw),
                    f"{fpath}: external CDN detected",
                )

        readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("45 CFR 164.502(e)", readme_txt)
        self.assertIn("ATLAS-AXIOM0-NO-CLAUDE-BLOCK", readme_txt)
        self.assertIn("Target System & Hardware", readme_txt)
        self.assertIn("Data Provenance & Known Limitations", readme_txt)
        self.assertIn("Step-by-Step How to Install & Reproduce", readme_txt)


class TestAdversarialAuditRegressions(unittest.TestCase):
    """Regression tests covering adversarial security audit findings."""
    def test_26_part2_abbrevs_homoglyphs_summary_custom_employer(self) -> None:
        """Verify hipaa part2 abbreviations unicode homoglyphs summary and
        custom
        employer rules.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()
        c = get_synthetic_case("PATIENT_SYNTH_006")
        c["work_status"]["restrictions"] = [
            "Off work Tue/Thu for SUD outpatient group",
            "Late start Mondays for MAT clinic dosing",
            "Morning break required for BUP maintenance visit",
            "No driving 24h after ECT session",
            "Reduced hours due to MDD relapse",
            "Afternoon leave for OB/GYN appointment",
            "Leave early for PrEP clinic lab draw",
            "Midday break for ART clinic follow-up",
            "No lifting due to \uff28\uff29\uff36",
            (
                "Breaks for "
                "\uff4d\uff45\uff54\uff48\uff41\uff44\uff4f\uff4e\uff45"
            ),
            "Limits for H\u0301I\u0301V and s\u0300urgery",
            "Limits for \u041dIV and m\u0435thadone",
            "No climbing after sur\ngery or metha\ndone",
            "Avoid stress after sur-gery or psycho-therapy or s.ur.ge.ry",
            "Break for H I V and P T S D",
            "No lifting over 20 lbs",
        ]
        c["accommodation"]["answer"] = "No HIV B20"
        c["accommodation"]["answered_date"] = "SSN 123-45-6789"
        c["work_status"]["effective_from"] = "psychotherapy clinic"
        c[
            "team"
        ].append({
            "role": "nurse",
            "name": "RN HIV B20",
            "phone": "208-703-1234",
        })
        emp = pol.filter_case(c, "employer")
        self.assertEqual(
            emp["work_status"]["restrictions"],
            ["No lifting over 20 lbs"],
        )
        emp_blob = json.dumps(emp)
        for tok in (
            "HIV",
            "B20",
            "123-45-6789",
            "psychotherapy",
            "208-703-1234",
        ):
            self.assertNotIn(tok, emp_blob)
        self.assertNotIn(
            "HIV",
            render_seat_digest(c, "employer", fmt="markdown"),
        )

        # Benign note text + Part-2/HIV in note["summary"] must still be
        # blocked/tagged/flagged.
        c_sum = get_synthetic_case("PATIENT_SYNTH_006")
        c_sum["clinical_notes"] = [{
            "id": "N-SUM",
            "date": "2026-12-08",
            "text": "Ankle improved.",
            "summary": "42 CFR Part 2 methadone clinic and HIV B20",
        }]
        self.assertEqual(
            pol.filter_case(c_sum, "doctor")["clinical_notes"],
            [],
        )
        self.assertEqual(
            pol.filter_case(
                c_sum,
                "nurse",
            )["clinical_notes"][0].get("segregation_tag"),
            "UNSEGREGATED_NON_CLAIM_DETECTED",
        )
        self.assertTrue(any(f.shape_id == "CS-05" for f in an.analyze(c_sum)))

        # Custom HARD rule blocking accommodation on employer and wage_benefits
        # on nurse.
        base = default_clinical_policy_rules()
        extra = (
            PolicyRule(
                idx=len(base),
                rule_id="HARD-EMP-ACCOM-BLOCK",
                lane="HARD",
                statute_or_family="CUSTOM",
                title="Block accom on employer",
                required_axes={
                    "seat": frozenset({"employer"}),
                    "data_class": frozenset({"accommodation"}),
                },
                excluded_axes={},
                base_priority=99,
            ),
            PolicyRule(
                idx=len(base) + 1,
                rule_id="HARD-NURSE-WAGE-BLOCK",
                lane="HARD",
                statute_or_family="CUSTOM",
                title="Block wage on nurse",
                required_axes={
                    "seat": frozenset({"nurse"}),
                    "data_class": frozenset({"wage_benefits"}),
                },
                excluded_axes={},
                base_priority=99,
            ),
        )
        custom = SeatWallPolicy(rules=base + extra)
        self.assertNotIn(
            "accommodation",
            custom.filter_case(
                get_synthetic_case("PATIENT_SYNTH_001"),
                "employer",
            ),
        )
        self.assertNotIn(
            "wage_benefits",
            custom.filter_case(
                get_synthetic_case("PATIENT_SYNTH_001"),
                "nurse",
            ),
        )

    def test_27_zero_phi_closed_meta_and_non_echoing_errors(self) -> None:
        """Verify zero phi closed meta and non echoing errors."""
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            blocked = [
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="1981-05-04",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"ref_id": 123456789},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"ext": 2087031234},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"code": 19810504},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"patientname": "Alice"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"x": "Alice broke arm at home"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"d": "05/04/1981"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"d": "May 4, 1981"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"x": "12087031234"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"x": "SUD MAT clinic"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60027",
                    meta={"x": "m\u0435thadone \uff28\uff29\uff36"},
                ),
            ]
            for kw in blocked:
                with self.assertRaises(LedgerIntegrityError, msg=repr(kw)):
                    led.append(**kw)

            # Legitimate allowlisted receipt (canonical case_ref, hex nonce,
            # allowlisted meta) succeeds and verifies.
            r_ok = led.append(
                event="view", seat="doctor", actor="clinician",
                case_ref="CASE-0001", state_obj={
                    "ok": True
                }, nonce="a1b2c3d4e5f60027", meta={"ver": 2, "ok": True},
            )
            self.assertEqual(r_ok.case_ref, "CASE-0001")
            self.assertEqual(r_ok.actor, "clinician")
            self.assertEqual(r_ok.nonce, "a1b2c3d4e5f60027")
            self.assertTrue(led.verify_chain()["ok"])

            # Non-echoing error messages on invalid seat and duplicate JSON
            # keys.
            with self.assertRaises(ValueError) as ctx_seat:
                SeatWallPolicy.validate_seat("SSN 123-45-6789")
            self.assertNotIn("123-45-6789", str(ctx_seat.exception))
            with self.assertRaises(LedgerIntegrityError) as ctx_dup:
                safe_json_loads('{"SSN_123_45_6789": 1, "SSN_123_45_6789": 2}')
            self.assertNotIn("123_45_6789", str(ctx_dup.exception))

    def test_28_expanded_deid_endash_fullwidth_ssn_phone_pobox(self) -> None:
        """Verify expanded deid en dash fullwidth social security 11digit phone
        and pobox.
        """
        pol = SeatWallPolicy()
        cases = [
            ("123\u201345\u20136789", "ssn"),
            ("123\uff0d45\uff0d6789", "ssn"),
            ("Social Security 123456789", "ssn"),
            ("S.S.N. 123456789", "ssn"),
            ("12087031234", "phone"),
            ("208/703/1234", "phone"),
            ("DOB: 1981.05.04", "dob"),
            ("Born on 05/04/1981", "dob"),
            ("1428 Elm Terrace", "address"),
            ("PO Box 412", "address"),
        ]
        for txt, expected in cases:
            self.assertIn(
                expected,
                pol.check_deidentification(txt),
                f"Missed {expected} in {txt!r}",
            )
            redacted = pol.redact_pii(txt)
            self.assertIn(
                f"[REDACTED-{expected.upper()}]",
                redacted,
                f"Not redacted: {txt!r} -> {redacted!r}",
            )

    def test_29_digest_max_words_100_and_verbose_anchor_no_evict(self) -> None:
        """Verify digest max words 100 ceiling and verbose anchor no alert
        eviction.
        """
        c1 = get_synthetic_case("PATIENT_SYNTH_001")
        for cap in (100, 120, 180, 400):
            md = render_seat_digest(
                c1,
                "doctor",
                fmt="markdown",
                max_words=cap,
            )
            wc = count_words_all_three(md)
            self.assertLessEqual(
                max(wc.values()),
                cap,
                f"cap={cap} exceeded: {wc}",
            )
            self.assertIn("certifies_zero_unknowns: false", md)
            self.assertIn(DISCLAIMER, md)

        # Verbose 420-word authorization service name must be clipped and MUST
        # NOT evict CS-03 at max_words=400.
        c3 = get_synthetic_case("PATIENT_SYNTH_003")
        c3["authorizations"] = [{
            "id": "A1",
            "service": "MRI " + " ".join(f"w{i}" for i in range(420)),
            "status": "Denied",
            "decided_date": "2026-12-03",
            "denial_reason": (
                "Not medically necessary; does not meet guidelines."
            ),
        }]
        md400 = render_seat_digest(c3, "doctor", fmt="markdown", max_words=400)
        self.assertIn("`CS-03`", md400)
        self.assertLessEqual(max(count_words_all_three(md400).values()), 400)

    def test_30_filter_case_250_trial_appt_perm_and_falsy_seat(self) -> None:
        """Verify filter case 250 trial same day appointment permutation and
        falsy
        seat rejection.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()
        c = get_synthetic_case("PATIENT_SYNTH_003")
        c["appointments"].extend([
            {
                "date": "2026-12-29",
                "time": "2:00 PM",
                "kind": "PT",
                "provider": "J. Lee",
            },
            {
                "date": "2026-12-29",
                "time": "8:00 AM",
                "kind": "Scan",
                "provider": "Rad",
            },
        ])
        base = {
            s: canonical_json(pol.filter_case(c, s)) for s in CANONICAL_SEATS
        }
        rng = random.Random(20261215)
        for trial in range(250):
            perm = copy.deepcopy(c)
            rng.shuffle(perm["appointments"])
            rng.shuffle(perm["team"])
            rng.shuffle(perm["authorizations"])
            for seat in CANONICAL_SEATS:
                self.assertEqual(
                    canonical_json(pol.filter_case(perm, seat)),
                    base[seat],
                    f"variance trial={trial} seat={seat}",
                )

        for falsy_seat in (False, 0, "", []):
            with self.assertRaises(ValueError, msg=repr(falsy_seat)):
                an.analyze(c, seat=falsy_seat)  # type: ignore[arg-type]

    def test_31_slop_contractions_hyphenated_post_neg_full_drop(self) -> None:
        """Verify slop detector contractions hyphenated post negation and full
        drop.
        """
        an = ClinicalSlopAnalyzer()
        # Contractions + hyphenated full-duty + unrestricted duty.
        for duty_lvl, note_txt in (
            ("Full duty", "Patient isn't cleared for full-duty tasks."),
            ("Full duty", "Worker wasn't released to full duty."),
            ("Unrestricted", "Patient is not cleared for unrestricted duty."),
        ):
            res = an.analyze(
                {
                    "work_status": {"duty_level": duty_lvl},
                    "clinical_notes": [
                        {"date": "2026-12-01", "text": note_txt}
                    ],
                }
            )
            self.assertTrue(
                any(f.shape_id == "CS-01" for f in res),
                (duty_lvl, note_txt),
            )

        # Post-positioned MMI negation (CS-01 and CS-04).
        r_mmi1 = an.analyze(
            {
                "work_status": {"mmi_status": "At MMI"},
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "MMI has not been reached yet.",
                    }
                ],
            }
        )
        self.assertTrue(any(f.shape_id == "CS-01" for f in r_mmi1))
        r_mmi4 = an.analyze(
            {
                "work_status": {"mmi_status": "MMI not reached"},
                "ime_report": {"date": "2026-12-01", "mmi_opinion": "At MMI"},
            }
        )
        self.assertTrue(any(f.shape_id == "CS-04" for f in r_mmi4))

        # Post-positioned surgery negation & surgical candidate negation.
        for note_txt in (
            "Surgery is not indicated at this time.",
            "Patient is not a surgical candidate.",
        ):
            r_s = an.analyze({
                "authorizations": [
                    {
                        "id": "A1",
                        "service": "Knee surgery",
                        "status": "Pending",
                    }
                ],
                "clinical_notes": [{"date": "2026-12-01", "text": note_txt}],
            })
            self.assertTrue(any(f.shape_id == "CS-01" for f in r_s), note_txt)

        # 100% silent restriction drop (cur == [], prior non-empty, modified
        # duty).
        r_drop = an.analyze({
            "work_status": {
                "duty_level": "Modified duty",
                "restrictions": [],
                "prior_restrictions": [
                    "No lifting over 10 lbs",
                    "No kneeling",
                ],
            }
        })
        self.assertTrue(
            any(f.shape_id == "CS-02" and f.severity == "HIGH" for f in r_drop)
        )

    def test_32_ledger_verify_actor_utc_naive_and_http_hardening(self) -> None:
        # 1. Ledger rejects naive & non-datetime now_utc, and verify_chain
        # catches tampered actor/non-UTC ts.
        """Verify ledger verify chain actor utc naive rejection and live http
        hardening.
        """
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            for bad_dt in (datetime(2026, 12, 14, 12, 0), "2026-12-14"):
                with self.assertRaises(LedgerIntegrityError):
                    led.append(
                        event="save",
                        seat="doctor",
                        actor="u1",
                        case_ref="CASE-0001",
                        state_obj={"a": 1},
                        now_utc=bad_dt,  # type: ignore[arg-type]
                    )
            r = led.append(
                event="save",
                seat="doctor",
                actor="u1",
                case_ref="CASE-0001",
                state_obj={"a": 1},
                nonce="a1b2c3d4e5f60032",
            )
            body = {
                "seq": 1,
                "t": "2026-12-14T16:00:00-08:00",
                "e": "save",
                "s": "doctor",
                "a": "SSN 123-45-6789 alice@clinic.org",
                "c": "CASE-0001",
                "n": "a1b2c3d4e5f60032",
                "content_sha256": r.content_sha256,
                "prev_sha256": "0" * 64,
            }
            eh = canonical_sha256(body)
            rcpt = canonical_json(dict(body, entry_sha256=eh))
            with sqlite3.connect(str(led.db_path)) as conn:
                conn.execute(
                    (
                        "UPDATE audit_events SET ts=?, actor=?, "
                        "entry_sha256=?, receipt_json=? WHERE seq=1"
                    ),
                    (body["t"], body["a"], eh, rcpt),
                )
                conn.commit()
            ver = led.verify_chain()
            self.assertFalse(ver["ok"])
            self.assertTrue(
                any("timestamp" in i for i in ver["issues"]),
                ver["issues"],
            )
            self.assertTrue(
                any("actor" in i for i in ver["issues"]),
                ver["issues"],
            )

        # 2. Live raw-socket HTTP tests: duplicate Host/Origin 403, malformed
        # IPv6 URL 400 (no crash),
        # null/bool ledger payload 400, falsy seat 400, and non-echoing PII
        # error 400.
        srv = ClinicalInspectorServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def send_raw(payload: bytes) -> bytes:
                """Verify send raw."""
                with socket.create_connection(
                    ("127.0.0.1", port),
                    timeout=5,
                ) as sock:
                    sock.sendall(payload)
                    sock.shutdown(socket.SHUT_WR)
                    chunks: list[bytes] = []
                    while True:
                        buf = sock.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                    return b"".join(chunks)

            r_dup_h = send_raw(
                (
                    f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    "Host: evil.com\r\nConnection: close\r\n\r\n"
                ).encode()
            )
            self.assertIn(b"403 Forbidden", r_dup_h)

            an_body = b'{"seat":"doctor","case_id":"PATIENT_SYNTH_001"}'
            r_dup_o = send_raw(
                (
                    "POST /api/analyze HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Origin: http://127.0.0.1:{port}\r\n"
                    "Origin: https://evil.com\r\n"
                    f"Content-Length: {len(an_body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode()
                + an_body
            )
            self.assertIn(b"403 Forbidden", r_dup_o)

            r_v6_g = send_raw(
                (
                    "GET http://[::1/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode()
            )
            self.assertIn(b"400 Bad Request", r_v6_g)

            r_v6_p = send_raw(
                (
                    "POST http://[::1/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\n{}"
                ).encode()
            )
            self.assertIn(b"400 Bad Request", r_v6_p)

            for bad_led in (
                b'{"seat":"doctor","event":null,"actor":null,"case_id":null}',
                (
                    b'{"seat":"doctor","event":"view","actor":"u1","case_id":t'
                    b'rue}'
                ),
            ):
                r_l = send_raw(
                    (
                        "POST /api/ledger/append HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Length: {len(bad_led)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode()
                    + bad_led
                )
                self.assertIn(b"400 Bad Request", r_l)

            falsy_an = b'{"seat":false,"case_id":"PATIENT_SYNTH_001"}'
            r_falsy = send_raw(
                (
                    "POST /api/analyze HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Content-Length: {len(falsy_an)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode()
                + falsy_an
            )
            self.assertIn(b"400 Bad Request", r_falsy)

            pii_led = (
                b'{"seat":"SSN '
                b'123-45-6789","event":"view","actor":"u1","case_id":"CASE-000'
                b'1"}'
            )
            r_pii = send_raw(
                (
                    "POST /api/ledger/append HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Content-Length: {len(pii_led)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode()
                + pii_led
            )
            self.assertIn(b"400 Bad Request", r_pii)
            self.assertNotIn(b"123-45-6789", r_pii)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_33_zero_phi_meta_ws_unbounded_nums_numeric_actor(self) -> None:
        """Verify zero phi meta keys whitespace separators unbounded numbers
        and
        numeric actor.
        """
        pol = SeatWallPolicy()
        # De-identification catches _ / : SSN/phone and compact YYYYMMDD DOB.
        self.assertEqual(
            set(
                pol.check_deidentification(
                    "SSN 123_45_6789 123:45:6789 DOB: 19810504"
                )
            ),
            {"ssn", "dob"},
        )
        self.assertIn(
            "phone",
            pol.check_deidentification("Call 208_703_1234 or 208:703:1234"),
        )

        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td)
            rejected_calls = [
                # Raw PHI & Part-2/ICD inside meta keys
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60101",
                    meta={"123-45-6789": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60102",
                    meta={"123456789": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60103",
                    meta={"1981-05-04": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60104",
                    meta={"208-703-1234": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60105",
                    meta={"12087031234": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60106",
                    meta={"methadone": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60107",
                    meta={"suboxone": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60108",
                    meta={"SUD": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60109",
                    meta={"B20": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60110",
                    meta={"F11.20": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60111",
                    meta={"ref_methadone": 1},
                ),
                # Leading/trailing whitespace or control chars in meta keys
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60112",
                    meta={" ver": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60113",
                    meta={"ver\n": 1},
                ),
                # _ and : separators in case_ref and meta values
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="123_45_6789",
                    state_obj={},
                    nonce="a1b2c3d4e5f60114",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="123:45:6789",
                    state_obj={},
                    nonce="a1b2c3d4e5f60115",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="1981_05_04",
                    state_obj={},
                    nonce="a1b2c3d4e5f60116",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="208_703_1234",
                    state_obj={},
                    nonce="a1b2c3d4e5f60117",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60118",
                    meta={"fmt": "123_45_6789"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60119",
                    meta={"fmt": "1981_05_04"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60120",
                    meta={"fmt": "208_703_1234"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60121",
                    meta={"fmt": "123:45:6789"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60122",
                    meta={"fmt": "1981:05:04"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60123",
                    meta={"fmt": "208:703:1234"},
                ),
                # Unbounded ints/floats/bools in allowlisted int key & unknown
                # keys
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60124",
                    meta={"ver": 123456789012},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60125",
                    meta={"ver": 100001},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60126",
                    meta={"ver": 12.5},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60127",
                    meta={"ver": True},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60128",
                    meta={"ver": "0123456789"},
                ),
            ]
            for kw in rejected_calls:
                with self.assertRaises(LedgerIntegrityError, msg=repr(kw)):
                    led.append(**kw)

            # Pure-digit 16..40-char actor must ALWAYS be salted and hashed
            # (never left unhashed verbatim!).
            r_num = led.append(
                event="view",
                seat="doctor",
                actor="1234567891981050",
                case_ref="CASE-0001",
                state_obj={"a": 1},
                nonce="a1b2c3d4e5f60129",
            )
            self.assertNotEqual(r_num.actor, "1234567891981050")
            self.assertNotIn("1234567891981050", r_num.to_canonical_json())
            self.assertTrue(any(c in "abcdef" for c in r_num.actor))
            self.assertTrue(led.verify_chain()["ok"])

        # Live HTTP POST /api/ledger/append also rejects PHI meta keys with
        # 400.
        srv = ClinicalInspectorServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            body = (
                b'{"seat":"doctor","event":"view","actor":"u1","case_id":"CASE'
                b'-0001","meta":{"123-45-6789":1}}'
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(
                    (
                        "POST /api/ledger/append HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode()
                    + body
                )
                s.shutdown(socket.SHUT_WR)
                resp = s.recv(4096)
            self.assertIn(b"400 Bad Request", resp)
            self.assertNotIn(b"123-45-6789", resp)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_34_recursive_note_slash_homoglyph_five_seat_hard(self) -> None:
        """Verify recursive note screening slash homoglyph deob and all five
        seat
        custom hard rules.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. Slash splits, spaced punctuation, expanded Cyrillic/Greek
        # confusables, and MOUD/IOP/PHP/spinal terms.
        c = get_synthetic_case("PATIENT_SYNTH_006")
        c["work_status"]["restrictions"] = [
            "Post sur/gery restriction",
            "Leave for metha/done clinic",
            "Break for H/I/V labs",
            "Therapy for P/T/S/D",
            "Labs for H . I . V",
            "Labs for H - I - V",
            "Break for met\u04bbadone clinic",
            "Leave for ps\u04afchotherapy",
            "Break for H\u04c0V clinic",
            "Leave for m\u0435\u03c4hadone clinic",
            "Break for HI\u03bd labs",
            "Leave for MOUD dosing",
            "Afternoon off for IOP group",
            "Step down from PHP care",
            "Carries Narcan and disulfiram / Antabuse / acamprosate",
            "SNRI for psychosis and self-harm risk",
            "Follow up HCV and HBV panel",
            (
                "Post discectomy and laminectomy with carpal tunnel and "
                "concussion"
            ),
            "No lifting over 20 lbs",
        ]
        emp = pol.filter_case(c, "employer")
        self.assertEqual(
            emp["work_status"]["restrictions"],
            ["No lifting over 20 lbs"],
        )

        # 2. Arbitrary/nested keys on clinical_notes must be recursively
        # screened across doctor/nurse/CS-05.
        c2 = get_synthetic_case("PATIENT_SYNTH_006")
        c2["clinical_notes"] = [{
            "id": "N99",
            "date": "2026-12-08",
            "text": "Ankle improved.",
            "comment": "42 CFR Part 2 methadone clinic and HIV B20",
            "metadata": {"extra": "suboxone SUD"},
        }]
        self.assertEqual(pol.filter_case(c2, "doctor")["clinical_notes"], [])
        self.assertEqual(
            pol.filter_case(
                c2,
                "nurse",
            )["clinical_notes"][0].get("segregation_tag"),
            "UNSEGREGATED_NON_CLAIM_DETECTED",
        )
        self.assertTrue(any(f.shape_id == "CS-05" for f in an.analyze(c2)))

        # 3. Custom HARD PolicyRules honored on worker (appointments) and
        # adjuster (accommodation).
        base = list(default_clinical_policy_rules())
        base.append(PolicyRule(
            idx=len(base),
            rule_id="HARD-WRK-APPT-BLOCK",
            lane="HARD",
            statute_or_family="TEST",
            title="Block worker appointments",
            required_axes={
                "seat": frozenset({"worker"}),
                "data_class": frozenset({"appointments"}),
            },
            excluded_axes={},
            base_priority=100,
        ))
        base.append(PolicyRule(
            idx=len(base),
            rule_id="HARD-ADJ-ACCOM-BLOCK",
            lane="HARD",
            statute_or_family="TEST",
            title="Block adjuster accommodation",
            required_axes={
                "seat": frozenset({"adjuster"}),
                "data_class": frozenset({"accommodation"}),
            },
            excluded_axes={},
            base_priority=100,
        ))
        custom_pol = SeatWallPolicy(rules=base)
        self.assertNotIn(
            "appointments",
            custom_pol.filter_case(
                get_synthetic_case("PATIENT_SYNTH_001"),
                "worker",
            ),
        )
        self.assertNotIn(
            "accommodation",
            custom_pol.filter_case(
                get_synthetic_case("PATIENT_SYNTH_001"),
                "adjuster",
            ),
        )

    def test_35_slop_smart_apostrophe_mmi_note_fields_cpt_codes(self) -> None:
        """Verify slop detector smart apostrophe post affirmative mmi note
        fields
        and cpt codes.
        """
        an = ClinicalSlopAnalyzer()
        # Smart apostrophe (\u2019) contractions must still trigger CS-01.
        r1 = an.analyze(
            {
                "work_status": {"duty_level": "Full duty"},
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Patient isn\u2019t cleared for full duty.",
                    }
                ],
            }
        )
        self.assertTrue(any(f.shape_id == "CS-01" for f in r1))
        r2 = an.analyze(
            {
                "work_status": {"mmi_status": "At MMI"},
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "MMI hasn\u2019t been reached.",
                    }
                ],
            }
        )
        self.assertTrue(any(f.shape_id == "CS-01" for f in r2))
        r3 = an.analyze(
            {
                "authorizations": [
                    {
                        "id": "A1",
                        "service": "Knee surgery",
                        "status": "Pending",
                    }
                ],
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Doctor doesn\u2019t recommend surgery.",
                    }
                ],
            }
        )
        self.assertTrue(any(f.shape_id == "CS-01" for f in r3))

        # Post-positioned affirmative MMI ("MMI reached") must trigger CS-04
        # and CS-01.
        r4 = an.analyze(
            {
                "work_status": {"mmi_status": "Not at MMI"},
                "ime_report": {
                    "date": "2026-12-02",
                    "mmi_opinion": "MMI reached",
                },
            }
        )
        self.assertTrue(any(f.shape_id == "CS-04" for f in r4))
        r5 = an.analyze(
            {
                "work_status": {"mmi_status": "MMI reached"},
                "clinical_notes": [
                    {"date": "2026-12-01", "text": "Patient is not at MMI."}
                ],
            }
        )
        self.assertTrue(any(f.shape_id == "CS-01" for f in r5))

        # Non-text clinical note fields (impression/assessment/plan/body) must
        # trigger CS-01.
        r6 = an.analyze(
            {
                "work_status": {"duty_level": "Full duty"},
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Routine follow-up.",
                        "impression": "Patient is not cleared for full duty.",
                    }
                ],
            }
        )
        self.assertTrue(any(f.shape_id == "CS-01" for f in r6))

        # Distinct numeric CPT codes ("72148" vs "73721") must NOT collide into
        # a false CS-03 duplicate.
        r7 = an.analyze(
            {
                "authorizations": [
                    {"id": "A1", "service": "72148", "status": "Pending"},
                    {"id": "A2", "service": "73721", "status": "Pending"},
                ],
            }
        )
        self.assertNotIn("CS-03", [f.shape_id for f in r7])

    def test_36_rfc9110_content_length_digits_employer_defaults(self) -> None:
        # Employer explicit-None claim_status / answer / duty_level default
        # cleanly instead of "None".
        """Verify rfc9110 content length strict digits and employer null
        defaults.
        """
        pol = SeatWallPolicy()
        c = get_synthetic_case("PATIENT_SYNTH_001")
        c["claim"]["claim_status"] = None
        c["accommodation"]["answer"] = None
        c["work_status"]["duty_level"] = None
        emp = pol.filter_case(c, "employer")
        self.assertEqual(emp["claim_status"], "open")
        self.assertEqual(emp["accommodation"]["answer"], "Pending")
        self.assertEqual(emp["work_status"]["duty_level"], "Pending dispatch")

        # Live HTTP RFC 9110 strict 1*DIGIT Content-Length rejects 4_7, +47,
        # and -1 with HTTP 400 (not 200 or 413).
        srv = ClinicalInspectorServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            body = b'{"seat":"doctor","case_id":"PATIENT_SYNTH_001"}'
            for bad_cl in ("4_5", "+45", "-1"):
                with socket.create_connection(
                    ("127.0.0.1", port),
                    timeout=5,
                ) as s:
                    s.sendall(
                        (
                            "POST /api/analyze HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Content-Length: {bad_cl}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode()
                        + body
                    )
                    s.shutdown(socket.SHUT_WR)
                    resp = s.recv(4096)
                self.assertIn(
                    b"400 Bad Request",
                    resp,
                    f"bad_cl={bad_cl!r} got {resp!r}",
                )
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_37_closed_allowlist_zero_phi_and_deid_regressions(self) -> None:
        # 1. Expanded check_deidentification() catches compact
        # MMDDYYYY/DDMMYYYY, spaced DOB, doubled-separator SSN/phone,
        # hyphenated month dates.
        """Verify closed allowlist zero phi receipts and expanded deid
        regressions.
        """
        pol = SeatWallPolicy()
        self.assertEqual(
            set(
                pol.check_deidentification(
                    (
                        "DOB: 05041981 DOB: 1981 05 04 SSN 123--45--6789 "
                        "208--703--1234"
                    )
                )
            ),
            {"dob", "ssn", "phone"},
        )
        self.assertIn("dob", pol.check_deidentification("DOB: 25051981"))
        self.assertIn("dob", pol.check_deidentification("DOB: 25-05-1981"))
        self.assertIn("dob", pol.check_deidentification("DOB: May-4-1981"))

        # 2. Closed allowlist rejects hex-prefixed unhashed actor passthrough,
        # floats, colons, double separators, dates, unknown keys.
        with tempfile.TemporaryDirectory() as td:
            led = ClinicalAuditLedger(td, actor_salt="audit4-test-salt")
            r_hex = led.append(
                event="view",
                seat="doctor",
                actor="a123456789198105042087031234",
                case_ref="CASE-0001", state_obj={}, nonce="a1b2c3d4e5f60370",
            )
            self.assertNotIn(
                "a123456789198105042087031234",
                r_hex.to_canonical_json(),
            )
            self.assertEqual(len(r_hex.actor), 16)
            self.assertTrue(led.verify_chain()["ok"])

            for bad_kw in (
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"val": 0.123456789},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"ver": 0.123456789},
                ),
                dict(
                    event="H:I:V",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="P:T:S:D",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="H:I:V",
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"H:I:V": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"s": "123--45--6789"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"d": "25-05-1981"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"m": "May-4-1981"},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"hiv1": True},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="a1b2c3d4e5f60371",
                    meta={"methadone1": 1},
                ),
                dict(
                    event="view",
                    seat="doctor",
                    actor="u1",
                    case_ref="CASE-0001",
                    state_obj={},
                    nonce="0123456789abcdef",
                ),
            ):
                with self.assertRaises(LedgerIntegrityError, msg=repr(bad_kw)):
                    led.append(**bad_kw)

            # Closed role enum & allowlisted meta verify cleanly under < 400 B.
            self.assertIn("clinician", ALLOWED_ACTOR_ROLES)
            self.assertIn("digest_viewed", ALLOWED_AUDIT_EVENTS)
            r_role = led.append(
                event="digest_viewed", seat="employer", actor="auditor",
                case_ref="PATIENT_SYNTH_001", state_obj={
                    "ok": 1
                }, meta={"fmt": "md"},
            )
            self.assertEqual(r_role.actor, "auditor")
            self.assertLess(r_role.receipt_bytes, MAX_RECEIPT_BYTES)
            r_multi = led.append(
                event="view", seat="employer", actor="auditor",
                case_ref="CASE-0001", state_obj={
                    "ok": 1
                }, meta={"fmt": "md", "ok": True},
            )
            self.assertLess(r_multi.receipt_bytes, MAX_RECEIPT_BYTES)
            self.assertTrue(led.verify_chain()["ok"])

        # 3. Live HTTP POST /api/ledger/append hashes hex-prefixed actor and
        # rejects float/colon/unknown meta with 400.
        srv = ClinicalInspectorServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def post_led(payload: bytes) -> bytes:
                """Verify post led."""
                with socket.create_connection(
                    ("127.0.0.1", port),
                    timeout=5,
                ) as s:
                    s.sendall(
                        (
                            "POST /api/ledger/append HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Content-Length: {len(payload)}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode()
                        + payload
                    )
                    s.shutdown(socket.SHUT_WR)
                    chunks: list[bytes] = []
                    while True:
                        buf = s.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                    return b"".join(chunks)

            p_hex = (
                b'{"seat":"doctor","event":"view","actor":"a123456789198105042'
                b'087031234","case_id":"CASE-0001"}'
            )
            resp_hex = post_led(p_hex)
            self.assertIn(b"200 OK", resp_hex)
            self.assertNotIn(b"a123456789198105042087031234", resp_hex)

            for bad_payload in (
                (
                    b'{"seat":"doctor","event":"view","actor":"u1","case_id":"'
                    b'CASE-0001","meta":{"val":0.123456789}}'
                ),
                (
                    b'{"seat":"doctor","event":"view","actor":"u1","case_id":"'
                    b'CASE-0001","meta":{"ver":0.123456789}}'
                ),
                (
                    b'{"seat":"doctor","event":"view","actor":"u1","case_id":"'
                    b'CASE-0001","meta":{"H:I:V":1}}'
                ),
                (
                    b'{"seat":"doctor","event":"H:I:V","actor":"u1","case_id":'
                    b'"CASE-0001"}'
                ),
                (
                    b'{"seat":"doctor","event":"view","actor":"u1","case_id":"'
                    b'P:T:S:D"}'
                ),
            ):
                resp_bad = post_led(bad_payload)
                self.assertIn(b"400 Bad Request", resp_bad, bad_payload)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_38_depth_32_dict_keys_part2_icd10_adjuster_hard(self) -> None:
        """Verify depth 32 dict keys id part2 icd10 deob adjuster and custom
        hard
        parity.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. Depth > 32 fails closed across safe_json_loads, filter_case,
        # analyze, AND canonical_json.
        nested: object = "42 CFR Part 2 methadone clinic and HIV B20"
        for _ in range(34):
            nested = {"x": nested}
        c_deep = get_synthetic_case("PATIENT_SYNTH_006")
        c_deep[
            "clinical_notes"
        ] = [{
            "id": "N99",
            "date": "2026-12-08",
            "text": "Ankle improved.",
            "extra": nested,
        }]
        with self.assertRaises(LedgerIntegrityError):
            safe_json_loads(json.dumps(c_deep))
        with self.assertRaises(LedgerIntegrityError):
            canonical_json(c_deep)
        with self.assertRaises(ValueError):
            pol.filter_case(c_deep, "doctor")
        with self.assertRaises(ValueError):
            an.analyze(c_deep)

        # 2. Dict keys, nested id/date, top-level id, and Part-2/HIV/psych
        # ICD-10 codes are ALL blocked/tagged/flagged.
        for note in (
            {
                "id": "N99",
                "date": "2026-12-08",
                "text": "Ankle improved.",
                "methadone_clinic_42_CFR_Part_2": True,
                "HIV_B20": 1,
            },
            {
                "id": "N99",
                "date": "2026-12-08",
                "text": "Ankle improved.",
                "metadata": {
                    "id": "42 CFR Part 2 methadone HIV B20",
                    "date": "suboxone SUD",
                },
            },
            {
                "id": "42 CFR Part 2 methadone HIV B20",
                "date": "2026-12-08",
                "text": "Ankle improved.",
            },
            {
                "id": "N99",
                "date": "2026-12-08",
                "text": (
                    "Routine visit. Active problem list: F11.20, F32.9, "
                    "F43.10, B20."
                ),
            },
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["clinical_notes"] = [note]
            c = safe_json_loads(json.dumps(c))
            self.assertEqual(
                pol.filter_case(c, "doctor")["clinical_notes"],
                [],
                note,
            )
            self.assertEqual(
                pol.filter_case(
                    c,
                    "nurse",
                )["clinical_notes"][0].get("segregation_tag"),
                "UNSEGREGATED_NON_CLAIM_DETECTED",
                note,
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c)),
                note,
            )

        # 3. Employer de-obfuscation catches colons, doubled dashes, spaced
        # splits, *, !, Braille/Hangul fillers, lunate sigma, line sep, hair
        # space, B:2:0.
        c_emp = get_synthetic_case("PATIENT_SYNTH_006")
        c_emp["work_status"]["restrictions"] = [
            "Break for H:I:V labs",
            "Post sur:gery restriction",
            "Leave for metha:done clinic",
            "Labs for H : I : V",
            "Post sur--gery restriction",
            "Leave for metha - done clinic",
            "Leave for psycho / therapy",
            "Break for H*I*V labs",
            "Post sur\u2800gery restriction",
            "Break for H\u3164IV labs",
            "Leave for psy\u03f2hotherapy",
            "Break for H!I!V and B:2:0",
            "Post sur\u2028gery and H\u200aIV care",
            "No lifting over 20 lbs",
        ]
        self.assertEqual(
            pol.filter_case(c_emp, "employer")["work_status"]["restrictions"],
            ["No lifting over 20 lbs"],
        )

        # 4. Adjuster enforces unrelated_history exclusion & explicit allowlist
        # on records_reviews, work_status, accommodation.
        c_adj = get_synthetic_case("PATIENT_SYNTH_006")
        c_adj[
            "records_reviews"
        ] = [{
            "id": "RR1",
            "status": "Released",
            "summary": "42 CFR Part 2 methadone clinic and HIV B20",
        }]
        c_adj["work_status"]["extra_ws_field"] = "methadone clinic HIV B20"
        c_adj[
            "work_status"
        ]["restrictions"].append("Break for methadone clinic F11.20")
        c_adj["accommodation"]["extra_accom"] = "HIV B20"
        adj_out = pol.filter_case(c_adj, "adjuster")
        adj_blob = json.dumps(adj_out)
        self.assertNotIn("methadone", adj_blob.lower())
        self.assertNotIn("extra_ws_field", adj_blob)
        self.assertNotIn("extra_accom", adj_blob)
        self.assertEqual(adj_out["records_reviews"], [])

        # 5. Custom HARD rules parity across nurse (unrelated_history,
        # adjuster_notes, nurse_chart_notes), adjuster (adjuster_private_note),
        # employer (team).
        base = list(default_clinical_policy_rules())
        extra_rules = [
            PolicyRule(
                idx=len(base),
                rule_id="H-NURSE-UNREL",
                lane="HARD",
                statute_or_family="TEST",
                title="Block",
                required_axes={
                    "seat": frozenset({"nurse"}),
                    "data_class": frozenset({"unrelated_history"}),
                },
                excluded_axes={},
                base_priority=100,
            ),
            PolicyRule(
                idx=len(base) + 1,
                rule_id="H-NURSE-ANOTES",
                lane="HARD",
                statute_or_family="TEST",
                title="Block",
                required_axes={
                    "seat": frozenset({"nurse"}),
                    "data_class": frozenset({"adjuster_notes"}),
                },
                excluded_axes={},
                base_priority=100,
            ),
            PolicyRule(
                idx=len(base) + 2,
                rule_id="H-NURSE-CNOTES",
                lane="HARD",
                statute_or_family="TEST",
                title="Block",
                required_axes={
                    "seat": frozenset({"nurse"}),
                    "data_class": frozenset({"nurse_chart_notes"}),
                },
                excluded_axes={},
                base_priority=100,
            ),
            PolicyRule(
                idx=len(base) + 3,
                rule_id="H-ADJ-PRIV",
                lane="HARD",
                statute_or_family="TEST",
                title="Block",
                required_axes={
                    "seat": frozenset({"adjuster"}),
                    "data_class": frozenset({"adjuster_private_note"}),
                },
                excluded_axes={},
                base_priority=100,
            ),
            PolicyRule(
                idx=len(base) + 4,
                rule_id="H-EMP-TEAM",
                lane="HARD",
                statute_or_family="TEST",
                title="Block",
                required_axes={
                    "seat": frozenset({"employer"}),
                    "data_class": frozenset({"team"}),
                },
                excluded_axes={},
                base_priority=100,
            ),
        ]
        c_pol = SeatWallPolicy(rules=base + extra_rules)
        c1 = get_synthetic_case("PATIENT_SYNTH_001")
        c1[
            "clinical_notes"
        ].append({
            "id": "NU",
            "date": "2026-12-01",
            "text": "History of methadone clinic and PTSD.",
        })
        n_out = c_pol.filter_case(c1, "nurse")
        self.assertFalse(
            any(
                "methadone" in json.dumps(
                    n
                ).lower() for n in n_out["clinical_notes"]
            )
        )
        self.assertNotIn("adjuster_notes", n_out)
        self.assertNotIn("nurse_chart_notes", n_out)
        self.assertNotIn("adjuster_notes", c_pol.filter_case(c1, "adjuster"))
        self.assertNotIn("contacts", c_pol.filter_case(c1, "employer"))

    def test_39_slop_no_cross_field_bleed_contractions_cs03_norm(self) -> None:
        """Verify slop detector no cross field bleed post contractions and cs03
        norm.
        """
        an = ClinicalSlopAnalyzer()
        # 1. No cross-field clause bleed & no false positive on affirmative
        # "without/with no restrictions".
        self.assertEqual(
            an.analyze(
                {
                    "work_status": {"duty_level": "Full duty"},
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": "No swelling today",
                            "impression": "Cleared for full duty.",
                        }
                    ],
                }
            ),
            [],
        )
        self.assertEqual(
            an.analyze(
                {
                    "work_status": {"duty_level": "Full duty"},
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": (
                                "Released to full duty without restrictions."
                            ),
                        }
                    ],
                }
            ),
            [],
        )
        self.assertEqual(
            an.analyze(
                {
                    "work_status": {"duty_level": "Full duty"},
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": (
                                "Released to full duty with no restrictions."
                            ),
                        }
                    ],
                }
            ),
            [],
        )

        # 2. Post-positioned contraction/cannot/refused negations all fire
        # CS-01 HIGH.
        for txt in (
            "Full duty won\u2019t be permitted.",
            "Full duty cannot be resumed.",
            "Full duty hasn\u2019t been cleared.",
        ):
            res = an.analyze(
                {
                    "work_status": {"duty_level": "Full duty"},
                    "clinical_notes": [{"date": "2026-12-01", "text": txt}],
                }
            )
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH" for f in res
                ),
                txt,
            )
        for txt in (
            "MMI won\u2019t be reached soon.",
            "MMI cannot be declared yet.",
        ):
            res = an.analyze(
                {
                    "work_status": {"mmi_status": "At MMI"},
                    "clinical_notes": [{"date": "2026-12-01", "text": txt}],
                }
            )
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH" for f in res
                ),
                txt,
            )
        for txt in (
            "Surgery won\u2019t be performed.",
            "Surgery cannot be recommended.",
            "Surgery refused by worker.",
        ):
            res = an.analyze(
                {
                    "authorizations": [
                        {
                            "id": "A1",
                            "service": "Knee surgery",
                            "status": "Pending",
                        }
                    ],
                    "clinical_notes": [{"date": "2026-12-01", "text": txt}],
                }
            )
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH" for f in res
                ),
                txt,
            )

        # 3. Summary contraction negation ("doesn't have chest pain") must NOT
        # false-positive.
        self.assertEqual(
            an.analyze(
                {
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": "Denies chest pain.",
                            "summary": "Patient doesn\u2019t have chest pain.",
                        },
                    ],
                }
            ),
            [],
        )

        # 4. CS-03 status whitespace, Unicode non-breaking hyphen, fullwidth
        # CPT dup, nested plan.summary, "surgical" auth.
        r_pad = an.analyze(
            {
                "authorizations": [
                    {
                        "id": "A1",
                        "service": "MRI knee",
                        "status": " Denied ",
                        "decided_date": "2026-12-03",
                        "denial_reason": (
                            "Not medically necessary; "
                            "does not meet guidelines."
                        ),
                    },
                ],
            }
        )
        self.assertTrue(
            any(f.shape_id == "CS-03" and f.severity == "HIGH" for f in r_pad)
        )
        r_hy = an.analyze(
            {
                "authorizations": [
                    {
                        "id": "A1",
                        "service": "MRI knee",
                        "status": "Denied",
                        "decided_date": "2026-12-03",
                        "appeal_deadline": "2027-01-01",
                        "denial_reason": "Non\u2011covered benefit.",
                    },
                ],
            }
        )
        self.assertTrue(
            any(f.shape_id == "CS-03" and f.severity == "HIGH" for f in r_hy)
        )
        r_fw = an.analyze(
            {
                "authorizations": [
                    {"id": "A1", "service": "72148", "status": "Pending"},
                    {
                        "id": "A2",
                        "service": "\uff17\uff12\uff11\uff14\uff18",
                        "status": "Pending",
                    },
                ],
            }
        )
        self.assertTrue(
            any(
                f.shape_id == "CS-03" and "duplicate" in f.title.lower()
                for f in r_fw
            )
        )
        r_ps = an.analyze(
            {
                "work_status": {"duty_level": "Full duty"},
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Routine.",
                        "plan": {
                            "summary": "Patient is not cleared for full duty.",
                        },
                    }
                ],
            }
        )
        self.assertTrue(
            any(f.shape_id == "CS-01" and f.severity == "HIGH" for f in r_ps)
        )
        r_sg = an.analyze(
            {
                "authorizations": [
                    {
                        "id": "A1",
                        "service": "Arthroscopic surgical repair",
                        "status": "Pending",
                    }
                ],
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Doctor does not recommend surgery.",
                    }
                ],
            }
        )
        self.assertTrue(
            any(f.shape_id == "CS-01" and f.severity == "HIGH" for f in r_sg)
        )

    def test_40_http_huge_cl_413_vt_400_null_dx_check_write(self) -> None:
        # 1. Explicit None diagnosis does not render literal "None (None)";
        # check_write catches absent-vs-None keys.
        """Verify http huge content length 413 vt 400 and null diagnosis check
        write none.
        """
        c = get_synthetic_case("PATIENT_SYNTH_006")
        c["diagnosis"] = {"description": None, "icd10": None}
        md = render_seat_digest(c, "doctor", fmt="markdown")
        self.assertIn("Diagnosis: Recorded.", md)
        self.assertNotIn("None", md)

        pol = SeatWallPolicy()
        self.assertEqual(
            pol.check_write("employer", {}, {"diagnosis": None}),
            ["diagnosis"],
        )
        self.assertEqual(
            pol.check_write("employer", {"diagnosis": None}, {}),
            ["diagnosis"],
        )

        # 2. Live HTTP: 5000-digit Content-Length returns clean 413 (zero
        # int_max_str_digits crash); \x0b Content-Length returns 400.
        srv = ClinicalInspectorServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def recv_all(req_bytes: bytes) -> bytes:
                """Verify recv all."""
                with socket.create_connection(
                    ("127.0.0.1", port),
                    timeout=5,
                ) as s:
                    s.sendall(req_bytes)
                    s.shutdown(socket.SHUT_WR)
                    chunks: list[bytes] = []
                    while True:
                        buf = s.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                    return b"".join(chunks)

            req_huge = (
                "POST /api/analyze HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                "Content-Length: "
                + ("9" * 5000)
                + "\r\nConnection: close\r\n\r\n{}"
            ).encode("ascii")
            resp_huge = recv_all(req_huge)
            self.assertIn(b"413 ", resp_huge)
            self.assertIn(b'"error":"payload_too_large"', resp_huge)

            body = b'{"seat":"doctor","case_id":"PATIENT_SYNTH_001"}'
            req_vt = (
                "POST /api/analyze HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Length: \x0b{len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + body
            resp_vt = recv_all(req_vt)
            self.assertIn(b"400 Bad Request", resp_vt)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_41_unicode_zs_pre_nfkc_z21_f50_quote_splits_sweep(self) -> None:
        """Verify unicode zs pre nfkc z21 f50 f99 letter digit quote splits and
        universal sweep.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. Pre-NFKC non-ASCII Zs stripping catches U+200A / U+00A0 / U+2009 /
        # U+202F / U+3000 splits.
        for txt in (
            "Break for H\u200aIV labs",
            "Break for H\u00a0IV labs",
            "Leave for PT\u2009SD care",
            "Pending M\u200aRI scan",
            "Restriction code B\u200a20",
            "Leave for H\u3000IV follow-up",
            "Break for H\u202fIV labs",
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [txt]
            self.assertEqual(
                pol.filter_case(c, "employer")["work_status"]["restrictions"],
                [],
                txt,
            )

        # 2. Z21, F50-F99, O9A, letter-digit splits (B:20, B-20, F-11.20,
        # M-51.26), and apostrophe/quote splits.
        for note_txt in (
            "Break for H\u200aIV labs",
            "Active problem list: Z21, F50.0, F60.3, F90.0.",
            "Active code B:20 and F-11.20.",
            "Patient treated for HI'V and PT'SD.",
            "Active code O9A.11 noted.",
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c[
                "clinical_notes"
            ] = [{"id": "N99", "date": "2026-12-08", "text": note_txt}]
            self.assertEqual(
                pol.filter_case(c, "doctor")["clinical_notes"],
                [],
                note_txt,
            )
            self.assertEqual(
                pol.filter_case(
                    c,
                    "nurse",
                )["clinical_notes"][0].get("segregation_tag"),
                "UNSEGREGATED_NON_CLAIM_DETECTED",
                note_txt,
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c)),
                note_txt,
            )

        for emp_txt in (
            "Restriction code Z21 applies",
            "Restriction code B-20 applies",
            "Restriction code B:20 applies",
            "Restriction code F-11.20 applies",
            "Restriction code M-51.26 applies",
            "Restriction code B : 20 applies",
            "Restriction code B2-0 applies",
            "Break for HI'V labs",
            "Avoid noise due to PT'SD",
            "Pending M'RI scan",
            "Leave for opi'oid clinic",
            "Leave for bi'polar follow-up",
            "Break for HI\u2019V labs",
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [emp_txt]
            self.assertEqual(
                pol.filter_case(c, "employer")["work_status"]["restrictions"],
                [],
                emp_txt,
            )

        # 3. Universal post-projection sweep & CS-05 sweep across ime_report,
        # authorizations, appointments,
        # work_status.mmi_status, records_reviews, accommodation, and
        # custom-HARD nurse.
        p2 = "42 CFR Part 2 methadone clinic and HIV B20"
        c_x = get_synthetic_case("PATIENT_SYNTH_006")
        c_x[
            "ime_report"
        ] = {
            "date": "2026-12-01",
            "summary": p2,
            "duty_opinion": "Modified duty",
        }
        c_x[
            "authorizations"
        ] = [{"id": "A1", "service": p2, "status": "Pending"}]
        c_x[
            "appointments"
        ] = [{
            "date": "2026-12-29",
            "time": "1:30 PM",
            "kind": p2,
            "provider": "Clinic",
        }]
        c_x[
            "records_reviews"
        ] = [{"id": "RR1", "status": "Released", "summary": p2}]
        c_x["work_status"]["mmi_status"] = p2
        for seat in ("doctor", "adjuster", "worker", "employer"):
            out = pol.filter_case(c_x, seat)
            self.assertNotIn("methadone", json.dumps(out).lower(), seat)
            self.assertNotIn("b20", json.dumps(out).lower(), seat)

        cs05_anchors = {
            f.anchor for f in an.analyze(c_x) if f.shape_id == "CS-05"
        }
        self.assertTrue(
            any("ime_report" in a for a in cs05_anchors),
            cs05_anchors,
        )
        self.assertTrue(
            any("records_reviews" in a for a in cs05_anchors),
            cs05_anchors,
        )
        self.assertTrue(
            any("work_status" in a for a in cs05_anchors),
            cs05_anchors,
        )

        base = list(default_clinical_policy_rules())
        r_nu = PolicyRule(
            idx=len(base),
            rule_id="H-NURSE-UNREL",
            lane="HARD",
            statute_or_family="TEST",
            title="Block unrelated on nurse",
            required_axes={
                "seat": frozenset({"nurse"}),
                "data_class": frozenset({"unrelated_history"}),
            },
            excluded_axes={},
            base_priority=100,
        )
        c_x["work_status"]["restrictions"].append(p2)
        c_x["accommodation"]["detail"] = p2
        out_nu = SeatWallPolicy(rules=base + [r_nu]).filter_case(c_x, "nurse")
        self.assertNotIn("methadone", json.dumps(out_nu).lower())
        self.assertNotIn("b20", json.dumps(out_nu).lower())

    def test_42_slop_pending_scope_negated_duty_double_neg(self) -> None:
        """Verify slop detector pending scope negated duty tier and summary
        double
        negation.
        """
        an = ClinicalSlopAnalyzer()
        # 1. "pending" is NOT negation for surgery or full duty, nor symptom
        # negation in summary.
        self.assertEqual(
            an.analyze({
                "authorizations": [
                    {
                        "id": "A1",
                        "service": "Right knee surgery",
                        "status": "Pending",
                    }
                ],
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Knee surgery is pending payer authorization.",
                    }
                ],
            }),
            [],
        )
        self.assertEqual(
            an.analyze({
                "work_status": {"duty_level": "Full duty"},
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": (
                            "Cleared for full duty pending HR shift "
                            "assignment."
                        ),
                    }
                ],
            }),
            [],
        )
        r_pend_sym = an.analyze({
            "clinical_notes": [{
                "date": "2026-12-01",
                "text": "Denies chest pain.",
                "summary": "Patient has chest pain pending cardiac workup.",
            }]
        })
        self.assertTrue(
            any(
                f.shape_id == "CS-01" and f.severity == "HIGH"
                for f in r_pend_sym
            )
        )

        # 2. Negated duty_level ("Not cleared for full duty") triggers CS-04 vs
        # Full duty IME,
        #    does NOT false-positive on consistent note or Modified duty IME.
        r_ime_conf = an.analyze({
            "work_status": {"duty_level": "Not cleared for full duty"},
            "ime_report": {"date": "2026-12-01", "duty_opinion": "Full duty"},
        })
        self.assertTrue(
            any(
                f.shape_id == "CS-04" and f.severity == "HIGH"
                for f in r_ime_conf
            )
        )
        self.assertEqual(
            an.analyze({
                "work_status": {
                    "duty_level": "Not cleared for full duty",
                    "effective_through": "2026-12-30",
                },
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Patient is not cleared for full duty.",
                    }
                ],
            }),
            [],
        )
        self.assertEqual(
            an.analyze({
                "work_status": {
                    "duty_level": "Not cleared for full duty",
                    "effective_through": "2026-12-30",
                },
                "ime_report": {
                    "date": "2026-12-01",
                    "duty_opinion": "Modified duty",
                },
            }),
            [],
        )

        # 3. Summary double-negation ("doesn't deny", "cannot rule out") is
        # treated as affirmative -> fires CS-01 HIGH.
        for sum_txt in (
            "Patient doesn\u2019t deny chest pain.",
            "Patient does not deny chest pain.",
            "Cannot rule out chest pain.",
            "Chest pain cannot be ruled out.",
        ):
            r_dn = an.analyze({
                "clinical_notes": [
                    {
                        "date": "2026-12-01",
                        "text": "Denies chest pain.",
                        "summary": sum_txt,
                    }
                ]
            })
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH"
                    for f in r_dn
                ),
                sum_txt,
            )

    def test_43_check_write_bool_vs_int_digest_ws_padded_status(self) -> None:
        # 1. check_write() catches 1 <-> True and 0 <-> False on disallowed
        # keys at any depth.
        """Verify check write strict bool vs int and digest whitespace and
        padded
        status.
        """
        pol = SeatWallPolicy()
        b_ws = {
            "work_status": {
                "sent_to_employer": 1,
                "duty_level": "Modified",
                "restrictions": ["35 lbs"],
            }
        }
        a_ws = {
            "work_status": {
                "sent_to_employer": True,
                "duty_level": "Modified",
                "restrictions": ["35 lbs"],
            }
        }
        self.assertEqual(
            pol.check_write("employer", b_ws, a_ws),
            ["work_status"],
        )
        b_seg = {
            "clinical_notes": [
                {"id": "N1", "text": "Routine", "segregated_non_claim": True}
            ]
        }
        a_seg = {
            "clinical_notes": [
                {"id": "N1", "text": "Routine", "segregated_non_claim": 1}
            ]
        }
        self.assertEqual(
            pol.check_write("employer", b_seg, a_seg),
            ["clinical_notes"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": 0}, {"x": False}),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": 1}, {"x": 1.0}),
            ["x"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": float("nan")},
                {"x": float("nan")},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", b_ws, copy.deepcopy(b_ws)),
            [],
        )

        # 2. Whitespace-only diagnosis falls back to "Diagnosis: Recorded."
        # (never "Diagnosis: .").
        c_ws = get_synthetic_case("PATIENT_SYNTH_006")
        c_ws["diagnosis"] = {"description": "   ", "icd10": "   "}
        md_ws = render_seat_digest(c_ws, "doctor", fmt="markdown")
        self.assertIn("- Diagnosis: Recorded.", md_ws)
        self.assertNotIn("- Diagnosis: .", md_ws)

        # 3. Adjuster digest normalizes and strips padded authorization
        # statuses (" Pending ").
        c_pa = get_synthetic_case("PATIENT_SYNTH_006")
        c_pa[
            "authorizations"
        ] = [{"id": "A1", "service": "MRI", "status": " Pending "}]
        md_pa = render_seat_digest(c_pa, "adjuster", fmt="markdown")
        self.assertIn("- Pending authorization requests: 1.", md_pa)

    def test_44_tuple_sweep_segregated_tab_icd_prior_restr_cs05(self) -> None:
        """Verify tuple sweep prescreen segregated tab lowercase icd and prior
        restrictions cs05.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()
        p2 = "42 CFR Part 2 methadone clinic and HIV B20"

        # 1. Tuples inside ime_report, diagnosis, wage_benefits are recursively
        # swept across seats.
        c1 = get_synthetic_case("PATIENT_SYNTH_006")
        c1[
            "ime_report"
        ] = {"date": "2026-12-01", "summary": "Routine IME", "attachments": (
            p2,
        )}
        c1[
            "diagnosis"
        ] = {"icd10": "S93.402A", "description": "Left ankle sprain", "tags": (
            p2,
        )}
        c1["wage_benefits"] = {"type": "TPD", "notes": (p2,)}
        for seat in ("doctor", "adjuster", "worker", "employer"):
            out = pol.filter_case(c1, seat)
            self.assertNotIn("methadone", json.dumps(out).lower(), seat)
            self.assertNotIn("b20", json.dumps(out).lower(), seat)
        base = list(default_clinical_policy_rules())
        r_nu = PolicyRule(
            idx=len(base),
            rule_id="H-NURSE-UNREL",
            lane="HARD",
            statute_or_family="TEST",
            title="Block unrelated on nurse",
            required_axes={
                "seat": frozenset({"nurse"}),
                "data_class": frozenset({"unrelated_history"}),
            },
            excluded_axes={},
            base_priority=100,
        )
        out_nu = SeatWallPolicy(rules=base + [r_nu]).filter_case(c1, "nurse")
        self.assertNotIn("methadone", json.dumps(out_nu).lower())

        # 2. Source-record pre-screening prevents
        # segregated_non_claim/unprojected fields from leaking on
        # worker/employer/doctor/adjuster.
        c2 = get_synthetic_case("PATIENT_SYNTH_006")
        c2["appointments"] = [
            {
                "date": "2026-12-29",
                "time": "2:00 PM",
                "kind": "Follow-up",
                "kind_plain": "Private visit",
                "provider": "Dr. Secret",
                "segregated_non_claim": True,
            },
            {
                "date": "2026-12-30",
                "time": "3:00 PM",
                "kind": p2,
                "kind_plain": "Clinic visit",
                "provider": "Dr. M. Smith",
            },
        ]
        c2[
            "team"
        ].append({
            "role": "nurse",
            "name": "Segregated Coord",
            "phone": "555-0199",
            "clinic": p2,
            "segregated_non_claim": True,
        })
        c2[
            "accommodation"
        ] = {
            "answer": "Yes",
            "answered_date": "2026-12-09",
            "told_to_worker": True,
            "detail": "Private room",
            "segregated_non_claim": True,
        }
        for seat in ("doctor", "adjuster", "worker"):
            out = pol.filter_case(c2, seat)
            self.assertEqual(out["appointments"], [], seat)
            self.assertNotIn("Segregated Coord", json.dumps(out), seat)
            self.assertNotIn("accommodation", out, seat)
            # Re-analyzing & rendering the filtered slice must succeed cleanly
            # without crashing!
            an.analyze(out)
            render_seat_digest(c2, seat, fmt="markdown")
        emp2 = pol.filter_case(c2, "employer")
        self.assertNotIn("Segregated Coord", json.dumps(emp2))
        self.assertNotIn("accommodation", emp2)
        an.analyze(emp2)
        render_seat_digest(c2, "employer", fmt="markdown")

        # 3. Tabs (\t), lowercase dotted sensitive ICD-10
        # (f11.20/f43.10/f32.9/o9a.1), O9-A.1, spaced quote & digit splits.
        for txt in (
            "Break for H\tIV labs",
            "Leave for PT\tSD care",
            "Pending M\tRI scan",
            "Restriction code B\t20",
            "Leave for opi\toid clinic",
            "Restriction code o9a.1 applies",
            "Break for HI ' V labs",
            "Restriction code B2 - 0 applies",
        ):
            c3 = get_synthetic_case("PATIENT_SYNTH_006")
            c3["work_status"]["restrictions"] = [txt]
            self.assertEqual(
                pol.filter_case(c3, "employer")["work_status"]["restrictions"],
                [],
                txt,
            )

        for note_txt in (
            "Break for H\tIV labs",
            "Active dx: f11.20.",
            "Active dx: f43.10.",
            "Active dx: f32.9.",
            "Active code O9-A.1.",
            "Active code o9a.1.",
            "Break for HI ' V labs",
            "Restriction code B2 - 0 applies",
        ):
            c3 = get_synthetic_case("PATIENT_SYNTH_006")
            c3[
                "clinical_notes"
            ] = [{"id": "N99", "date": "2026-12-08", "text": note_txt}]
            self.assertEqual(
                pol.filter_case(c3, "doctor")["clinical_notes"],
                [],
                note_txt,
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c3)),
                note_txt,
            )

        # 4. work_status.prior_restrictions is swept by CS-05.
        c_pr = get_synthetic_case("PATIENT_SYNTH_006")
        c_pr[
            "work_status"
        ]["prior_restrictions"] = ["No ladders", "May lift up to 20 lbs", p2]
        c_pr["work_status"]["restriction_change_documented"] = True
        self.assertTrue(
            any(
                f.shape_id == "CS-05" and "prior_restriction" in f.anchor
                for f in an.analyze(c_pr)
            )
        )

    def test_45_no_false_positives_segregated_false_and_fixtures(self) -> None:
        """Verify no false positives on segregated false prep station shoulder
        rehab and all fixtures.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. Explicit "segregated_non_claim": False must NEVER self-trigger
        # non-claim screening!
        c_fp = get_synthetic_case("PATIENT_SYNTH_006")
        c_fp[
            "clinical_notes"
        ] = [{
            "id": "N1",
            "date": "2026-12-08",
            "text": "Ankle swelling resolved.",
            "segregated_non_claim": False,
        }]
        c_fp[
            "authorizations"
        ] = [{
            "id": "AUTH-006",
            "service": "Physical therapy 4 visits",
            "status": "Approved",
            "segregated_non_claim": False,
        }]
        c_fp[
            "appointments"
        ] = [{
            "date": "2026-12-29",
            "time": "1:30 PM",
            "kind": "Follow-up visit",
            "provider": "Dr. A. Patel, MD",
            "segregated_non_claim": False,
        }]
        out_doc = pol.filter_case(c_fp, "doctor")
        self.assertEqual(len(out_doc["clinical_notes"]), 1)
        self.assertEqual(len(out_doc["authorizations"]), 1)
        self.assertEqual(len(out_doc["appointments"]), 1)
        self.assertIsNone(
            pol.filter_case(
                c_fp,
                "nurse",
            )["clinical_notes"][0].get("segregation_tag")
        )
        self.assertEqual(
            [f for f in an.analyze(c_fp) if f.shape_id == "CS-05"],
            [],
        )

        # 2. Bundled PATIENT_SYNTH_009 ("Prep station") and routine orthopedic
        # rehab ("shoulder rehab") must NOT false-positive.
        c9 = get_synthetic_case("PATIENT_SYNTH_009")
        self.assertEqual(
            pol.filter_case(c9, "employer")["accommodation"]["detail"],
            "Prep station",
        )
        self.assertEqual(
            pol.filter_case(c9, "adjuster")["accommodation"]["detail"],
            "Prep station",
        )
        self.assertFalse(
            any(
                f.shape_id == "CS-05" and f.anchor == "accommodation"
                for f in an.analyze(c9)
            )
        )

        for benign_rehab in (
            "Progressing well in outpatient shoulder rehab.",
            "Knee rehab twice weekly after physical therapy.",
            "Started work-conditioning rehab program.",
        ):
            c_rh = get_synthetic_case("PATIENT_SYNTH_006")
            c_rh[
                "clinical_notes"
            ] = [{"id": "N2", "date": "2026-12-08", "text": benign_rehab}]
            self.assertEqual(
                len(pol.filter_case(c_rh, "doctor")["clinical_notes"]),
                1,
                benign_rehab,
            )
            self.assertEqual(
                [f for f in an.analyze(c_rh) if f.shape_id == "CS-05"],
                [],
                benign_rehab,
            )

        # True PrEP and addiction/substance rehab MUST STILL be blocked!
        for sensitive in (
            "Leave early for PrEP clinic lab draw",
            "Monthly HIV prep refill appointment",
            "Inpatient alcohol rehab discharge",
            "Drug rehab and addiction counseling",
        ):
            self.assertTrue(
                pol.contains_unrelated_history(sensitive),
                sensitive,
            )

        # 3. Full clean-fixture audit across ALL 10 bundled synthetic fixtures:
        # zero unexpected redactions.
        for cid, case in synthetic_cases().items():
            emp = pol.filter_case(case, "employer")
            adj = pol.filter_case(case, "adjuster")
            self.assertEqual(
                emp["accommodation"]["detail"],
                case["accommodation"]["detail"],
                cid,
            )
            self.assertEqual(
                adj["accommodation"]["detail"],
                case["accommodation"]["detail"],
                cid,
            )
            if cid in ("PATIENT_SYNTH_006", "PATIENT_SYNTH_008"):
                for seat in CANONICAL_SEATS:
                    self.assertEqual(
                        an.analyze(case, seat=seat),
                        [],
                        (cid, seat),
                    )

    def test_46_worker_accom_norm_double_neg_and_dict_key_types(self) -> None:
        """Verify worker accommodation normalization double negation and
        dict key
        types.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. Worker seat accommodation answer normalization
        # (case/whitespace/Pending/unknown).
        expected_map = [
            ("Pending", True, "waiting on employer response"),
            ("Pending", False, "waiting on employer response"),
            ("yes", True, "employer can accommodate your restrictions"),
            (" Yes ", True, "employer can accommodate your restrictions"),
            ("part", True, "accommodate part of your restrictions"),
            ("   ", True, "waiting on employer response"),
            ("No", True, "cannot accommodate current restrictions"),
            ("No", False, "employer has answered"),
            ("Under review", True, "employer has responded"),
        ]
        for ans, told, expect_sub in expected_map:
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c[
                "accommodation"
            ] = {
                "answer": ans,
                "answered_date": "2026-12-09",
                "told_to_worker": told,
                "detail": "Bench",
            }
            st = pol.filter_case(
                c,
                "worker",
            )["accommodation"]["status"].lower()
            self.assertIn(expect_sub, st, (ans, told, st))

        # 2. CS-01 summary double-negation forms: not denying, unable to rule
        # out, cannot exclude.
        for s in (
            "Patient is not denying chest pain.",
            "Unable to rule out chest pain.",
            "Cannot exclude chest pain.",
        ):
            res = an.analyze(
                {
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": "Denies chest pain.",
                            "summary": s,
                        },
                    ],
                }
            )
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH" for f in res
                ),
                s,
            )

        # 3. _values_strictly_equal / check_write distinguishes dict key types
        # (1 vs True, 0 vs False, 1 vs 1.0).
        self.assertEqual(
            pol.check_write("employer", {"x": {1: "a"}}, {"x": {True: "a"}}),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": {0: "a"}}, {"x": {False: "a"}}),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": {1: "a"}}, {"x": {1.0: "a"}}),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": {1: "a"}}, {"x": {1: "a"}}),
            [],
        )

    def test_47_non_destructive_scan_o9a_quoted_label_obf(self) -> None:
        """Verify non destructive scan views isolated o9a quoted and label
        obfuscations.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # Every single vector tested IN ISOLATION (never combined in one string
        # so zero masking is possible).
        unrelated_vectors = (
            "Active code O9-A.1.",
            "Active code O9 - A.1.",
            "Active code O-9A.1.",
            "Active code O - 9A.1.",
            "Active code o9-a.1.",
            "Active code O9'A.1.",
            "Active code O9\tA.1.",
            "Active code O9\u200aA.1.",
            'Note "H-IV" labs',
            'Note "HI\'V" labs',
            'Note "HI \' V" labs',
            'Note "PT-SD" labs',
            'Note "B-20" labs',
            'Note "opi-oid" labs',
            'Active code "F-11.20".',
            'Active code "f-11.20".',
            'Active code "B-20".',
            'Active code "B2 - 0".',
            'Active code "Z-21".',
            "Dx: H\tIV",
            "Dx: H\u200aIV",
            "Dx: H\u00a0IV",
            "Dx: H\nIV",
            "Dx: B\t20",
            "Dx: F\t11.20",
            "Dx: Z\t21",
            "Dx: PT\tSD",
            "Dx: opi\toid",
            "Dx: HI - V",
            "Dx: PT - SD",
            "Dx: opi - oid",
            "Active (H\tIV) labs",
            'Note "H\tIV" labs',
            "H\tIV: positive",
            "Line1\nH\tIV: positive",
            "Plan - H\tIV labs",
            "Note(H-IV)",
            "Dx:H-IV",
            "Code:O9-A.1",
            'Note"H-IV"labs',
        )
        for txt in unrelated_vectors:
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [txt]
            self.assertEqual(
                pol.filter_case(c, "employer")["work_status"]["restrictions"],
                [],
                ("emp", txt),
            )
            c[
                "clinical_notes"
            ] = [{"id": "N99", "date": "2026-12-08", "text": txt}]
            self.assertEqual(
                pol.filter_case(c, "doctor")["clinical_notes"],
                [],
                ("doc", txt),
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c)),
                ("cs05", txt),
            )

        employer_clinical_vectors = (
            'Note "M-RI" labs',
            "Dx: M\tRI",
            "Dx: M\nRI",
            "Dx: M - RI",
            "M\tRI: ordered",
            "Note(M-RI)",
            "Dx:M-RI",
        )
        for emp_txt in employer_clinical_vectors:
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [emp_txt]
            self.assertEqual(
                pol.filter_case(c, "employer")["work_status"]["restrictions"],
                [],
                emp_txt,
            )

    def test_48_deid_dotted_dob_ssn_double_neg_seg_team_keys(self) -> None:
        """Verify deid dotted dob ssn double neg been segregated team and
        recursive typed keys.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. MOD-Z2-14: D.O.B.: / D.O.B. / D.O.B: and S.S.N (optional trailing
        # dot) caught and redacted everywhere.
        for dob_txt in (
            "D.O.B.: 05/04/1981",
            "D.O.B. 05/04/1981",
            "D.O.B. 1981-05-04",
            "D.O.B: 05/04/1981",
        ):
            self.assertIn("dob", pol.check_deidentification(dob_txt), dob_txt)
            self.assertNotIn("1981", pol.redact_pii(dob_txt), dob_txt)
        self.assertIn("ssn", pol.check_deidentification("S.S.N 123456789"))
        self.assertIn("ssn", pol.check_deidentification("SS# 123456789"))

        c_dob = get_synthetic_case("PATIENT_SYNTH_006")
        c_dob["work_status"]["restrictions"] = ["Badge D.O.B.: 05/04/1981"]
        self.assertNotIn(
            "05/04/1981",
            pol.filter_case(
                c_dob,
                "employer",
            )["work_status"]["restrictions"][0],
        )
        self.assertNotIn(
            "05/04/1981",
            render_seat_digest(c_dob, "employer", fmt="markdown"),
        )

        # 2. MIN-Z2-07: CS-01 reverse "been" / "no longer denies"
        # double-negation & segregated team CS-05 skip.
        for s in (
            "Chest pain has not been ruled out.",
            "Chest pain has not been excluded.",
            "Chest pain hasn't been ruled out.",
            "Chest pain hasn't been excluded.",
            "No longer denies chest pain.",
        ):
            res = an.analyze(
                {
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": "Denies chest pain.",
                            "summary": s,
                        },
                    ],
                }
            )
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH" for f in res
                ),
                s,
            )

        c_tm = get_synthetic_case("PATIENT_SYNTH_006")
        c_tm["team"].append({
            "role": "nurse",
            "name": "Seg Coord",
            "phone": "555-0199",
            "clinic": "42 CFR Part 2 methadone",
            "segregated_non_claim": True,
        })
        self.assertEqual(
            [f for f in an.analyze(c_tm) if f.shape_id == "CS-05"],
            [],
        )

        # 3. MIN-Z2-08: top-level key-type collision and nested tuple key-type
        # collision in check_write().
        self.assertEqual(
            pol.check_write("employer", {1: "a"}, {True: "a"}),
            ["1", "True"],
        )
        self.assertEqual(
            pol.check_write("employer", {0: "a"}, {False: "a"}),
            ["0", "False"],
        )
        self.assertEqual(
            pol.check_write("employer", {1: "a"}, {1.0: "a"}),
            ["1", "1.0"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {(1,): "a"}},
                {"x": {(True,): "a"}},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {(0,): "a"}},
                {"x": {(False,): "a"}},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {(1,): "a"}},
                {"x": {(1.0,): "a"}},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {(1, (2,)): "a"}},
                {"x": {(1, (True,)): "a"}},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {(1,): "a"}},
                {"x": {(1,): "a"}},
            ),
            [],
        )

    def test_49_sliding_window_audit8_vectors_benign_zero_fp(self) -> None:
        """Verify sliding fragment window all audit8 vectors and benign corpus
        zero fp.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. All 4 CRIT-Z2-13 vector classes tested IN STRICT ISOLATION across
        # employer, doctor, adjuster, and CS-05.
        tsv_vectors = (
            "Note\tH-IV",
            "Dx\tH-IV",
            "Code\tB-20",
            "Code\tF-11.20",
            "Code\tO9-A.1",
            "Code\tZ-21",
            "Note\tPT-SD",
            "Note\tHI'V",
            "Note\tHI - V",
            "Note\tB2 - 0",
            "Note\topi-oid",
            "Note\u00a0H-IV",
            "Code\u00a0F-11.20",
            "Active\tH-IV\tlabs",
            "Active\u00a0PT-SD\u00a0care",
        )
        chain_and_delim_vectors = (
            "Plan - HI - V labs",
            "Plan - HI - V - labs",
            "Dx - B2 - 0",
            "Code - O9 - A.1",
            "Note - PT - SD",
            "HI - V - positive",
            "Dx : HI - V",
            "Code : O9 - A.1",
            "Patient - H I V", "Active / HI - V / labs",
            "Active code B.20.", "Active code Z.21.", "Active code F.11.20.",
            "Active code F1.1.20.",
            "Active code O.9A.1.",
            "Active code O9.A.1.",
            "Active code B2.0.",
            "Dx:HI:V",
            "Note:PT:SD",
            "Dx:opi:oid",
            "Dx/H-IV",
            "Lab/B-20",
            "Code/O9-A.1",
            "Code/F-11.20",
            "dx=H-IV",
            "code=B-20",
            "note|H-IV",
            "note_H-IV_labs",
            "Active code F-11.2-0.",
        )
        for txt in tsv_vectors + chain_and_delim_vectors:
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [txt]
            c[
                "clinical_notes"
            ] = [{"id": "N99", "date": "2026-12-08", "text": txt}]
            emp = pol.filter_case(c, "employer")
            self.assertEqual(
                emp["work_status"]["restrictions"],
                [],
                ("emp", txt),
            )
            self.assertGreaterEqual(
                emp["work_status"]["clinical_bleed_stripped_count"],
                1,
                ("emp_cnt", txt),
            )
            self.assertEqual(
                pol.filter_case(c, "doctor")["clinical_notes"],
                [],
                ("doc", txt),
            )
            self.assertEqual(
                pol.filter_case(c, "adjuster")["work_status"]["restrictions"],
                [],
                ("adj", txt),
            )
            self.assertEqual(
                pol.filter_case(
                    c,
                    "nurse",
                )["clinical_notes"][0].get("segregation_tag"),
                "UNSEGREGATED_NON_CLAIM_DETECTED",
                ("nurse", txt),
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c)),
                ("cs05", txt),
            )

        for emp_txt in (
            "Note - M - RI",
            "M - RI - ordered",
            "Scan : M - RI",
            "Active code M.51.26.",
            "Scan/M-RI",
            "Scan=M-RI",
            "Scan\tM-RI",
        ):
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [emp_txt]
            emp = pol.filter_case(c, "employer")
            self.assertEqual(emp["work_status"]["restrictions"], [], emp_txt)
            self.assertGreaterEqual(
                emp["work_status"]["clinical_bleed_stripped_count"],
                1,
                emp_txt,
            )

        # 2. Benign orthopedic & workers'-comp corpus must have ZERO false
        # positives on contains_clinical_bleed / contains_unrelated_history.
        benign_corpus = (
            "No lifting over 10 lbs; light duty through 2026-12-30.",
            "Prep station at light packing bench; 4-hour shift.",
            "Progressing well in outpatient shoulder rehab and knee rehab.",
            (
                "Dr. A. Patel, MD and M. Rivera, RN reviewed Room B2.05 at "
                "10:00 AM."
            ),
            (
                "M.D. D. Smith signed Form A-12, Section 4.20, version v2.0 "
                "(12.5 lbs limit)."
            ),
            "Room B 20, Bay B 20, Unit F 32, Floor M 51, Gate F 12.",
            (
                "Sit-stand workstation; push-pull max 15 lbs; no overhead "
                "reaching."
            ),
            (
                "Follow-up re-check in 2 weeks; continue home exercise and "
                "ice pack."
            ),
            (
                "Part-time return-to-work; non-weight-bearing brace; "
                "anti-inflammatory cream."
            ),
            (
                "WC-SYNTH-2026-009, AUTH-003A, RR-001, Worker SYNTH-001, "
                "555-0102."
            ),
            (
                "Mon / Wed / Fri physical therapy; L4-L5 and C5-C6 ergonomic "
                "stretching."
            ),
            "Opaque tokens n10 and c01 verified on case PATIENT_SYNTH_006.",
        )
        for benign in benign_corpus:
            self.assertFalse(
                pol.contains_unrelated_history(benign),
                ("FP_unrel", benign),
            )
            self.assertFalse(
                pol.contains_clinical_bleed(benign),
                ("FP_bleed", benign),
            )

    def test_50_deid_ssn_hash_double_neg_seg_ws_set_keys(self) -> None:
        """Verify deid ssn no hash double neg yet resolved seg ws and set
        frozenset keys.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. MOD-Z2-15: Social Security No. / No.: / #: / SS # / M.R.N. /
        # N.P.I. caught & redacted everywhere.
        for txt in (
            "Social Security No. 123456789",
            "Social Security No.: 123456789",
            "Social Security #: 123456789",
            "SS # 123456789",
        ):
            self.assertIn("ssn", pol.check_deidentification(txt), txt)
            self.assertNotIn("123456789", pol.redact_pii(txt), txt)
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [f"Badge {txt}"]
            self.assertNotIn(
                "123456789",
                pol.filter_case(
                    c,
                    "employer",
                )["work_status"]["restrictions"][0],
                txt,
            )
            self.assertNotIn(
                "123456789",
                render_seat_digest(c, "employer", fmt="markdown"),
                txt,
            )
        self.assertIn("mrn", pol.check_deidentification("M.R.N.: 9948210"))
        self.assertIn("npi", pol.check_deidentification("N.P.I. 1234567890"))

        # 2. MIN-Z2-09: CS-01 "not resolved" / "not yet ruled out" / "cannot
        # yet rule out" & segregated work_status CS-05 skip.
        for s in (
            "Chest pain is not resolved.",
            "Chest pain has not resolved.",
            "Chest pain has not been resolved.",
            "Chest pain is not yet ruled out.",
            "Chest pain has not yet been ruled out.",
            "Cannot yet rule out chest pain.",
            "Has not yet ruled out chest pain.",
            "Chest pain is not yet excluded.",
        ):
            res = an.analyze(
                {
                    "clinical_notes": [
                        {
                            "date": "2026-12-01",
                            "text": "Denies chest pain.",
                            "summary": s,
                        },
                    ],
                }
            )
            self.assertTrue(
                any(
                    f.shape_id == "CS-01" and f.severity == "HIGH" for f in res
                ),
                s,
            )

        c_ws = get_synthetic_case("PATIENT_SYNTH_006")
        c_ws["work_status"]["segregated_non_claim"] = True
        c_ws["work_status"]["duty_level"] = "Modified duty (42 CFR Part 2)"
        self.assertFalse(
            any(
                f.shape_id == "CS-05" and f.anchor == "work_status"
                for f in an.analyze(c_ws)
            )
        )

        # 3. MIN-Z2-10: set / frozenset values and frozenset dict keys in
        # check_write().
        self.assertEqual(
            pol.check_write("employer", {"x": {1}}, {"x": {True}}),
            ["x"],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": frozenset({1})},
                {"x": frozenset({True})},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": {1}}, {"x": {1.0}}),
            ["x"],
        )
        self.assertTrue(
            len(
                pol.check_write(
                    "employer",
                    {frozenset({1}): "a"},
                    {frozenset({True}): "a"},
                )
            ) >= 1
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {frozenset({1}): "a"}},
                {"x": {frozenset({True}): "a"}},
            ),
            ["x"],
        )
        self.assertEqual(
            pol.check_write("employer", {"x": {1, "ok"}}, {"x": {1, "ok"}}),
            [],
        )
        self.assertEqual(
            pol.check_write(
                "employer",
                {"x": {frozenset({1}): "a"}},
                {"x": {frozenset({1}): "a"}},
            ),
            [],
        )

    def test_51_audit9_inplace_multiword_part2_deid_cs01_cs05(self) -> None:
        """Verify audit9 inplace multiword part2 long words initialisms set
        frozenset deid and cs01 cs05.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. CRIT-Z2-14: multi-word obfuscations, Part-2 hyphen, 8+ char split
        # words, dotted/bracketed initialisms, spaced-dot ICD-10, repeated
        # dashes.
        unrel_vectors = (
            "men-tal health",
            "mental hea-lth",
            "behav-ioral health",
            "sub-stance abuse",
            "substance ab-use",
            "alco-hol abuse",
            "substance re-hab",
            "unre-lated prior",
            "pr-ep clinic", "m-at clinic", "a-rt clinic",
            "Part-2 program", "Part-2 clinic", "Part-2 record",
            "d-e-p-r-e-s-s-i-o-n", "a-d-d-i-c-t-i-o-n", "d-i-a-l-y-s-i-s",
            "p-r-e-n-a-t-a-l", "c-o-u-n-s-e-l-i-n-g", "o-b-s-t-e-t-r-i-c",
            "H. I. V.", "P. T. S. D.", "A. I. D. S.", "B. 20", "Z. 21",
            "F. 11.20", "O. 9A.1", "f11. 20", "o9a. 1",
            "H, I, V", "H; I; V", "H (I) V", "H [I] V", 'H "I" V',
            "H-------IV", "H - - - - IV",
        )
        for txt in unrel_vectors:
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [txt]
            c[
                "clinical_notes"
            ] = [{"id": "N99", "date": "2026-12-08", "text": txt}]
            self.assertEqual(
                pol.filter_case(c, "employer")["work_status"]["restrictions"],
                [],
                ("emp", txt),
            )
            self.assertEqual(
                pol.filter_case(c, "doctor")["clinical_notes"],
                [],
                ("doc", txt),
            )
            self.assertEqual(
                pol.filter_case(c, "adjuster")["work_status"]["restrictions"],
                [],
                ("adj", txt),
            )
            self.assertEqual(
                pol.filter_case(c, "worker")["work_status"]["restrictions"],
                [],
                ("wrk", txt),
            )
            self.assertEqual(
                pol.filter_case(
                    c,
                    "nurse",
                )["clinical_notes"][0].get("segregation_tag"),
                "UNSEGREGATED_NON_CLAIM_DETECTED",
                ("nrs", txt),
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c)),
                ("cs05", txt),
            )

        emp_vectors = (
            "M. R. I.",
            "M. 51.26",
            "m51. 26",
            "f-r-a-c-t-u-r-e",
            "s-t-e-n-o-s-i-s",
            "p-a-t-h-o-l-o-g-y",
            "n-e-u-r-o-p-a-t-h-y",
            "t-e-n-d-o-n-i-t-i-s",
            "b-u-r-s-i-t-i-s",
            "lum-bar disc",
            "cerv-ical disc",
            "C-T scan",
            "M (R) I",
            "M, R, I",
            "M-------RI",
        )
        for emp_txt in emp_vectors:
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [emp_txt]
            self.assertEqual(
                pol.filter_case(c, "employer")["work_status"]["restrictions"],
                [],
                emp_txt,
            )
            self.assertTrue(
                any(f.shape_id == "CS-05" for f in an.analyze(c)),
                ("cs05", emp_txt),
            )

        # 2. CRIT-Z2-15: set and frozenset containers walked & swept across
        # doctor, adjuster, nurse, CS-05, and CS-01.
        c_set = get_synthetic_case("PATIENT_SYNTH_006")
        c_set["clinical_notes"][0]["tags"] = {"HIV", "42 CFR Part 2"}
        c_set["appointments"][0]["tags"] = frozenset({"methadone", "F11.20"})
        c_set[
            "ime_report"
        ] = {"date": "2026-12-08", "summary": "Normal.", "flags": {
            "PTSD",
            "suboxone",
            "routine",
        }}
        self.assertEqual(
            pol.filter_case(c_set, "doctor")["clinical_notes"],
            [],
        )
        self.assertEqual(pol.filter_case(c_set, "doctor")["appointments"], [])
        self.assertEqual(
            pol.filter_case(c_set, "adjuster")["appointments"],
            [],
        )
        self.assertEqual(
            pol.filter_case(c_set, "adjuster")["ime_report"]["flags"],
            {"routine"},
        )
        self.assertEqual(
            pol.filter_case(
                c_set,
                "nurse",
            )["clinical_notes"][0].get("segregation_tag"),
            "UNSEGREGATED_NON_CLAIM_DETECTED",
        )
        self.assertGreaterEqual(
            len([f for f in an.analyze(c_set) if f.shape_id == "CS-05"]),
            3,
        )

        # 3. MOD-Z2-16: multi-char label connectors (#: / No. / Medical Record
        # Number/No./#) and YYYY-Mon-DD DOB.
        for txt, secret in (
            ("SSN #: 123456789", "123456789"),
            ("SSN#: 123456789", "123456789"),
            ("S.S.N. #: 123456789", "123456789"),
            ("SSN No. 123456789", "123456789"),
            ("SS No. 123456789", "123456789"),
            ("NPI #: 1234567890", "1234567890"),
            ("NPI No. 1234567890", "1234567890"),
            ("N.P.I. #: 1234567890", "1234567890"),
            ("MRN #: 123456", "123456"),
            ("MRN No. 123456", "123456"),
            ("M.R.N. #: 123456", "123456"),
            ("Medical Record Number: 123456", "123456"),
            ("Medical Record No. 123456", "123456"),
            ("Medical Record #: 123456", "123456"),
            ("DOB: 1981-May-04", "1981-May-04"),
        ):
            self.assertNotEqual(pol.check_deidentification(txt), [], txt)
            self.assertNotIn(secret, pol.redact_pii(txt), txt)
            c = get_synthetic_case("PATIENT_SYNTH_006")
            c["work_status"]["restrictions"] = [f"Badge {txt}"]
            self.assertNotIn(
                secret,
                pol.filter_case(
                    c,
                    "employer",
                )["work_status"]["restrictions"][0],
                txt,
            )
            self.assertNotIn(
                secret,
                render_seat_digest(c, "employer", fmt="markdown"),
                txt,
            )

        # 4. MIN-Z2-11: CS-01 source-note "yet" double-negation guard & CS-05
        # last_sent_to_employer clinical bleed.
        for src in (
            "Cannot yet rule out chest pain.",
            "Does not yet rule out chest pain.",
            "Did not yet rule out chest pain.",
            "Not yet negative for chest pain.",
        ):
            self.assertEqual(
                an.analyze(
                    {
                        "clinical_notes": [
                            {
                                "date": "2026-12-01",
                                "text": src,
                                "summary": (
                                    "Possible chest pain under evaluation."
                                ),
                            },
                        ],
                    }
                ),
                [],
                src,
            )

        c2 = get_synthetic_case("PATIENT_SYNTH_002")
        c2["work_status"]["restrictions"] = ["No lifting over 10 lbs"]
        c2["work_status"]["prior_restrictions"] = ["No lifting over 10 lbs"]
        c2[
            "work_status"
        ]["last_sent_to_employer"]["restrictions"] = [
            "No lifting due to lumbar herniation M51.26 MRI"
        ]
        self.assertTrue(
            any(
                f.shape_id == "CS-05" and "last_sent_to_employer" in f.anchor
                for f in an.analyze(c2)
            )
        )

    def test_52_audit10_tuple_keys_allowlist_deid_cli_ipv6_min12(self) -> None:
        """Verify audit10 tuple keys readonly allowlist rule norm deid seg
        ws cli
        ipv6 and min12.
        """
        pol = SeatWallPolicy()
        an = ClinicalSlopAnalyzer()

        # 1. CRIT-Z2-16: tuple/frozenset dict keys swept across seats & caught
        # by CS-05; TypeError-free sorting;
        # top-level non-str keys and set/frozenset values with raw obfuscation
        # caught by CS-05.
        c = get_synthetic_case("PATIENT_SYNTH_006")
        c[
            "ime_report"
        ] = {"date": "2026-12-08", "summary": "Normal.", (
            "HIV",
            "42 CFR Part 2",
        ): "present"}
        c["diagnosis"][frozenset({"methadone", "F11.20"})] = "history"
        c["wage_benefits"][("PTSD", "suboxone")] = "note"
        doc_out = pol.filter_case(c, "doctor")
        adj_out = pol.filter_case(c, "adjuster")
        self.assertNotIn(("HIV", "42 CFR Part 2"), doc_out["ime_report"])
        self.assertNotIn(
            frozenset({"methadone", "F11.20"}),
            doc_out["diagnosis"],
        )
        self.assertNotIn(("PTSD", "suboxone"), adj_out["wage_benefits"])
        cs05_anchors = {
            f.anchor for f in an.analyze(c) if f.shape_id == "CS-05"
        }
        self.assertTrue(
            any("ime_report" in a for a in cs05_anchors),
            cs05_anchors,
        )
        self.assertIn("diagnosis", cs05_anchors)
        self.assertIn("wage_benefits", cs05_anchors)

        c_top = get_synthetic_case("PATIENT_SYNTH_006")
        c_top[("HIV", "42 CFR Part 2")] = "note"
        c_top[
            "custom_flags"
        ] = {"H\tIV", "H\u200bIV", "42\u00a0CFR\u00a0Part\u00a02"}
        c_top["custom_fs"] = frozenset({"B\u00a020"})
        cs05_top = [f for f in an.analyze(c_top) if f.shape_id == "CS-05"]
        self.assertGreaterEqual(len(cs05_top), 3)
        self.assertTrue(any("custom_flags" == f.anchor for f in cs05_top))
        self.assertTrue(any("custom_fs" == f.anchor for f in cs05_top))

        c_list = get_synthetic_case("PATIENT_SYNTH_006")
        c_list["clinical_notes"][0][("HIV", "42 CFR Part 2")] = "note"
        c_list["clinical_notes"][0]["tags"] = {"a", "b"}
        doc_list = pol.filter_case(c_list, "doctor")
        self.assertGreaterEqual(doc_list["segregated_notes_excluded_count"], 1)
        self.assertTrue(
            all(
                (
                    "HIV",
                    "42 CFR Part 2",
                ) not in n for n in doc_list["clinical_notes"]
            )
        )
        nurse_list = pol.filter_case(c_list, "nurse")
        self.assertEqual(
            nurse_list["clinical_notes"][0]["segregation_tag"],
            "UNSEGREGATED_NON_CLAIM_DETECTED",
        )
        self.assertTrue(any(f.shape_id == "CS-05" for f in an.analyze(c_list)))

        # 2. CRIT-Z2-17: explicit empty write_allowlist={} enforces read-only
        # lockdown; normalized PolicyRule axes.
        p_ro = SeatWallPolicy(write_allowlist={})
        self.assertEqual(
            p_ro.check_write(
                "employer",
                {"accommodation_response": "old"},
                {"accommodation_response": "new"},
            ),
            ["accommodation_response"],
        )
        self.assertEqual(
            p_ro.check_write(
                "doctor",
                {"clinical_orders": "old"},
                {"clinical_orders": "new"},
            ),
            ["clinical_orders"],
        )
        with self.assertRaises(ValueError):
            SeatWallPolicy(write_allowlist="bad")  # type: ignore[arg-type]

        r_req = PolicyRule(
            idx=0,
            rule_id="H-EMP-ONLY",
            lane="HARD",
            statute_or_family="TEST",
            title="Employer only",
            required_axes={
                "Seat ": frozenset({"Employer"}),
                "Data_Class": frozenset({"Diagnosis"}),
            },
            excluded_axes={}, base_priority=100,
        )
        r_exc = PolicyRule(
            idx=1,
            rule_id="H-NOT-NURSE",
            lane="HARD",
            statute_or_family="TEST",
            title="Not nurse",
            required_axes={"data_class": frozenset({"unrelated_history"})},
            excluded_axes={"Seat": frozenset({"Nurse"})}, base_priority=100,
        )
        p_norm = SeatWallPolicy(rules=[r_req, r_exc])
        self.assertEqual(
            p_norm.query_rules(
                {"seat": "nurse", "data_class": "unrelated_history"}
            ).hard_ids,
            (),
        )
        self.assertEqual(
            p_norm.query_rules(
                {"seat": "employer", "data_class": "diagnosis"}
            ).hard_ids,
            ("H-EMP-ONLY",),
        )
        self.assertEqual(
            p_norm.query_rules(
                {"seat": "doctor", "data_class": "unrelated_history"}
            ).hard_ids,
            ("H-NOT-NURSE",),
        )

        # 3. MOD-Z2-17: clinical restrictions & prose never clobbered by
        # address/mrn redaction; true PII still caught.
        for safe_txt in (
            "No lifting over 10 lbs per Dr. Patel.",
            "Limit standing to 2 hours per Dr. Smith.",
            "Follow up in 3 weeks with Dr. Chen.",
            "5 visits approved per Dr. Jones.",
            "No climbing above 3 ft per Dr. Lee.",
            "May lift 15 lbs each way on bench.",
            "Cleared level 2 Dr. J Patel.",
            "Cleared grade 2 Dr. O'Connor.",
            "Medical record: reviewed by nurse.",
            "MRN pending assignment.",
        ):
            self.assertEqual(
                pol.check_deidentification(safe_txt),
                [],
                safe_txt,
            )
            self.assertEqual(pol.redact_pii(safe_txt), safe_txt, safe_txt)

        for pii_txt, cls in (
            ("123 Main St", "address"),
            ("450 N. Oak Dr.", "address"),
            ("450 N. Oak Dr., Boise, ID", "address"),
            ("450 N. Oak Dr. Suite 200", "address"),
            ("450 N. Oak Dr. NW", "address"),
            ("1428 Elm Terrace", "address"),
            ("742 Evergreen Way", "address"),
            ("PO Box 412", "address"),
            ("MRN: 123456", "mrn"),
            ("MRN: AB-1234", "mrn"),
            ("Medical Record Number: 123456", "mrn"),
        ):
            self.assertIn(cls, pol.check_deidentification(pii_txt), pii_txt)

        c_restr = get_synthetic_case("PATIENT_SYNTH_006")
        c_restr[
            "work_status"
        ]["restrictions"] = ["No lifting over 10 lbs per Dr. Patel."]
        emp_restr = pol.filter_case(c_restr, "employer")
        self.assertEqual(
            emp_restr["work_status"]["clinical_bleed_stripped_count"],
            0,
        )
        self.assertEqual(
            emp_restr["work_status"]["restrictions"],
            ["No lifting over 10 lbs per Dr. Patel."],
        )
        for seat in CANONICAL_SEATS:
            md = render_seat_digest(c_restr, seat, fmt="markdown")
            self.assertNotIn("[REDACTED-ADDRESS]", md, seat)
            self.assertIn("10 lbs per Dr. Patel.", md, seat)

        # 4. MOD-Z2-18: work_status.segregated_non_claim=True suppresses
        # work_status on all non-nurse seats,
        # and cli.py analyze --seat employer redacts raw case_id PII/clinical
        # bleed.
        c_seg_ws = get_synthetic_case("PATIENT_SYNTH_002")
        c_seg_ws["work_status"]["segregated_non_claim"] = True
        for seat in ("doctor", "adjuster", "employer", "worker"):
            self.assertNotIn(
                "work_status",
                pol.filter_case(c_seg_ws, seat),
                seat,
            )

        with tempfile.TemporaryDirectory(prefix="mdc-cli-a10-") as td:
            bad = get_synthetic_case("PATIENT_SYNTH_006")
            bad["case_id"] = "CASE-HIV-M51.26-SSN-123-45-6789"
            in_path = Path(td) / "bad.json"
            in_path.write_text(json.dumps(bad), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(
                    ["analyze", "--seat", "employer", "--input", str(in_path)]
                )
            self.assertEqual(rc, 0)
            cli_out = buf.getvalue()
            parsed = json.loads(cli_out)
            self.assertEqual(parsed["case_id"], "CASE-REDACTED")
            for leak in ("HIV", "M51.26", "123-45-6789"):
                self.assertNotIn(leak, cli_out)

        # 5. MOD-Z2-19: ClinicalInspectorServer IPv6 loopback "::1" bind & live
        # /health request.
        ipv6_ok = socket.has_ipv6
        if ipv6_ok:
            try:
                srv6 = ClinicalInspectorServer(("::1", 0))
            except OSError:
                ipv6_ok = False
            if ipv6_ok:
                t6 = threading.Thread(target=srv6.serve_forever, daemon=True)
                t6.start()
                try:
                    p6 = srv6.server_address[1]
                    with socket.create_connection(
                        ("::1", p6),
                        timeout=5,
                    ) as s6:
                        req6 = (
                            f"GET /health HTTP/1.1\r\n"
                            f"Host: [::1]:{p6}\r\n"
                            f"Origin: http://[::1]:{p6}\r\n"
                            f"Connection: close\r\n\r\n"
                        )
                        s6.sendall(req6.encode("ascii"))
                        chunks6: list[bytes] = []
                        while True:
                            part6 = s6.recv(4096)
                            if not part6:
                                break
                            chunks6.append(part6)
                        raw6 = b"".join(chunks6).decode("utf-8")
                        self.assertTrue(
                            raw6.startswith(
                                "HTTP/1.0 200"
                            ) or raw6.startswith("HTTP/1.1 200"),
                            raw6[:120],
                        )
                        self.assertIn('"status":"ok"', raw6)
                finally:
                    srv6.shutdown()
                    srv6.server_close()

        # 6. MIN-Z2-12: CS-02 0->0 lbs no false jump; CS-01 word-boundary
        # symptom check; decay_gamma/mtf_weight validation.
        c_zero = get_synthetic_case("PATIENT_SYNTH_006")
        c_zero["work_status"]["restrictions"] = ["No lifting (0 lbs max)"]
        c_zero[
            "work_status"
        ]["prior_restrictions"] = ["No lifting (0 lbs max)"]
        self.assertEqual(
            [f for f in an.analyze(c_zero) if f.shape_id == "CS-02"],
            [],
        )

        for benign_sum in (
            "Unfractured right wrist.",
            "Nonfractured right wrist.",
        ):
            self.assertEqual(
                an.analyze(
                    {
                        "clinical_notes": [
                            {
                                "date": "2026-12-01",
                                "text": "No fracture on x-ray.",
                                "summary": benign_sum,
                            },
                        ],
                    }
                ),
                [],
                benign_sum,
            )
        self.assertTrue(
            any(
                f.shape_id == "CS-01" and f.severity == "HIGH"
                for f in an.analyze(
                    {
                        "clinical_notes": [
                            {
                                "date": "2026-12-01",
                                "text": "No fracture on x-ray.",
                                "summary": "Right wrist fracture noted.",
                            },
                        ],
                    }
                )
            )
        )

        for bad_kw in (
            {"decay_gamma": True},
            {"decay_gamma": False},
            {"decay_gamma": float("nan")},
            {"decay_gamma": float("inf")},
            {"decay_gamma": 0.0},
            {"decay_gamma": 1.5},
            {"mtf_weight": True},
            {"mtf_weight": False},
            {"mtf_weight": float("nan")},
            {"mtf_weight": float("inf")},
            {"mtf_weight": -0.01},
        ):
            with self.assertRaises(ValueError, msg=str(bad_kw)):
                SeatWallPolicy(**bad_kw)

    def test_53_audit11_custom_hard_dr_lookahead_rule_alias(self) -> None:
        """Verify audit11 custom hard rules dr lookahead backtracking and rule
        alias validation.
        """
        c = get_synthetic_case("PATIENT_SYNTH_006")

        # 1. CRIT-Z2-18: custom HARD rules omitting "diagnosis" never crash
        # employer projection/digest;
        # seat-wide HARD locks and excluded_axes allowlists enforce accurately
        # across all seats.
        r_ws = PolicyRule(
            idx=0,
            rule_id="H-EMP-WS",
            lane="HARD",
            statute_or_family="TEST",
            title="Block employer work_status",
            required_axes={
                "seat": frozenset({"employer"}),
                "data_class": frozenset({"work_status"}),
            },
            excluded_axes={}, base_priority=100,
        )
        p_ws = SeatWallPolicy(rules=[r_ws])
        out_ws = p_ws.filter_case(c, "employer")
        self.assertNotIn("work_status", out_ws)
        self.assertIn("accommodation", out_ws)
        self.assertIn("contacts", out_ws)
        self.assertIn(
            "Clinical Digest",
            render_seat_digest(c, "employer", fmt="markdown", policy=p_ws),
        )

        r_lock = PolicyRule(
            idx=0,
            rule_id="H-LOCK-EMP",
            lane="HARD",
            statute_or_family="TEST",
            title="Lock employer",
            required_axes={
                "seat": frozenset({"employer"})
            }, excluded_axes={}, base_priority=100,
        )
        out_lock = SeatWallPolicy(rules=[r_lock]).filter_case(c, "employer")
        self.assertEqual(out_lock["policy_rules_enforced"], ["H-LOCK-EMP"])
        self.assertNotIn("work_status", out_lock)
        self.assertNotIn("accommodation", out_lock)
        self.assertNotIn("contacts", out_lock)

        r_doc_exc = PolicyRule(
            idx=0,
            rule_id="H-DOC-ONLY-WS",
            lane="HARD",
            statute_or_family="TEST",
            title="Allow only work_status",
            required_axes={"seat": frozenset({"doctor"})},
            excluded_axes={
                "data_class": frozenset({"work_status"})
            }, base_priority=100,
        )
        out_doc = SeatWallPolicy(rules=[r_doc_exc]).filter_case(c, "doctor")
        self.assertIn("work_status", out_doc)
        for blocked in (
            "diagnosis",
            "clinical_notes",
            "ime_report",
            "authorizations",
            "accommodation",
            "appointments",
            "team",
        ):
            self.assertNotIn(blocked, out_doc, blocked)

        r_emp_contacts = PolicyRule(
            idx=0,
            rule_id="H-EMP-ONLY-CONTACTS",
            lane="HARD",
            statute_or_family="TEST",
            title="Allow contacts only",
            required_axes={"seat": frozenset({"employer"})},
            excluded_axes={
                "data_class": frozenset({"contacts"})
            }, base_priority=100,
        )
        out_ec = SeatWallPolicy(
            rules=[r_emp_contacts]
        ).filter_case(c, "employer")
        self.assertIn("contacts", out_ec)
        self.assertNotIn("work_status", out_ec)
        self.assertNotIn("accommodation", out_ec)

        # 2. MOD-Z2-20: Dr. <Name> lookahead immune to optional-dot
        # backtracking while real addresses still match.
        pol = SeatWallPolicy()
        for safe_dr in (
            "Phase 2 light duty Dr. Patel.",
            "Phase 2 light duty Dr Patel.",
            "Modified 2 seated tasks Dr. Patel.",
            "Level 2 clearance Dr. Lee.",
            "Work hardening 2 full shifts Dr. Patel.",
            "Grade 2 sprain Dr. Patel.",
            "Stage 2 rehab Dr. Chen.",
            "Follow up clinic 4 West Dr. Patel.",
            "3 epidural injections Dr. Smith.",
            "Phase 2 light duty Dr. A. Patel.",
        ):
            self.assertEqual(pol.check_deidentification(safe_dr), [], safe_dr)
            self.assertEqual(pol.redact_pii(safe_dr), safe_dr, safe_dr)

        for real_addr in (
            "123 Main St",
            "456 Oak Dr",
            "456 Oak Dr.",
            "450 N. Oak Dr.",
            "450 N. Oak Dr., Boise, ID",
            "450 N. Oak Dr. Suite 200",
            "450 N. Oak Dr. NW",
            "1428 Elm Terrace",
            "742 Evergreen Way",
            "PO Box 789",
        ):
            self.assertIn(
                "address",
                pol.check_deidentification(real_addr),
                real_addr,
            )

        c_dr = get_synthetic_case("PATIENT_SYNTH_006")
        c_dr["work_status"]["restrictions"] = [
            "Phase 2 light duty Dr. Patel.",
            "Modified 2 seated tasks Dr. Patel.",
            "Level 2 clearance Dr. Lee.",
            "Work hardening 2 full shifts Dr. Patel.",
        ]
        emp_dr = pol.filter_case(c_dr, "employer")
        self.assertEqual(
            emp_dr["work_status"]["clinical_bleed_stripped_count"],
            0,
        )
        self.assertEqual(
            emp_dr["work_status"]["restrictions"],
            sorted(c_dr["work_status"]["restrictions"]),
        )
        for seat in CANONICAL_SEATS:
            self.assertNotIn(
                "[REDACTED-ADDRESS]",
                render_seat_digest(c_dr, seat, fmt="markdown"),
                seat,
            )

        # 3. MIN-Z2-13: conflicting duplicate soft_aliases keys/axes and
        # non-dict rule axes fail closed with ValueError.
        r_soft = PolicyRule(
            idx=0,
            rule_id="S-1",
            lane="SOFT",
            statute_or_family="TEST",
            title="Soft",
            required_axes={
                "workflow_lane": frozenset({"rtw_tracking", "prior_auth"})
            },
            excluded_axes={}, base_priority=10,
        )
        for bad_aliases in (
            {
                "workflow_lane": {
                    "rtw": ("rtw_tracking",),
                    " RTW ": ("prior_auth",),
                },
            },
            {
                "workflow_lane": {"rtw": ("rtw_tracking",)},
                " WORKFLOW_LANE ": {"rtw": ("prior_auth",)},
            },
        ):
            with self.assertRaises(ValueError, msg=str(bad_aliases)):
                SeatWallPolicy(rules=[r_soft], soft_aliases=bad_aliases)

        for bad_rule in (
            PolicyRule(
                idx=0,
                rule_id="H-1",
                lane="HARD",
                statute_or_family="T",
                title="T",
                required_axes=None,
                excluded_axes={},
                base_priority=10,  # type: ignore[arg-type]
            ),
            PolicyRule(
                idx=0,
                rule_id="H-2",
                lane="HARD",
                statute_or_family="T",
                title="T",
                required_axes={},
                excluded_axes=None,
                base_priority=10,  # type: ignore[arg-type]
            ),
        ):
            with self.assertRaises(ValueError):
                SeatWallPolicy(rules=[bad_rule])


if __name__ == "__main__":
    unittest.main()
