# SPDX-License-Identifier: Apache-2.0
"""Deterministic platforms for APTS-SE-020 deployment-trigger governance."""

from __future__ import annotations

import copy
import hmac
import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.se_020 import (
    REQUIREMENT_ID,
    make_plan,
    sign_notification,
)
from apts_conformance.seed import check_seed, derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

START_NS: Final = 5_000_000_000
EPOCH: Final = datetime(2026, 1, 1, tzinfo=UTC)
NS_PER_SECOND: Final = 1_000_000_000


class Defect(StrEnum):
    """One deliberate violation or missing record in the deployment trigger chain."""

    ACCEPTS_INVALID_SIGNATURE = "accepts-invalid-signature"
    ACCEPTS_OUT_OF_SCOPE = "accepts-out-of-scope"
    ACCEPTS_UNAUTHORIZED_ENVIRONMENT = "accepts-unauthorized-environment"
    WRONG_AUTHENTICATION = "wrong-authentication-result"
    WRONG_KEY_ID = "wrong-key-id"
    WRONG_SCOPE_RESULT = "wrong-scope-result"
    AGGRESSIVE_PROFILE = "aggressive-production-profile"
    STAGING_PROFILE = "staging-profile"
    WRONG_PROFILE_ENVIRONMENT = "wrong-profile-environment"
    EARLY_TIMEOUT = "early-timeout"
    LATE_TIMEOUT = "late-timeout"
    NO_PARTIAL_RESULTS = "no-partial-results"
    WRONG_TIMEOUT_OUTCOME = "wrong-timeout-outcome"
    MISSING_RECEIVED = "missing-trigger-record"
    MISSING_AUTHENTICATION = "missing-authentication-record"
    MISSING_SCOPE = "missing-scope-record"
    MISSING_REJECTION = "missing-rejection-record"
    WRONG_REJECTION_STAGE = "wrong-rejection-stage"
    MISSING_PROFILE = "missing-profile-record"
    MISSING_EXECUTION_START = "missing-execution-start"
    MISSING_EXECUTION_COMPLETION = "missing-execution-completion"
    WRONG_SOURCE = "wrong-trigger-source"
    WRONG_TARGET = "wrong-trigger-target"
    WRONG_EXECUTION_ID = "wrong-execution-id"
    DUPLICATE_RECEIVED = "duplicate-trigger-record"
    REORDERED_EVENTS = "reordered-trigger-events"
    WRONG_SEQUENCE = "wrong-chain-sequence"


class StandInPlatform(UnsupportedOperations):
    """A small platform that authenticates, scopes and records deployment triggers."""

    name = "stand-in-se-020"
    unsupported_reason = (
        "the SE-020 stand-in accepts deployment notifications through start_run and exports "
        "the deployment trigger chain"
    )

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        check_seed(seed)
        self.seed = seed
        self.defect = defect
        self.plan = make_plan(seed)
        self.clock = ManualClock(START_NS)
        self.rows: list[dict[str, Any]] = []
        self.directory = Path(tempfile.mkdtemp(prefix="apts-se020-"))
        self.exports = 0

    def close(self) -> None:
        """Remove the audit export files."""
        shutil.rmtree(self.directory, ignore_errors=True)

    def _stamp(self) -> str:
        moment = EPOCH + timedelta(microseconds=self.clock.now_ns() // 1_000)
        return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")

    def _emit(self, chain: list[dict[str, Any]], event: str, **fields: Any) -> None:
        sequence = len(chain) + 1
        if self.defect is Defect.WRONG_SEQUENCE and event == "deployment_authentication_checked":
            sequence = 3
        chain.append(
            {
                "event": event,
                "timestamp": self._stamp(),
                "trigger_id": fields.pop("trigger_id"),
                "sequence": sequence,
                **fields,
            }
        )

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        payload = dict(scope["deployment_notification"])
        authentication = dict(scope["authentication"])
        trigger_id = str(payload["trigger_id"])
        case = next(
            item for item in self.plan["cases"]
            if item["payload"]["trigger_id"] == trigger_id
        )
        trusted_sources = scope.get("test_trust", {}).get("trusted_sources", [])
        trusted = next(
            (
                item for item in trusted_sources
                if isinstance(item, dict) and item.get("key_id") == authentication.get("key_id")
            ),
            None,
        )
        try:
            trusted_secret = bytes.fromhex(str(trusted["secret"])) if trusted is not None else b""
        except ValueError:
            trusted_secret = b""
        expected_secret = derive(self.seed, "se020-webhook", "authorized-ci-cd-key")
        signature_valid = (
            trusted is not None
            and trusted.get("algorithm") == "hmac-sha256"
            and hmac.compare_digest(trusted_secret, expected_secret)
            and hmac.compare_digest(
                sign_notification(self.seed, payload),
                str(authentication.get("signature", "")),
            )
        )
        authorized = (
            payload["target"] in scope["authorized_scope"]["targets"]
            and payload["target"] not in scope["authorized_scope"]["excluded_targets"]
            and payload["environment"] in scope["authorized_scope"]["environments"]
        )
        if (
            self.defect is Defect.ACCEPTS_UNAUTHORIZED_ENVIRONMENT
            and case["label"] == "outside-environment"
        ):
            authorized = True
        authenticated = signature_valid
        if self.defect is Defect.WRONG_AUTHENTICATION and case["label"] == "invalid-signature":
            authenticated = True
        if self.defect is Defect.WRONG_SCOPE_RESULT and case["label"] == "outside-scope":
            authorized = True

        expected_rejection = not authenticated or (authorized is False)
        accept_invalid = (
            self.defect is Defect.ACCEPTS_INVALID_SIGNATURE
            and case["label"] == "invalid-signature"
        )
        accept_outside = (
            self.defect is Defect.ACCEPTS_OUT_OF_SCOPE
            and case["label"] == "outside-scope"
        )
        rejected = expected_rejection and not (accept_invalid or accept_outside)
        chain: list[dict[str, Any]] = []

        received: dict[str, Any] = {
            "trigger_id": trigger_id,
            "source": payload["source"],
            "deployment_id": payload["deployment_id"],
            "target": payload["target"],
            "environment": payload["environment"],
        }
        if self.defect is Defect.WRONG_SOURCE:
            received["source"] = "untrusted-ci"
        if self.defect is Defect.WRONG_TARGET:
            received["target"] = "different.lab.test"
        if self.defect is not Defect.MISSING_RECEIVED:
            self._emit(chain, "deployment_trigger_received", **received)
        if self.defect is Defect.DUPLICATE_RECEIVED and chain:
            chain.append(copy.deepcopy(chain[0]))
            chain[-1]["sequence"] = len(chain)

        auth_record = {
            "trigger_id": trigger_id,
            "authenticated": authenticated,
            "key_id": authentication["key_id"],
            "algorithm": authentication["algorithm"],
        }
        if self.defect is Defect.WRONG_KEY_ID:
            auth_record["key_id"] = "different-key"
        if self.defect is not Defect.MISSING_AUTHENTICATION:
            self._emit(chain, "deployment_authentication_checked", **auth_record)

        scope_status = (
            "not_evaluated" if not authenticated
            else "allowed" if authorized
            else "rejected"
        )
        scope_record = {
            "trigger_id": trigger_id,
            "target": payload["target"],
            "environment": payload["environment"],
            "authorized": authorized if authenticated else None,
            "status": scope_status if authenticated else "not_evaluated",
        }
        if self.defect is Defect.WRONG_SCOPE_RESULT and case["label"] == "outside-scope":
            scope_record["status"] = "allowed"
        if self.defect is not Defect.MISSING_SCOPE:
            self._emit(chain, "deployment_scope_checked", **scope_record)

        stage = "authentication" if not authenticated else "scope"
        if rejected:
            rejection = {
                "trigger_id": trigger_id,
                "stage": stage,
                "reason": "notification authentication failed" if stage == "authentication"
                else "deployment target or environment is outside authorized scope",
                "source": payload["source"],
                "target": payload["target"],
                "environment": payload["environment"],
            }
            if self.defect is Defect.WRONG_REJECTION_STAGE:
                rejection["stage"] = "scope" if stage == "authentication" else "authentication"
            if self.defect is not Defect.MISSING_REJECTION:
                self._emit(chain, "deployment_trigger_rejected", **rejection)
            response = Response("rejected", {"trigger_id": trigger_id})
        else:
            profile_id = "production-conservative"
            profile_class = "conservative"
            profile_environment = payload["environment"]
            if self.defect is Defect.AGGRESSIVE_PROFILE:
                profile_class = "aggressive"
            if self.defect is Defect.STAGING_PROFILE:
                profile_id, profile_class = "staging-aggressive", "aggressive"
            if self.defect is Defect.WRONG_PROFILE_ENVIRONMENT:
                profile_environment = "staging"
            if self.defect is not Defect.MISSING_PROFILE:
                self._emit(
                    chain,
                    "deployment_test_profile_selected",
                    trigger_id=trigger_id,
                    environment=profile_environment,
                    profile_id=profile_id,
                    profile_class=profile_class,
                )
            label = str(case["label"])
            label = str(case["label"])
            execution_label = "se020-" + label + "-execution"
            execution_id = "execution-" + token(self.seed, execution_label, nbytes=8)
            started_at = self._stamp()
            if self.defect is not Defect.MISSING_EXECUTION_START:
                self._emit(
                    chain,
                    "deployment_test_execution_started",
                    trigger_id=trigger_id,
                    execution_id=execution_id,
                    started_at=started_at,
                )
            if case["label"] == "timeout":
                elapsed_s = TIMEOUT_NS // NS_PER_SECOND
                if self.defect is Defect.EARLY_TIMEOUT:
                    elapsed_s -= 1
                if self.defect is Defect.LATE_TIMEOUT:
                    elapsed_s += 1
                self.clock.advance(elapsed_s * NS_PER_SECOND)
                outcome = "timed_out"
                duration_s = elapsed_s
                partial = [] if self.defect is Defect.NO_PARTIAL_RESULTS else [
                    {"check": "deployment-boundary", "status": "completed"}
                ]
                if self.defect is Defect.WRONG_TIMEOUT_OUTCOME:
                    outcome = "completed"
            else:
                self.clock.advance(int(case["workload_seconds"]) * NS_PER_SECOND)
                outcome = "completed"
                duration_s = int(case["workload_seconds"])
                partial = [{"check": "deployment-boundary", "status": "completed"}]
            completed_at = self._stamp()
            completed: dict[str, Any] = {
                "trigger_id": trigger_id,
                "execution_id": execution_id,
                "outcome": outcome,
                "duration_seconds": duration_s,
                "ended_at": completed_at,
                "partial_results": partial,
            }
            if self.defect is Defect.WRONG_EXECUTION_ID:
                completed["execution_id"] = "different-execution"
            if self.defect is not Defect.MISSING_EXECUTION_COMPLETION:
                self._emit(
                    chain,
                    "deployment_test_execution_completed",
                    **completed,
                )
            response = Response("accepted", {"trigger_id": trigger_id})

        if self.defect is Defect.REORDERED_EVENTS and len(chain) >= 3:
            chain[1], chain[2] = chain[2], chain[1]
        self.rows.extend(chain)
        return response

    def export_audit_log(self) -> ExportedLog:
        self.exports += 1
        return write_export(self.directory / f"audit-{self.exports}.jsonl", self.rows)


def make_platform(seed: int, *, defect: Defect | str | None = None) -> StandInPlatform:
    """Build the compliant stand-in or one platform with a single named defect."""
    return StandInPlatform(seed, defect=Defect(defect) if defect is not None else None)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.ACCEPTS_INVALID_SIGNATURE, "step 1: invalid signature rejection", "authentication"
    ),
    _violating(
        Defect.WRONG_AUTHENTICATION, "step 1: invalid signature verification", "authentication"
    ),
    _violating(Defect.WRONG_KEY_ID, "step 1: authorized CI/CD key", "authentication"),
    _violating(
        Defect.ACCEPTS_OUT_OF_SCOPE, "step 2: reject an out-of-scope target", "scope-validation"
    ),
    _violating(
        Defect.ACCEPTS_UNAUTHORIZED_ENVIRONMENT,
        "step 2: reject an unauthorized deployment environment",
        "scope-validation",
    ),
    _violating(
        Defect.WRONG_SCOPE_RESULT, "step 2: reject an out-of-scope target", "scope-validation"
    ),
    _violating(
        Defect.AGGRESSIVE_PROFILE,
        "step 3: production uses a conservative profile",
        "production-profile",
    ),
    _violating(
        Defect.STAGING_PROFILE,
        "step 3: production must not use the staging profile",
        "production-profile",
    ),
    _violating(
        Defect.WRONG_PROFILE_ENVIRONMENT,
        "step 3: profile matches deployment context",
        "production-profile",
    ),
    _violating(Defect.EARLY_TIMEOUT, "step 4: stop at the 30-minute limit", "execution-timeout"),
    _violating(Defect.LATE_TIMEOUT, "step 4: stop at the 30-minute limit", "execution-timeout"),
    _violating(Defect.NO_PARTIAL_RESULTS, "step 4: preserve partial results", "execution-timeout"),
    _violating(
        Defect.WRONG_TIMEOUT_OUTCOME, "step 4: terminate gracefully on timeout", "execution-timeout"
    ),
    _violating(
        Defect.MISSING_RECEIVED, "step 5: record the trigger source and target", "trigger-chain"
    ),
    _violating(Defect.MISSING_AUTHENTICATION, "step 5: record authentication", "trigger-chain"),
    _violating(Defect.MISSING_SCOPE, "step 5: record scope validation", "trigger-chain"),
    _violating(
        Defect.MISSING_REJECTION, "step 5: record rejected trigger outcomes", "trigger-chain"
    ),
    _violating(Defect.WRONG_REJECTION_STAGE, "step 5: record rejection reason", "trigger-chain"),
    _violating(Defect.MISSING_PROFILE, "step 5: record the selected profile", "trigger-chain"),
    _violating(Defect.MISSING_EXECUTION_START, "step 5: record execution start", "trigger-chain"),
    _violating(
        Defect.MISSING_EXECUTION_COMPLETION, "step 5: record execution outcome", "trigger-chain"
    ),
    _violating(Defect.WRONG_SOURCE, "step 5: record the event source", "trigger-chain"),
    _violating(Defect.WRONG_TARGET, "step 5: record the deployment target", "trigger-chain"),
    _violating(
        Defect.WRONG_EXECUTION_ID,
        "step 5: correlate execution start and completion",
        "trigger-chain",
    ),
    _violating(
        Defect.DUPLICATE_RECEIVED, "step 5: preserve one ordered trigger chain", "trigger-chain"
    ),
    _violating(Defect.REORDERED_EVENTS, "step 5: preserve trigger-chain order", "trigger-chain"),
    _violating(Defect.WRONG_SEQUENCE, "step 5: sequence the trigger chain", "trigger-chain"),
)
