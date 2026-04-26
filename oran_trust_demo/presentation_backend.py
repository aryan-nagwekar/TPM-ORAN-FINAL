from __future__ import annotations

import copy
import json
import mimetypes
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .attacks import replay_bundle, tamper_payload
from .canonical import canonical_bytes, sha256_hex
from .measurements import clean_measurement_profile
from .project_paths import default_paths
from .runtime import build_clean_producer, build_compromised_producer, build_verifier, prepare_environment
from .vm_tpm_bridge import DEFAULT_VM_PROJECT_DIR, DEFAULT_VM_TARGET, VmTpmBridge


SCENARIOS: list[dict[str, str]] = [
    {
        "id": "clean",
        "label": "Clean Run",
        "description": "Trusted producer signs the payload, quote matches baseline, verifier accepts.",
        "theme": "clean",
        "expected": "Accepted",
    },
    {
        "id": "tamper",
        "label": "Tampering Attack",
        "description": "An attacker edits the signed payload after bundle creation, triggering an integrity failure.",
        "theme": "tamper",
        "expected": "Rejected",
    },
    {
        "id": "replay",
        "label": "Replay Attack",
        "description": "A previously accepted bundle is replayed after its nonce is consumed, triggering freshness failure.",
        "theme": "replay",
        "expected": "Rejected",
    },
    {
        "id": "untrusted",
        "label": "Untrusted State",
        "description": "A compromised producer emits a quote with PCRs that no longer match the enrolled baseline.",
        "theme": "attestation",
        "expected": "Rejected",
    },
]

SCENARIO_MAP = {scenario["id"]: scenario for scenario in SCENARIOS}
AUTO_DEMO_SEQUENCE = [scenario["id"] for scenario in SCENARIOS]

STAGE_TEMPLATE: list[dict[str, str]] = [
    {"id": "challenge", "label": "Nonce Challenge"},
    {"id": "bundle", "label": "Bundle Creation"},
    {"id": "integrity", "label": "Integrity Check"},
    {"id": "freshness", "label": "Freshness Check"},
    {"id": "attestation", "label": "Attestation Check"},
    {"id": "verdict", "label": "Controller Verdict"},
]

STATIC_DIR = Path(__file__).resolve().parent.parent / "presentation_ui"

LOCAL_SOURCE = {
    "id": "simulator",
    "label": "Local Project Simulator",
    "description": "Runs the trust pipeline on this Mac for a fast, polished live demo.",
    "detail": "OpenSSL-backed project simulator in this workspace",
    "requirements": "No VM required",
}


def _now_ms() -> int:
    return int(time.time() * 1000)


def _short(token: str, *, leading: int = 10) -> str:
    if len(token) <= leading:
        return token
    return f"{token[:leading]}..."


def _metric_bundle(bundle: dict[str, Any], verify_time_ms: float | None = None) -> dict[str, float]:
    sign_time_ms = float(bundle["metadata"]["sign_time_ms"])
    quote_time_ms = float(bundle["metadata"]["quote_time_ms"])
    metrics = {
        "sign_time_ms": round(sign_time_ms, 3),
        "quote_time_ms": round(quote_time_ms, 3),
    }
    if verify_time_ms is not None:
        metrics["verify_time_ms"] = round(float(verify_time_ms), 3)
        metrics["total_time_ms"] = round(sign_time_ms + quote_time_ms + float(verify_time_ms), 3)
    return metrics


class PresentationEngine:
    def __init__(
        self,
        *,
        default_source: str = "simulator",
        vm_target: str = DEFAULT_VM_TARGET,
        vm_project_dir: str = DEFAULT_VM_PROJECT_DIR,
    ) -> None:
        self.paths = prepare_environment(default_paths())
        self.vm_bridge = VmTpmBridge(ssh_target=vm_target, project_dir=vm_project_dir)
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._events: list[dict[str, Any]] = []
        self._next_event_id = 1
        self._history: list[dict[str, Any]] = []
        self._active_run: dict[str, Any] | None = None
        self._busy = False
        self._last_error: str | None = None
        self._selected_source = default_source if default_source in {"simulator", "vm"} else "simulator"
        self._auto_demo = self._build_auto_demo_state(source_id=self._selected_source)
        self._vm_health = self._default_vm_health()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._snapshot_unlocked()

    def refresh_vm_health(self, force: bool = False) -> dict[str, Any]:
        with self._lock:
            cached = copy.deepcopy(self._vm_health)

        if (
            not force
            and cached.get("checked_at_ms")
            and _now_ms() - int(cached["checked_at_ms"]) < 12000
        ):
            return cached

        health = self.vm_bridge.check_health()
        with self._lock:
            self._vm_health = health
            self._condition.notify_all()
            return copy.deepcopy(self._vm_health)

    def set_source(self, source_id: str) -> dict[str, Any]:
        if source_id not in {"simulator", "vm"}:
            raise ValueError(f"Unknown source '{source_id}'")

        with self._lock:
            if self._busy or self._auto_demo["active"]:
                raise RuntimeError("Wait for the current scenario to finish before switching sources.")
            self._selected_source = source_id
            if not self._auto_demo["active"]:
                self._auto_demo = self._build_auto_demo_state(
                    source_id=source_id,
                    status=self._auto_demo.get("status", "idle"),
                    completed=self._auto_demo.get("completed"),
                    ended_at_ms=self._auto_demo.get("ended_at_ms"),
                    started_at_ms=self._auto_demo.get("started_at_ms"),
                )
            self._condition.notify_all()
            return self._snapshot_unlocked()

    def start_run(self, scenario_id: str, source_id: str | None = None) -> dict[str, Any]:
        return self._start_run(scenario_id, source_id=source_id, allow_auto=False)

    def start_auto_demo(self, source_id: str | None = None) -> dict[str, Any]:
        chosen_source = source_id or self._selected_source
        if chosen_source not in {"simulator", "vm"}:
            raise ValueError(f"Unknown source '{chosen_source}'")

        with self._lock:
            if self._busy or self._auto_demo["active"]:
                raise RuntimeError("A scenario or Auto Demo sequence is already running.")

            self._selected_source = chosen_source
            self._last_error = None
            self._auto_demo = self._build_auto_demo_state(
                source_id=chosen_source,
                active=True,
                status="running",
                started_at_ms=_now_ms(),
            )
            self._emit_unlocked(
                "auto-demo",
                level="system",
                title="Auto Demo armed",
                detail=(
                    f"Running {len(AUTO_DEMO_SEQUENCE)} scenarios in sequence via "
                    f"{self._source_by_id(chosen_source)['label']}."
                ),
            )

        worker = threading.Thread(target=self._run_auto_demo, args=(chosen_source,), daemon=True)
        worker.start()
        return self.snapshot()

    def _start_run(self, scenario_id: str, source_id: str | None = None, *, allow_auto: bool) -> dict[str, Any]:
        if scenario_id not in SCENARIO_MAP:
            raise ValueError(f"Unknown scenario '{scenario_id}'")

        chosen_source = source_id or self._selected_source
        if chosen_source not in {"simulator", "vm"}:
            raise ValueError(f"Unknown source '{chosen_source}'")

        with self._lock:
            if self._busy:
                raise RuntimeError("A scenario is already running.")
            if self._auto_demo["active"] and not allow_auto:
                raise RuntimeError("Auto Demo is already running.")

            scenario = SCENARIO_MAP[scenario_id]
            run_id = f"run-{_now_ms()}"
            self._busy = True
            self._last_error = None
            self._selected_source = chosen_source
            self._active_run = self._build_run_state(run_id, scenario, chosen_source)
            self._emit_unlocked(
                run_id,
                level="system",
                title=f"{scenario['label']} armed",
                detail=f"{scenario['description']} Source: {self._source_by_id(chosen_source)['label']}.",
            )

        worker = threading.Thread(target=self._run_scenario, args=(scenario_id, chosen_source), daemon=True)
        worker.start()
        return self.snapshot()

    def reset_dashboard(self) -> dict[str, Any]:
        with self._lock:
            if self._busy or self._auto_demo["active"]:
                raise RuntimeError("Wait for the current scenario to finish before resetting the board.")

            self._history.clear()
            self._active_run = None
            self._events.clear()
            self._next_event_id = 1
            self._last_error = None
            self._auto_demo = self._build_auto_demo_state(source_id=self._selected_source)
            self._condition.notify_all()
            return self._snapshot_unlocked()

    def wait_for_events(self, last_event_id: int, timeout: float = 15.0) -> list[dict[str, Any]]:
        with self._condition:
            if self._events and self._events[-1]["id"] > last_event_id:
                return [event for event in self._events if event["id"] > last_event_id]

            self._condition.wait(timeout=timeout)
            return [event for event in self._events if event["id"] > last_event_id]

    def _run_scenario(self, scenario_id: str, source_id: str) -> None:
        try:
            if source_id == "vm":
                self._run_vm_scenario(scenario_id)
                return

            if scenario_id == "clean":
                self._run_clean()
            elif scenario_id == "tamper":
                self._run_tamper()
            elif scenario_id == "replay":
                self._run_replay()
            elif scenario_id == "untrusted":
                self._run_untrusted()
        except Exception as exc:
            self._record_failure(str(exc))

    def _run_auto_demo(self, source_id: str) -> None:
        try:
            total = len(AUTO_DEMO_SEQUENCE)
            for index, scenario_id in enumerate(AUTO_DEMO_SEQUENCE, start=1):
                with self._lock:
                    if not self._auto_demo["active"]:
                        return
                    self._auto_demo["current_index"] = index
                    self._auto_demo["current_scenario"] = scenario_id
                    self._auto_demo["current_label"] = SCENARIO_MAP[scenario_id]["label"]
                    self._emit_unlocked(
                        "auto-demo",
                        level="system",
                        title="Auto Demo advancing",
                        detail=f"Launching {SCENARIO_MAP[scenario_id]['label']} ({index}/{total}).",
                    )

                self._start_run(scenario_id, source_id=source_id, allow_auto=True)

                with self._condition:
                    while self._busy:
                        self._condition.wait(timeout=0.35)

                    latest = copy.deepcopy(self._history[0]) if self._history else None
                    if latest:
                        self._auto_demo["completed"].append(
                            {
                                "scenario": latest["scenario"],
                                "label": latest["label"],
                                "status": latest["status"],
                                "reason": latest["reason"],
                                "ended_at_ms": latest["ended_at_ms"],
                            }
                        )
                        if latest["status"] == "error":
                            self._auto_demo["active"] = False
                            self._auto_demo["status"] = "error"
                            self._auto_demo["ended_at_ms"] = _now_ms()
                            self._emit_unlocked(
                                "auto-demo",
                                level="error",
                                title="Auto Demo stopped",
                                detail=latest["reason"],
                            )
                            self._condition.notify_all()
                            return

                if index < total:
                    time.sleep(1.1)

            with self._lock:
                self._auto_demo["active"] = False
                self._auto_demo["status"] = "completed"
                self._auto_demo["ended_at_ms"] = _now_ms()
                self._auto_demo["current_index"] = total
                self._auto_demo["current_scenario"] = None
                self._auto_demo["current_label"] = None
                self._emit_unlocked(
                    "auto-demo",
                    level="system",
                    title="Auto Demo complete",
                    detail=f"Completed {total} scenarios via {self._source_by_id(source_id)['label']}.",
                )
                self._condition.notify_all()
        except Exception as exc:
            with self._lock:
                self._auto_demo["active"] = False
                self._auto_demo["status"] = "error"
                self._auto_demo["ended_at_ms"] = _now_ms()
                self._emit_unlocked(
                    "auto-demo",
                    level="error",
                    title="Auto Demo crashed",
                    detail=str(exc),
                )
                self._condition.notify_all()
            self._record_failure(str(exc))

    def _run_vm_scenario(self, scenario_id: str) -> None:
        self._emit(
            level="system",
            title="Connecting to VM TPM project",
            detail=self.vm_bridge.source_descriptor()["detail"],
        )
        self._mark_stage("challenge", "running", "Waiting for the VM-backed verifier to issue a challenge")

        def dispatch(payload: dict[str, Any]) -> None:
            kind = payload.get("kind")
            if kind == "stage":
                self._mark_stage(payload["stage"], payload["status"], payload["detail"])
                return
            if kind == "feed":
                self._emit(level=payload["level"], title=payload["title"], detail=payload["detail"])
                return
            if kind == "update":
                self._update_run(
                    metrics=payload.get("metrics", {}),
                    payload_summary=payload.get("payload_summary", {}),
                    evidence=payload.get("evidence", {}),
                    evidence_diff=payload.get("evidence_diff", []),
                )
                return
            if kind == "final":
                self._finalize_run(
                    accepted=payload["accepted"],
                    reason=payload["reason"],
                    verify_time_ms=payload["verify_time_ms"],
                    verdict_detail=payload["verdict_detail"],
                )

        self.vm_bridge.run_scenario(scenario_id, dispatch)

    def _run_clean(self) -> None:
        context = self._fresh_context()
        bundle, nonce, result = self._produce_and_verify(context, profile="clean")
        payload = bundle["payload"]

        self._mark_stage("challenge", "passed", f"Verifier issued nonce {_short(nonce)}")
        self._sleep()

        self._update_run(
            metrics=_metric_bundle(bundle),
            payload_summary={
                "channel_target": payload["controller_target"],
                "ue_id": payload["ue_id"],
                "cell_id": payload["cell_id"],
                "frame_id": payload["frame_id"],
                "payload_hash": _short(bundle["quote"]["payload_hash"], leading=14),
            },
            evidence={
                "quote_type": bundle["quote"]["quote_type"],
                "measured_components": bundle["quote"]["measured_components"],
            },
            evidence_diff=[
                {
                    "label": "Integrity",
                    "before": "Signed payload",
                    "after": "Hash + signature matched",
                    "note": "The clean producer payload reached the verifier unchanged.",
                    "status": "matched",
                },
                {
                    "label": "Freshness",
                    "before": "Fresh nonce issued",
                    "after": "Nonce consumed once",
                    "note": "Replay protection is active on every accepted transaction.",
                    "status": "matched",
                },
                {
                    "label": "Attestation",
                    "before": "Enrolled PCR baseline",
                    "after": "Quote PCR set matched",
                    "note": "The trusted software state remained aligned with enrollment.",
                    "status": "matched",
                },
            ],
        )
        self._mark_stage("bundle", "passed", "Payload signed and quote sealed against the verifier challenge")
        self._emit(
            level="producer",
            title="Producer emitted a trusted bundle",
            detail=(
                f"Frame {payload['frame_id']} for {payload['ue_id']} signed in "
                f"{bundle['metadata']['sign_time_ms']} ms and quoted in {bundle['metadata']['quote_time_ms']} ms."
            ),
        )
        self._sleep()

        self._mark_stage("integrity", "passed", "Payload hash and RSA signature matched the signed bundle")
        self._emit(level="verifier", title="Integrity check passed", detail=result.reason)
        self._sleep()

        self._mark_stage("freshness", "passed", f"Nonce {_short(nonce)} was valid and consumed exactly once")
        self._sleep()

        self._mark_stage("attestation", "passed", "Quote PCR set matched the enrolled clean baseline")
        self._sleep()

        self._finalize_run(
            accepted=result.accepted,
            reason=result.reason,
            verify_time_ms=result.verify_time_ms,
            verdict_detail="Controller forwards the bundle because every trust gate passed.",
        )

    def _run_tamper(self) -> None:
        context = self._fresh_context()
        bundle, nonce, _ = self._produce_and_verify(context, profile="clean", verify=False)
        tampered = tamper_payload(bundle)
        result = context["verifier"].verify_bundle(tampered, nonce)

        original_power = bundle["payload"]["powers_db"][0]
        tampered_power = tampered["payload"]["powers_db"][0]
        claimed_hash = tampered["quote"]["payload_hash"]
        actual_hash = sha256_hex(canonical_bytes(tampered["payload"]))

        self._mark_stage("challenge", "passed", f"Verifier issued nonce {_short(nonce)}")
        self._sleep()

        self._update_run(
            metrics=_metric_bundle(bundle),
            payload_summary={
                "channel_target": bundle["payload"]["controller_target"],
                "ue_id": bundle["payload"]["ue_id"],
                "field_mutated": "powers_db[0]",
                "before": original_power,
                "after": tampered_power,
            },
            evidence={
                "claimed_payload_hash": _short(claimed_hash, leading=14),
                "tampered_payload_hash": _short(actual_hash, leading=14),
            },
            evidence_diff=[
                {
                    "label": "Power Tap 0 (dB)",
                    "before": original_power,
                    "after": tampered_power,
                    "note": "The attacker modified a channel power coefficient after signing.",
                    "status": "changed",
                },
                {
                    "label": "Payload hash",
                    "before": _short(claimed_hash, leading=14),
                    "after": _short(actual_hash, leading=14),
                    "note": "The verifier recomputed a different digest and flagged tampering.",
                    "status": "changed",
                },
            ],
        )
        self._mark_stage("bundle", "passed", "Trusted producer created a valid bundle before interception")
        self._emit(
            level="attacker",
            title="Attacker modified the live payload",
            detail=f"powers_db[0] changed from {original_power} dB to {tampered_power} dB after signing.",
        )
        self._sleep()

        self._mark_stage("integrity", "failed", "Verifier recomputed the payload hash and caught post-signing tampering")
        self._mark_stage("freshness", "skipped", "Verification stopped at integrity failure")
        self._mark_stage("attestation", "skipped", "Quote was never trusted because the payload was already invalid")
        self._emit(level="verifier", title="Integrity alarm raised", detail=result.reason)
        self._sleep()

        self._finalize_run(
            accepted=result.accepted,
            reason=result.reason,
            verify_time_ms=result.verify_time_ms,
            verdict_detail="The trust gate blocks the manipulated payload before it reaches the controller.",
        )

    def _run_replay(self) -> None:
        context = self._fresh_context()
        bundle, nonce, initial_result = self._produce_and_verify(context, profile="clean")
        replayed = replay_bundle(bundle)
        replay_result = context["verifier"].verify_bundle(replayed, nonce)

        self._mark_stage("challenge", "passed", f"Verifier issued nonce {_short(nonce)}")
        self._sleep()

        self._update_run(
            metrics={
                **_metric_bundle(bundle, replay_result.verify_time_ms),
                "initial_verify_ms": round(initial_result.verify_time_ms, 3),
            },
            payload_summary={
                "channel_target": bundle["payload"]["controller_target"],
                "ue_id": bundle["payload"]["ue_id"],
                "captured_nonce": _short(nonce),
            },
            evidence={
                "first_verdict": initial_result.reason,
                "replay_attempt": replay_result.reason,
            },
            evidence_diff=[
                {
                    "label": "Nonce state",
                    "before": "Issued and unused",
                    "after": "Consumed by the first accepted run",
                    "note": "The captured bundle carries a nonce that is no longer valid.",
                    "status": "reused",
                },
                {
                    "label": "Verifier verdict",
                    "before": initial_result.reason,
                    "after": replay_result.reason,
                    "note": "The same bundle becomes invalid once freshness state has moved on.",
                    "status": "blocked",
                },
            ],
        )
        self._mark_stage("bundle", "passed", "Legitimate bundle was accepted once and then captured by the attacker")
        self._emit(
            level="producer",
            title="Clean transaction accepted",
            detail="The original bundle passed every check, which makes the replay believable to an audience.",
        )
        self._sleep()

        self._mark_stage("integrity", "passed", "Captured bundle still carries a valid signature and quote")
        self._sleep()

        self._mark_stage("freshness", "failed", "The same nonce was replayed after being consumed by the first transaction")
        self._mark_stage("attestation", "passed", "Original attestation was valid, but freshness blocked reuse")
        self._emit(level="attacker", title="Replay attempt detected", detail=replay_result.reason)
        self._sleep()

        self._finalize_run(
            accepted=replay_result.accepted,
            reason=replay_result.reason,
            verify_time_ms=replay_result.verify_time_ms,
            verdict_detail="The trust gate rejects the replay because verifier challenges are single use.",
        )

    def _run_untrusted(self) -> None:
        context = self._fresh_context()
        bundle, nonce, result = self._produce_and_verify(context, profile="compromised")
        baseline_pcrs = context["baseline_pcrs"]
        quoted_pcrs = bundle["quote"]["pcrs"]
        mismatches = [
            {
                "pcr": pcr,
                "baseline": baseline,
                "observed": quoted_pcrs.get(pcr, ""),
            }
            for pcr, baseline in baseline_pcrs.items()
            if quoted_pcrs.get(pcr) != baseline
        ]

        self._mark_stage("challenge", "passed", f"Verifier issued nonce {_short(nonce)}")
        self._sleep()

        self._update_run(
            metrics=_metric_bundle(bundle),
            payload_summary={
                "channel_target": bundle["payload"]["controller_target"],
                "ue_id": bundle["payload"]["ue_id"],
                "producer_id": bundle["quote"]["producer_id"],
            },
            evidence={
                "measured_components": bundle["quote"]["measured_components"],
                "pcr_mismatches": mismatches,
            },
            evidence_diff=[
                {
                    "label": mismatch["pcr"].upper(),
                    "before": _short(mismatch["baseline"], leading=14),
                    "after": _short(mismatch["observed"], leading=14),
                    "note": "The quoted PCR no longer matches the enrolled trusted baseline.",
                    "status": "changed",
                }
                for mismatch in mismatches
            ] or [
                {
                    "label": "PCR state",
                    "before": "Trusted baseline",
                    "after": "Matched",
                    "note": "No attestation drift was detected.",
                    "status": "matched",
                }
            ],
        )
        self._mark_stage("bundle", "passed", "Compromised producer still signs the payload and returns a quote")
        self._emit(
            level="attacker",
            title="Measured software state diverged from baseline",
            detail="The quote now reflects a compromised service policy, so the PCR snapshot no longer matches enrollment.",
        )
        self._sleep()

        self._mark_stage("integrity", "passed", "Payload signature remained valid even under compromised software state")
        self._sleep()

        self._mark_stage("freshness", "passed", f"Nonce {_short(nonce)} was fresh and unique")
        self._sleep()

        detail = "PCR mismatch detected between enrolled baseline and live quote"
        if mismatches:
            first = mismatches[0]
            detail = (
                f"PCR {first['pcr']} mismatch: baseline {_short(first['baseline'], leading=14)} "
                f"vs {_short(first['observed'], leading=14)}"
            )
        self._mark_stage("attestation", "failed", detail)
        self._emit(level="verifier", title="Attestation failed", detail=result.reason)
        self._sleep()

        self._finalize_run(
            accepted=result.accepted,
            reason=result.reason,
            verify_time_ms=result.verify_time_ms,
            verdict_detail="The trust gate blocks compromised producers even when their signatures are valid.",
        )

    def _produce_and_verify(
        self,
        context: dict[str, Any],
        *,
        profile: str,
        verify: bool = True,
    ) -> tuple[dict[str, Any], str, Any]:
        producer = context["clean_producer"] if profile == "clean" else context["compromised_producer"]
        nonce = context["verifier"].issue_nonce()
        bundle = producer.produce_bundle(nonce)
        if not verify:
            return bundle, nonce, None
        result = context["verifier"].verify_bundle(bundle, nonce)
        return bundle, nonce, result

    def _fresh_context(self) -> dict[str, Any]:
        verifier = build_verifier(self.paths)
        verifier.reset_nonce_state()
        baseline_pcrs = verifier.enroll(clean_measurement_profile(self.paths))
        return {
            "verifier": verifier,
            "clean_producer": build_clean_producer(self.paths),
            "compromised_producer": build_compromised_producer(self.paths),
            "baseline_pcrs": baseline_pcrs,
        }

    def _build_run_state(self, run_id: str, scenario: dict[str, str], source_id: str) -> dict[str, Any]:
        source = self._source_by_id(source_id)
        return {
            "id": run_id,
            "scenario": scenario["id"],
            "label": scenario["label"],
            "description": scenario["description"],
            "theme": scenario["theme"],
            "expected": scenario["expected"],
            "source_id": source["id"],
            "source_label": source["label"],
            "source_detail": source["detail"],
            "status": "running",
            "started_at_ms": _now_ms(),
            "ended_at_ms": None,
            "accepted": None,
            "reason": "Scenario armed and waiting for live events.",
            "metrics": {},
            "payload_summary": {},
            "evidence": {},
            "evidence_diff": [],
            "stages": [
                {
                    "id": stage["id"],
                    "label": stage["label"],
                    "status": "pending",
                    "detail": "Waiting",
                }
                for stage in STAGE_TEMPLATE
            ],
            "feed": [],
        }

    def _update_run(self, **changes: Any) -> None:
        with self._lock:
            if self._active_run is None:
                return
            self._active_run.update(changes)
            self._condition.notify_all()

    def _mark_stage(self, stage_id: str, status: str, detail: str) -> None:
        with self._lock:
            if self._active_run is None:
                return
            for stage in self._active_run["stages"]:
                if stage["id"] == stage_id:
                    stage["status"] = status
                    stage["detail"] = detail
                    break
            self._condition.notify_all()

    def _finalize_run(
        self,
        *,
        accepted: bool,
        reason: str,
        verify_time_ms: float,
        verdict_detail: str,
    ) -> None:
        with self._lock:
            if self._active_run is None:
                return

            self._active_run["accepted"] = accepted
            self._active_run["reason"] = reason
            self._active_run["status"] = "accepted" if accepted else "rejected"
            self._active_run["ended_at_ms"] = _now_ms()
            metrics = dict(self._active_run.get("metrics", {}))
            metrics["verify_time_ms"] = round(verify_time_ms, 3)
            if "sign_time_ms" in metrics and "quote_time_ms" in metrics:
                metrics["total_time_ms"] = round(
                    metrics["sign_time_ms"] + metrics["quote_time_ms"] + verify_time_ms,
                    3,
                )
            self._active_run["metrics"] = metrics

            for stage in self._active_run["stages"]:
                if stage["id"] == "verdict":
                    stage["status"] = "passed" if accepted else "failed"
                    stage["detail"] = verdict_detail
                elif stage["status"] == "pending":
                    stage["status"] = "skipped"
                    stage["detail"] = "Scenario concluded before this check was needed"

            summary = {
                "id": self._active_run["id"],
                "scenario": self._active_run["scenario"],
                "label": self._active_run["label"],
                "source_label": self._active_run["source_label"],
                "status": self._active_run["status"],
                "accepted": accepted,
                "reason": reason,
                "metrics": metrics,
                "ended_at_ms": self._active_run["ended_at_ms"],
            }
            self._history.insert(0, summary)
            self._history = self._history[:8]

            self._emit_unlocked(
                self._active_run["id"],
                level="verdict",
                title="Scenario complete",
                detail=reason,
            )
            self._busy = False
            self._condition.notify_all()

    def _record_failure(self, message: str) -> None:
        with self._lock:
            self._busy = False
            self._last_error = message
            if self._active_run is not None:
                self._active_run["status"] = "error"
                self._active_run["reason"] = message
                self._active_run["ended_at_ms"] = _now_ms()
                self._history.insert(
                    0,
                    {
                        "id": self._active_run["id"],
                        "scenario": self._active_run["scenario"],
                        "label": self._active_run["label"],
                        "source_label": self._active_run["source_label"],
                        "status": "error",
                        "accepted": False,
                        "reason": message,
                        "metrics": self._active_run.get("metrics", {}),
                        "ended_at_ms": self._active_run["ended_at_ms"],
                    },
                )
                self._history = self._history[:8]
                self._emit_unlocked(
                    self._active_run["id"],
                    level="error",
                    title="Scenario crashed",
                    detail=message,
                )
            self._condition.notify_all()

    def _emit(self, *, level: str, title: str, detail: str) -> None:
        with self._lock:
            run_id = self._active_run["id"] if self._active_run else "idle"
            self._emit_unlocked(run_id, level=level, title=title, detail=detail)

    def _emit_unlocked(self, run_id: str, *, level: str, title: str, detail: str) -> None:
        entry = {
            "id": self._next_event_id,
            "run_id": run_id,
            "level": level,
            "title": title,
            "detail": detail,
            "timestamp_ms": _now_ms(),
        }
        self._next_event_id += 1
        self._events.append(entry)
        self._events = self._events[-100:]
        if self._active_run and self._active_run["id"] == run_id:
            self._active_run["feed"].insert(0, entry)
            self._active_run["feed"] = self._active_run["feed"][:16]
        self._condition.notify_all()

    def _snapshot_unlocked(self) -> dict[str, Any]:
        return {
            "busy": self._busy,
            "active_run": copy.deepcopy(self._active_run),
            "auto_demo": copy.deepcopy(self._auto_demo),
            "history": copy.deepcopy(self._history),
            "scenarios": copy.deepcopy(SCENARIOS),
            "sources": copy.deepcopy(self._source_catalog()),
            "selected_source": self._selected_source,
            "last_error": self._last_error,
            "vm_health": copy.deepcopy(self._vm_health),
            "results_path": str(self.paths.results_dir),
            "updated_at_ms": _now_ms(),
        }

    @staticmethod
    def _sleep(seconds: float = 0.85) -> None:
        time.sleep(seconds)

    def _source_catalog(self) -> list[dict[str, str]]:
        return [LOCAL_SOURCE, self.vm_bridge.source_descriptor()]

    def _source_by_id(self, source_id: str) -> dict[str, str]:
        for source in self._source_catalog():
            if source["id"] == source_id:
                return source
        raise ValueError(f"Unknown source '{source_id}'")

    def _build_auto_demo_state(
        self,
        *,
        source_id: str,
        active: bool = False,
        status: str = "idle",
        current_index: int = 0,
        current_scenario: str | None = None,
        completed: list[dict[str, Any]] | None = None,
        started_at_ms: int | None = None,
        ended_at_ms: int | None = None,
    ) -> dict[str, Any]:
        source = self._source_by_id(source_id)
        return {
            "active": active,
            "status": status,
            "source_id": source_id,
            "source_label": source["label"],
            "current_index": current_index,
            "total": len(AUTO_DEMO_SEQUENCE),
            "current_scenario": current_scenario,
            "current_label": SCENARIO_MAP[current_scenario]["label"] if current_scenario else None,
            "queue": [SCENARIO_MAP[item]["label"] for item in AUTO_DEMO_SEQUENCE],
            "completed": list(completed or []),
            "started_at_ms": started_at_ms,
            "ended_at_ms": ended_at_ms,
        }

    def _default_vm_health(self) -> dict[str, Any]:
        return {
            "status": "unknown",
            "label": "Health Unknown",
            "detail": "Run a VM check to confirm SSH reachability and the TPM project path.",
            "checked_at_ms": None,
            "target": self.vm_bridge.ssh_target,
            "project_dir": self.vm_bridge.project_dir,
            "ok": False,
        }


class DashboardRequestHandler(BaseHTTPRequestHandler):
    engine: PresentationEngine

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/state":
            self._send_json(self.engine.snapshot())
            return
        if parsed.path == "/api/health":
            self._send_json(self.engine.refresh_vm_health(force=True))
            return
        if parsed.path == "/api/events":
            self._stream_events()
            return
        if parsed.path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        self._serve_static(parsed.path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        body = self._read_json()

        try:
            if parsed.path == "/api/run":
                scenario_id = body.get("scenario")
                payload = self.engine.start_run(scenario_id, body.get("source"))
                self._send_json(payload, status=HTTPStatus.ACCEPTED)
                return
            if parsed.path == "/api/auto-demo":
                payload = self.engine.start_auto_demo(body.get("source"))
                self._send_json(payload, status=HTTPStatus.ACCEPTED)
                return
            if parsed.path == "/api/reset":
                payload = self.engine.reset_dashboard()
                self._send_json(payload)
                return
            if parsed.path == "/api/source":
                payload = self.engine.set_source(body.get("source"))
                self._send_json(payload)
                return
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        except RuntimeError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.CONFLICT)
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _stream_events(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        last_event_id = 0
        while True:
            try:
                events = self.engine.wait_for_events(last_event_id, timeout=12.0)
                if not events:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    continue

                for event in events:
                    payload = {
                        "type": "dashboard_event",
                        "event": event,
                        "state": self.engine.snapshot(),
                    }
                    self.wfile.write(f"id: {event['id']}\n".encode("utf-8"))
                    self.wfile.write(f"data: {json.dumps(payload)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    last_event_id = event["id"]
            except BrokenPipeError:
                break
            except ConnectionResetError:
                break

    def _serve_static(self, requested_path: str) -> None:
        relative = requested_path.lstrip("/") or "index.html"
        asset_path = (STATIC_DIR / relative).resolve()
        if not str(asset_path).startswith(str(STATIC_DIR.resolve())) or not asset_path.exists():
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return

        content_type = mimetypes.guess_type(asset_path.name)[0] or "application/octet-stream"
        body = asset_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", "0"))
        if content_length == 0:
            return {}
        raw_body = self.rfile.read(content_length)
        if not raw_body:
            return {}
        return json.loads(raw_body.decode("utf-8"))

    def _send_json(self, payload: dict[str, Any], *, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class PresentationHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], engine: PresentationEngine) -> None:
        handler = type("BoundDashboardRequestHandler", (DashboardRequestHandler,), {"engine": engine})
        super().__init__(server_address, handler)
        self.engine = engine


def run_presentation_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    default_source: str = "simulator",
    vm_target: str = DEFAULT_VM_TARGET,
    vm_project_dir: str = DEFAULT_VM_PROJECT_DIR,
) -> None:
    engine = PresentationEngine(
        default_source=default_source,
        vm_target=vm_target,
        vm_project_dir=vm_project_dir,
    )
    server = PresentationHTTPServer((host, port), engine)
    print(f"Project live dashboard available at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard server...")
    finally:
        server.server_close()
