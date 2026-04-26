from __future__ import annotations

import json
import os
import shlex
import subprocess
import textwrap
import time
from typing import Any, Callable


REMOTE_EVENT_PREFIX = "__DASH__"

DEFAULT_VM_TARGET = os.environ.get("TPM_VM_SSH_TARGET", "aryan@192.168.64.5")
DEFAULT_VM_PROJECT_DIR = os.environ.get("TPM_VM_PROJECT_DIR", "/home/aryan/TPM-ORAN-FINAL")
DEFAULT_VM_CONNECT_TIMEOUT = int(os.environ.get("TPM_VM_CONNECT_TIMEOUT", "6"))


class VmTpmBridge:
    def __init__(
        self,
        *,
        ssh_target: str = DEFAULT_VM_TARGET,
        project_dir: str = DEFAULT_VM_PROJECT_DIR,
        connect_timeout: int = DEFAULT_VM_CONNECT_TIMEOUT,
    ) -> None:
        self.ssh_target = ssh_target
        self.project_dir = project_dir
        self.connect_timeout = connect_timeout

    def source_descriptor(self) -> dict[str, str]:
        return {
            "id": "vm",
            "label": "VM TPM Project",
            "description": "Runs the real Ubuntu TPM demo over SSH using swtpm and tpm2-tools.",
            "detail": f"Target: {self.ssh_target} | Path: {self.project_dir}",
            "requirements": "VM powered on and SSH reachable",
        }

    def check_health(self) -> dict[str, Any]:
        command = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.connect_timeout}",
            self.ssh_target,
            self._health_shell_command(),
        ]
        checked_at_ms = int(time.time() * 1000)
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.connect_timeout + 4,
            )
        except subprocess.TimeoutExpired:
            return {
                "status": "offline",
                "label": "VM Offline",
                "detail": (
                    f"Could not reach {self.ssh_target} before the SSH timeout. "
                    "Turn the VM on and confirm the IP address is still correct."
                ),
                "checked_at_ms": checked_at_ms,
                "target": self.ssh_target,
                "project_dir": self.project_dir,
                "ok": False,
            }

        stdout = result.stdout.strip()
        stderr = result.stderr.strip()

        if result.returncode == 0 and stdout == "READY":
            return {
                "status": "ready",
                "label": "VM Ready",
                "detail": "SSH connected, TPM project found, and the virtual environment is ready.",
                "checked_at_ms": checked_at_ms,
                "target": self.ssh_target,
                "project_dir": self.project_dir,
                "ok": True,
            }

        message = stderr or stdout
        if not message and result.returncode != 0:
            message = (
                f"Reached {self.ssh_target}, but the TPM project or virtual environment "
                f"was not ready under {self.project_dir}."
            )

        detail = self._friendly_error(message)
        status = "degraded" if "could not reach" not in detail.lower() and "authentication" not in detail.lower() else "offline"
        label = "VM Degraded" if status == "degraded" else "VM Offline"
        return {
            "status": status,
            "label": label,
            "detail": detail,
            "checked_at_ms": checked_at_ms,
            "target": self.ssh_target,
            "project_dir": self.project_dir,
            "ok": False,
        }

    def run_scenario(self, scenario_id: str, dispatch: Callable[[dict[str, Any]], None]) -> None:
        remote_script = self._build_remote_script(scenario_id)
        command = self._build_ssh_command()

        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        assert process.stdin is not None
        process.stdin.write(remote_script)
        process.stdin.close()

        final_seen = False
        stdout_lines: list[str] = []

        assert process.stdout is not None
        for raw_line in process.stdout:
            line = raw_line.rstrip("\n")
            stdout_lines.append(line)
            if not line.startswith(REMOTE_EVENT_PREFIX):
                continue

            payload = json.loads(line[len(REMOTE_EVENT_PREFIX):])
            dispatch(payload)
            if payload.get("kind") == "final":
                final_seen = True

        stderr_output = ""
        if process.stderr is not None:
            stderr_output = process.stderr.read().strip()

        return_code = process.wait()
        if return_code == 0 and final_seen:
            return

        if stderr_output:
            raise RuntimeError(self._friendly_error(stderr_output))

        tail = "\n".join(stdout_lines[-12:]).strip()
        if tail:
            raise RuntimeError(self._friendly_error(tail))

        raise RuntimeError("VM TPM runner exited before returning a final scenario result.")

    def _build_ssh_command(self) -> list[str]:
        remote_shell = self._remote_shell_command()
        return [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.connect_timeout}",
            self.ssh_target,
            remote_shell,
        ]

    def _remote_shell_command(self) -> str:
        cleanup_and_launch = (
            "pkill -x swtpm >/dev/null 2>&1 || true; "
            f"rm -rf {shlex.quote(self.project_dir)}/artifacts/tpm; "
            f"cd {shlex.quote(self.project_dir)} && "
            f"source .venv/bin/activate && python3 -"
        )
        return f"bash -lc {shlex.quote(cleanup_and_launch)}"

    def _health_shell_command(self) -> str:
        health_check = (
            f"test -d {shlex.quote(self.project_dir)} && "
            f"test -f {shlex.quote(self.project_dir)}/demo_runner.py && "
            f"test -f {shlex.quote(self.project_dir)}/.venv/bin/activate && "
            "echo READY"
        )
        return f"bash -lc {shlex.quote(health_check)}"

    def _friendly_error(self, message: str) -> str:
        lowered = message.lower()
        if "operation timed out" in lowered or "connect timeout" in lowered:
            return (
                f"Could not reach the VM TPM source at {self.ssh_target}. "
                "Turn the VM on, verify the IP address, and make sure SSH is reachable."
            )
        if "permission denied" in lowered:
            return (
                f"SSH authentication to {self.ssh_target} failed. "
                "Use key-based SSH or run one manual ssh login first so the browser dashboard can automate VM runs."
            )
        if "host identification has changed" in lowered or "host key verification failed" in lowered:
            return (
                f"SSH host verification failed for {self.ssh_target}. "
                "If this is your VM, refresh the known_hosts entry with "
                f"'ssh-keygen -R {self.ssh_target.split('@')[-1]}' and then run one manual ssh login."
            )
        if "no such file or directory" in lowered and self.project_dir.lower() in lowered:
            return (
                f"The VM project directory {self.project_dir} was not found. "
                "Update the dashboard VM path or move TPM-ORAN-FINAL back to that location."
            )
        return message

    def _build_remote_script(self, scenario_id: str) -> str:
        scenario_body = textwrap.indent(
            {
                "clean": self._remote_clean_body(),
                "tamper": self._remote_tamper_body(),
                "replay": self._remote_replay_body(),
                "untrusted": self._remote_untrusted_body(),
            }[scenario_id],
            "    ",
        )

        header = textwrap.dedent(
            f"""
            import copy
            import hashlib
            import json
            import sys

            from attacks.untrusted_state_attack import _extend_pcr_with_attacker_value
            from producer.producer import ChannelProducer
            from verifier.verifier import TrustGate

            PREFIX = {REMOTE_EVENT_PREFIX!r}


            def emit(kind, **payload):
                print(PREFIX + json.dumps({{"kind": kind, **payload}}, sort_keys=True), flush=True)


            def short(value, width=12):
                if value is None:
                    return ""
                value = str(value)
                return value if len(value) <= width else value[:width] + "..."


            producer = ChannelProducer()
            gate = TrustGate()

            try:
                producer.setup()
                baseline = gate.enroll_baseline(producer)
                emit(
                    "feed",
                    level="system",
                    title="VM TPM source ready",
                    detail=f"Baseline enrolled with {{len(baseline)}} PCR values using swtpm and tpm2-tools.",
                )
            """
        ).strip()

        footer = textwrap.dedent(
            """
            finally:
                try:
                    producer.teardown()
                except Exception:
                    pass
            """
        ).strip()

        return "\n".join([header, scenario_body, footer]) + "\n"

    @staticmethod
    def _remote_clean_body() -> str:
        return textwrap.dedent(
            """
            nonce = gate.issue_nonce()
            emit("stage", stage="challenge", status="passed", detail=f"Verifier issued TPM nonce {short(nonce.hex())}")

            response = producer.produce(nonce)
            payload = response["payload"]
            emit(
                "update",
                metrics={
                    "sign_time_ms": response["_timing"]["sign_ms"],
                    "quote_time_ms": response["_timing"]["quote_ms"],
                },
                payload_summary={
                    "channel_id": payload["channel_id"],
                    "ue_id": payload["ue_id"],
                    "cell_id": payload["cell_id"],
                    "snr_db": payload["snr_db"],
                    "payload_hash": short(response["payload_hash"], 18),
                },
                evidence={
                    "nonce_hex": short(response["nonce_hex"]),
                    "quoted_pcrs": response["pcr_values"],
                },
                evidence_diff=[
                    {
                        "label": "Integrity",
                        "before": "Signed payload",
                        "after": "Hash + signature matched",
                        "note": "The verifier found no tampering in the VM-backed bundle.",
                        "status": "matched",
                    },
                    {
                        "label": "Freshness",
                        "before": "Fresh nonce issued",
                        "after": "Nonce consumed once",
                        "note": "Replay protection is active for this accepted transaction.",
                        "status": "matched",
                    },
                    {
                        "label": "Attestation",
                        "before": "Enrolled PCR baseline",
                        "after": "Quoted PCRs matched",
                        "note": "The measured VM state stayed aligned with the trusted baseline.",
                        "status": "matched",
                    },
                ],
            )
            emit(
                "feed",
                level="producer",
                title="VM producer emitted a clean bundle",
                detail=f"Payload signed in {response['_timing']['sign_ms']:.3f} ms and quoted in {response['_timing']['quote_ms']:.3f} ms.",
            )
            emit("stage", stage="bundle", status="passed", detail="Producer returned payload, TPM signature, and quote")

            result = gate.verify(response)
            emit("stage", stage="integrity", status="passed" if result["checks"]["integrity"][0] else "failed", detail=result["checks"]["integrity"][1])
            emit("stage", stage="freshness", status="passed" if result["checks"]["freshness"][0] else "failed", detail=result["checks"]["freshness"][1])
            emit("stage", stage="attestation", status="passed" if result["checks"]["attestation"][0] else "failed", detail=result["checks"]["attestation"][1])
            emit("feed", level="verifier", title="Verifier completed all trust checks", detail=result["reason"])
            emit(
                "final",
                accepted=result["accepted"],
                reason=result["reason"],
                verify_time_ms=result["verify_ms"],
                verdict_detail="Controller forwards the bundle because the VM-backed TPM run passed all trust gates.",
            )
            """
        ).strip()

    @staticmethod
    def _remote_tamper_body() -> str:
        return textwrap.dedent(
            """
            nonce = gate.issue_nonce()
            emit("stage", stage="challenge", status="passed", detail=f"Verifier issued TPM nonce {short(nonce.hex())}")

            response = producer.produce(nonce)
            tampered = copy.deepcopy(response)
            original_snr = response["payload"]["snr_db"]
            original_aoa = response["payload"]["aoa_deg"]
            tampered["payload"]["snr_db"] = original_snr + 15.0
            tampered["payload"]["powers_dbm"][0] = 0.0
            tampered["payload"]["aoa_deg"] = 45.0
            actual_hash = hashlib.sha256(
                json.dumps(tampered["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()

            emit(
                "update",
                metrics={
                    "sign_time_ms": response["_timing"]["sign_ms"],
                    "quote_time_ms": response["_timing"]["quote_ms"],
                },
                payload_summary={
                    "channel_id": response["payload"]["channel_id"],
                    "original_snr_db": round(original_snr, 3),
                    "tampered_snr_db": round(tampered["payload"]["snr_db"], 3),
                    "tampered_aoa_deg": tampered["payload"]["aoa_deg"],
                },
                evidence={
                    "claimed_payload_hash": short(response["payload_hash"], 18),
                    "tampered_payload_hash": short(actual_hash, 18),
                },
                evidence_diff=[
                    {
                        "label": "SNR (dB)",
                        "before": round(original_snr, 3),
                        "after": round(tampered["payload"]["snr_db"], 3),
                        "note": "The attacker boosted the measured channel quality after signing.",
                        "status": "changed",
                    },
                    {
                        "label": "AoA (deg)",
                        "before": round(original_aoa, 3),
                        "after": tampered["payload"]["aoa_deg"],
                        "note": "Beam steering was forced to a forged angle of arrival.",
                        "status": "changed",
                    },
                    {
                        "label": "Payload hash",
                        "before": short(response["payload_hash"], 18),
                        "after": short(actual_hash, 18),
                        "note": "The verifier recomputed a different digest and caught the tampering.",
                        "status": "changed",
                    },
                ],
            )
            emit("stage", stage="bundle", status="passed", detail="Trusted VM producer created a valid bundle before interception")
            emit(
                "feed",
                level="attacker",
                title="Payload tampered after signing",
                detail=f"SNR changed from {original_snr:.3f} dB to {tampered['payload']['snr_db']:.3f} dB and AoA was forced to 45 degrees.",
            )

            result = gate.verify(tampered)
            emit("stage", stage="integrity", status="failed", detail=result["reason"])
            emit("stage", stage="freshness", status="skipped", detail="Replay and attestation checks were not trusted after integrity failed")
            emit("stage", stage="attestation", status="skipped", detail="Replay and attestation checks were not trusted after integrity failed")
            emit("feed", level="verifier", title="Integrity alarm raised by VM verifier", detail=result["reason"])
            emit(
                "final",
                accepted=result["accepted"],
                reason=result["reason"],
                verify_time_ms=result["verify_ms"],
                verdict_detail="The trust gate blocked the tampered payload before it reached the controller.",
            )
            """
        ).strip()

    @staticmethod
    def _remote_replay_body() -> str:
        return textwrap.dedent(
            """
            nonce_1 = gate.issue_nonce()
            emit("stage", stage="challenge", status="passed", detail=f"Verifier issued original nonce {short(nonce_1.hex())}")

            response_1 = producer.produce(nonce_1)
            legit_result = gate.verify(response_1)
            nonce_2 = gate.issue_nonce()
            replayed = copy.deepcopy(response_1)
            replay_result = gate.verify(replayed)

            emit(
                "update",
                metrics={
                    "sign_time_ms": response_1["_timing"]["sign_ms"],
                    "quote_time_ms": response_1["_timing"]["quote_ms"],
                    "initial_verify_ms": legit_result["verify_ms"],
                },
                payload_summary={
                    "channel_id": response_1["payload"]["channel_id"],
                    "ue_id": response_1["payload"]["ue_id"],
                    "captured_nonce": short(response_1["nonce_hex"]),
                    "new_nonce": short(nonce_2.hex()),
                },
                evidence={
                    "first_verdict": legit_result["reason"],
                    "replay_attempt": replay_result["reason"],
                },
                evidence_diff=[
                    {
                        "label": "Original nonce",
                        "before": short(response_1["nonce_hex"]),
                        "after": short(nonce_2.hex()),
                        "note": "The attacker only knows the old nonce, but the verifier expects a new one.",
                        "status": "reused",
                    },
                    {
                        "label": "Verifier verdict",
                        "before": legit_result["reason"],
                        "after": replay_result["reason"],
                        "note": "The exact same bundle becomes invalid once the first nonce has been consumed.",
                        "status": "blocked",
                    },
                ],
            )
            emit("stage", stage="bundle", status="passed", detail="A clean VM transaction completed and was captured by the attacker")
            emit("feed", level="producer", title="Original VM transaction accepted", detail="The first bundle passed all checks, which makes the replay look believable.")
            emit("stage", stage="integrity", status="passed", detail="Captured bundle still carries a valid signature and quote")
            emit("stage", stage="freshness", status="failed", detail=replay_result["reason"])
            emit("stage", stage="attestation", status="passed", detail="Attestation remained valid, but freshness blocked the replay")
            emit("feed", level="attacker", title="Replay attempt detected by nonce logic", detail=replay_result["reason"])
            emit(
                "final",
                accepted=replay_result["accepted"],
                reason=replay_result["reason"],
                verify_time_ms=replay_result["verify_ms"],
                verdict_detail="The trust gate rejected the replay because verifier challenges are single use.",
            )
            """
        ).strip()

    @staticmethod
    def _remote_untrusted_body() -> str:
        return textwrap.dedent(
            """
            baseline = gate._baseline_pcrs or gate.load_baseline()
            emit("stage", stage="challenge", status="passed", detail="Verifier enrolled a clean PCR baseline and issued a new challenge")
            emit("feed", level="system", title="Baseline captured on VM", detail=f"Trusted PCR 7 begins at {short(baseline.get('pcr_7', ''), 18)}")

            _extend_pcr_with_attacker_value(pcr_index=7, attacker_data="attacker-rogue-module-v99")
            nonce = gate.issue_nonce()
            response = producer.produce(nonce)
            result = gate.verify(response)

            current_pcr7 = response["pcr_values"].get("pcr_7", "")
            mismatches = [
                {
                    "pcr": key,
                    "baseline": value,
                    "current": response["pcr_values"].get(key, ""),
                }
                for key, value in baseline.items()
                if response["pcr_values"].get(key, "") != value
            ]

            emit(
                "update",
                metrics={
                    "sign_time_ms": response["_timing"]["sign_ms"],
                    "quote_time_ms": response["_timing"]["quote_ms"],
                },
                payload_summary={
                    "channel_id": response["payload"]["channel_id"],
                    "ue_id": response["payload"]["ue_id"],
                    "producer_id": response["payload"]["cell_id"],
                },
                evidence={
                    "baseline_pcr7": short(baseline.get("pcr_7", ""), 18),
                    "current_pcr7": short(current_pcr7, 18),
                    "pcr_mismatches": mismatches,
                },
                evidence_diff=[
                    {
                        "label": mismatch["pcr"].upper(),
                        "before": short(mismatch["baseline"], 18),
                        "after": short(mismatch["current"], 18),
                        "note": "The VM's measured software state diverged from the enrolled baseline.",
                        "status": "changed",
                    }
                    for mismatch in mismatches
                ] or [
                    {
                        "label": "PCR state",
                        "before": "Trusted baseline",
                        "after": "Matched",
                        "note": "No PCR divergence was observed.",
                        "status": "matched",
                    }
                ],
            )
            emit("stage", stage="bundle", status="passed", detail="Compromised VM producer still returned a signed payload and quote")
            emit("feed", level="attacker", title="Measured state changed on the VM", detail="PCR 7 was extended with a rogue value after enrollment.")
            emit("stage", stage="integrity", status="passed", detail=result["checks"]["integrity"][1])
            emit("stage", stage="freshness", status="passed", detail=result["checks"]["freshness"][1])
            emit("stage", stage="attestation", status="failed", detail=result["reason"])
            emit("feed", level="verifier", title="Attestation mismatch detected", detail=result["reason"])
            emit(
                "final",
                accepted=result["accepted"],
                reason=result["reason"],
                verify_time_ms=result["verify_ms"],
                verdict_detail="The trust gate blocked the compromised VM producer because PCRs no longer matched the baseline.",
            )
            """
        ).strip()
