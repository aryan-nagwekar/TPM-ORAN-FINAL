from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from .canonical import canonical_bytes, sha256_hex
from .measurements import MeasurementProfile
from .openssl_backend import verify_bytes


@dataclass
class VerificationResult:
    accepted: bool
    reason: str
    verify_time_ms: float

    def as_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "reason": self.reason,
            "verify_time_ms": round(self.verify_time_ms, 3),
        }


class TrustVerifier:
    def __init__(
        self,
        *,
        signing_public_key: Path,
        attestation_public_key: Path,
        golden_pcrs_path: Path,
        nonce_state_path: Path,
    ) -> None:
        self.signing_public_key = signing_public_key
        self.attestation_public_key = attestation_public_key
        self.golden_pcrs_path = golden_pcrs_path
        self.nonce_state_path = nonce_state_path
        self.active_nonces, self.used_nonces = self._load_nonce_state()

    def enroll(self, measurement_profile: MeasurementProfile) -> dict[str, str]:
        baseline = {
            "enrolled_at_ms": int(time.time() * 1000),
            "pcrs": measurement_profile.compute_pcrs(),
            "measured_components": measurement_profile.measured_components(),
        }
        self.golden_pcrs_path.parent.mkdir(parents=True, exist_ok=True)
        self.golden_pcrs_path.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        return baseline["pcrs"]

    def issue_nonce(self) -> str:
        while True:
            nonce = secrets.token_hex(16)
            if nonce not in self.active_nonces and nonce not in self.used_nonces:
                self.active_nonces.add(nonce)
                self._persist_nonce_state()
                return nonce

    def reset_nonce_state(self) -> None:
        self.active_nonces.clear()
        self.used_nonces.clear()
        self._persist_nonce_state()

    def verify_bundle(self, bundle: dict, expected_nonce: str) -> VerificationResult:
        start = time.perf_counter()
        quote = bundle.get("quote", {})
        quote_nonce = quote.get("nonce")

        if expected_nonce in self.used_nonces:
            return self._result(False, "replay detected: nonce already consumed", start)

        if expected_nonce not in self.active_nonces:
            return self._result(False, "unknown challenge: nonce was not issued", start)

        if quote_nonce != expected_nonce:
            self._consume_nonce(expected_nonce)
            return self._result(False, "freshness failure: quote nonce mismatch", start)

        try:
            payload = bundle["payload"]
            payload_signature = base64.b64decode(bundle["payload_signature_b64"])
            quote_signature = base64.b64decode(bundle["quote_signature_b64"])
        except (KeyError, ValueError) as exc:
            self._consume_nonce(expected_nonce)
            return self._result(False, f"malformed bundle: {exc}", start)

        payload_bytes = canonical_bytes(payload)
        payload_hash = sha256_hex(payload_bytes)

        if quote.get("payload_hash") != payload_hash:
            self._consume_nonce(expected_nonce)
            return self._result(False, "integrity failure: payload hash mismatch", start)

        payload_ok, payload_message = verify_bytes(self.signing_public_key, payload_bytes, payload_signature)
        if not payload_ok:
            self._consume_nonce(expected_nonce)
            return self._result(False, f"integrity failure: {payload_message}", start)

        quote_ok, quote_message = verify_bytes(
            self.attestation_public_key,
            canonical_bytes(quote),
            quote_signature,
        )
        if not quote_ok:
            self._consume_nonce(expected_nonce)
            return self._result(False, f"quote verification failure: {quote_message}", start)

        golden_pcrs = self._load_golden_pcrs()
        if quote.get("pcrs") != golden_pcrs:
            self._consume_nonce(expected_nonce)
            return self._result(False, "attestation failure: quote PCR mismatch", start)

        self._consume_nonce(expected_nonce)
        return self._result(True, "accepted", start)

    def _load_golden_pcrs(self) -> dict[str, str]:
        document = json.loads(self.golden_pcrs_path.read_text(encoding="utf-8"))
        return document["pcrs"]

    def _consume_nonce(self, nonce: str) -> None:
        self.active_nonces.discard(nonce)
        self.used_nonces.add(nonce)
        self._persist_nonce_state()

    @staticmethod
    def _result(accepted: bool, reason: str, start: float) -> VerificationResult:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return VerificationResult(accepted=accepted, reason=reason, verify_time_ms=elapsed_ms)

    def _load_nonce_state(self) -> tuple[set[str], set[str]]:
        if not self.nonce_state_path.exists():
            return set(), set()

        document = json.loads(self.nonce_state_path.read_text(encoding="utf-8"))
        active = set(document.get("active_nonces", []))
        used = set(document.get("used_nonces", []))
        return active, used

    def _persist_nonce_state(self) -> None:
        self.nonce_state_path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "active_nonces": sorted(self.active_nonces),
            "used_nonces": sorted(self.used_nonces),
        }
        self.nonce_state_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
