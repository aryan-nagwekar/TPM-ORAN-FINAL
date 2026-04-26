from __future__ import annotations

import base64
import time
from pathlib import Path

from .canonical import canonical_bytes, sha256_hex
from .measurements import MeasurementProfile
from .openssl_backend import sign_bytes


class TrustProducer:
    def __init__(
        self,
        *,
        producer_id: str,
        signing_private_key: Path,
        attestation_private_key: Path,
        measurement_profile: MeasurementProfile,
    ) -> None:
        self.producer_id = producer_id
        self.signing_private_key = signing_private_key
        self.attestation_private_key = attestation_private_key
        self.measurement_profile = measurement_profile

    def produce_bundle(self, nonce: str) -> dict:
        payload = self._build_payload()
        payload_bytes = canonical_bytes(payload)
        payload_hash = sha256_hex(payload_bytes)

        sign_start = time.perf_counter()
        payload_signature = sign_bytes(self.signing_private_key, payload_bytes)
        sign_time_ms = (time.perf_counter() - sign_start) * 1000

        quote = {
            "producer_id": self.producer_id,
            "nonce": nonce,
            "payload_hash": payload_hash,
            "pcrs": self.measurement_profile.compute_pcrs(),
            "measured_components": self.measurement_profile.measured_components(),
            "timestamp_ms": int(time.time() * 1000),
            "quote_type": "simulated_tpm_quote",
        }

        quote_start = time.perf_counter()
        quote_signature = sign_bytes(self.attestation_private_key, canonical_bytes(quote))
        quote_time_ms = (time.perf_counter() - quote_start) * 1000

        return {
            "payload": payload,
            "payload_signature_b64": base64.b64encode(payload_signature).decode("ascii"),
            "quote": quote,
            "quote_signature_b64": base64.b64encode(quote_signature).decode("ascii"),
            "metadata": {
                "sign_time_ms": round(sign_time_ms, 3),
                "quote_time_ms": round(quote_time_ms, 3),
            },
        }

    def _build_payload(self) -> dict:
        now_ms = int(time.time() * 1000)
        sequence = now_ms % 100000
        return {
            "cell_id": "DU-7",
            "ue_id": "UE-1024",
            "frame_id": sequence,
            "timestamp_ms": now_ms,
            "taps": [0.91, 0.47, 0.16],
            "delays_ns": [38, 102, 214],
            "powers_db": [-1.2, -4.9, -9.8],
            "angles_deg": [12.5, 48.0, 103.2],
            "controller_target": "near-rt-ric/xapp-beam-manager",
        }

