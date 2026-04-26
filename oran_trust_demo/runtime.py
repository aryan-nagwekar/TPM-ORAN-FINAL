from __future__ import annotations

from .measurements import clean_measurement_profile, compromised_measurement_profile
from .openssl_backend import ensure_rsa_keypair
from .project_paths import ProjectPaths, default_paths
from .producer_service import TrustProducer
from .verifier_service import TrustVerifier


def prepare_environment(paths: ProjectPaths | None = None) -> ProjectPaths:
    resolved_paths = paths or default_paths()
    resolved_paths.ensure_artifact_dirs()
    ensure_rsa_keypair(resolved_paths.signing_private_key, resolved_paths.signing_public_key)
    ensure_rsa_keypair(resolved_paths.attestation_private_key, resolved_paths.attestation_public_key)
    return resolved_paths


def build_clean_producer(paths: ProjectPaths | None = None) -> TrustProducer:
    resolved_paths = prepare_environment(paths)
    return TrustProducer(
        producer_id="o-ran-channel-service-clean",
        signing_private_key=resolved_paths.signing_private_key,
        attestation_private_key=resolved_paths.attestation_private_key,
        measurement_profile=clean_measurement_profile(resolved_paths),
    )


def build_compromised_producer(paths: ProjectPaths | None = None) -> TrustProducer:
    resolved_paths = prepare_environment(paths)
    return TrustProducer(
        producer_id="o-ran-channel-service-compromised",
        signing_private_key=resolved_paths.signing_private_key,
        attestation_private_key=resolved_paths.attestation_private_key,
        measurement_profile=compromised_measurement_profile(resolved_paths),
    )


def build_verifier(paths: ProjectPaths | None = None) -> TrustVerifier:
    resolved_paths = prepare_environment(paths)
    return TrustVerifier(
        signing_public_key=resolved_paths.signing_public_key,
        attestation_public_key=resolved_paths.attestation_public_key,
        golden_pcrs_path=resolved_paths.golden_pcrs_path,
        nonce_state_path=resolved_paths.nonce_state_path,
    )
