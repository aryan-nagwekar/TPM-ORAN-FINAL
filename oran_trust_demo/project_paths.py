from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProjectPaths:
    project_root: Path
    artifacts_dir: Path
    keys_dir: Path
    results_dir: Path
    golden_pcrs_path: Path
    nonce_state_path: Path
    signing_private_key: Path
    signing_public_key: Path
    attestation_private_key: Path
    attestation_public_key: Path
    clean_boot_measurement: Path
    clean_service_policy: Path
    clean_model_manifest: Path
    compromised_service_policy: Path

    def ensure_artifact_dirs(self) -> None:
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)


def default_paths() -> ProjectPaths:
    project_root = Path(__file__).resolve().parent.parent
    artifacts_dir = project_root / "artifacts"
    keys_dir = artifacts_dir / "keys"
    results_dir = artifacts_dir / "results"
    measurement_dir = project_root / "demo_inputs" / "measurements"

    return ProjectPaths(
        project_root=project_root,
        artifacts_dir=artifacts_dir,
        keys_dir=keys_dir,
        results_dir=results_dir,
        golden_pcrs_path=artifacts_dir / "golden_pcrs.json",
        nonce_state_path=artifacts_dir / "nonce_state.json",
        signing_private_key=keys_dir / "channel_signing_private.pem",
        signing_public_key=keys_dir / "channel_signing_public.pem",
        attestation_private_key=keys_dir / "attestation_private.pem",
        attestation_public_key=keys_dir / "attestation_public.pem",
        clean_boot_measurement=measurement_dir / "boot_clean.txt",
        clean_service_policy=measurement_dir / "service_policy_clean.json",
        clean_model_manifest=measurement_dir / "model_manifest_clean.json",
        compromised_service_policy=measurement_dir / "service_policy_compromised.json",
    )
