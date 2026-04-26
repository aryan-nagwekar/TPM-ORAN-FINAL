from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .canonical import sha256_hex
from .project_paths import ProjectPaths


@dataclass(frozen=True)
class MeasurementTarget:
    pcr: str
    label: str
    path: Path


class MeasurementProfile:
    def __init__(self, targets: list[MeasurementTarget]) -> None:
        self.targets = targets

    def compute_pcrs(self) -> dict[str, str]:
        return {target.pcr: sha256_hex(target.path.read_bytes()) for target in self.targets}

    def measured_components(self) -> dict[str, str]:
        return {target.pcr: f"{target.label}:{target.path.name}" for target in self.targets}


def clean_measurement_profile(paths: ProjectPaths) -> MeasurementProfile:
    return MeasurementProfile(
        [
            MeasurementTarget("0", "boot_state", paths.clean_boot_measurement),
            MeasurementTarget("1", "service_policy", paths.clean_service_policy),
            MeasurementTarget("2", "model_manifest", paths.clean_model_manifest),
        ]
    )


def compromised_measurement_profile(paths: ProjectPaths) -> MeasurementProfile:
    return MeasurementProfile(
        [
            MeasurementTarget("0", "boot_state", paths.clean_boot_measurement),
            MeasurementTarget("1", "service_policy", paths.compromised_service_policy),
            MeasurementTarget("2", "model_manifest", paths.clean_model_manifest),
        ]
    )

