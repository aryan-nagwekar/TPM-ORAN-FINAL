from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path


def _run(command: list[str], *, capture_output: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        text=True,
        capture_output=capture_output,
        check=check,
    )


def ensure_rsa_keypair(private_key: Path, public_key: Path) -> None:
    if private_key.exists() and public_key.exists():
        return

    private_key.parent.mkdir(parents=True, exist_ok=True)
    _run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(private_key),
        ],
        capture_output=True,
    )
    _run(
        [
            "openssl",
            "rsa",
            "-pubout",
            "-in",
            str(private_key),
            "-out",
            str(public_key),
        ],
        capture_output=True,
    )


def sign_bytes(private_key: Path, payload: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        payload_path = temp_path / "payload.bin"
        signature_path = temp_path / "payload.sig"
        payload_path.write_bytes(payload)
        _run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-sign",
                str(private_key),
                "-out",
                str(signature_path),
                str(payload_path),
            ]
        )
        return signature_path.read_bytes()


def verify_bytes(public_key: Path, payload: bytes, signature: bytes) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        payload_path = temp_path / "payload.bin"
        signature_path = temp_path / "payload.sig"
        payload_path.write_bytes(payload)
        signature_path.write_bytes(signature)
        completed = _run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                str(public_key),
                "-signature",
                str(signature_path),
                str(payload_path),
            ],
            capture_output=True,
            check=False,
        )
        return completed.returncode == 0, (completed.stdout or completed.stderr).strip()
