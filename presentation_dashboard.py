from __future__ import annotations

import argparse

from oran_trust_demo.presentation_backend import run_presentation_server
from oran_trust_demo.vm_tpm_bridge import DEFAULT_VM_PROJECT_DIR, DEFAULT_VM_TARGET


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch the O-RAN trust project live dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind. Default: 127.0.0.1")
    parser.add_argument("--port", type=int, default=8765, help="Port to bind. Default: 8765")
    parser.add_argument(
        "--default-source",
        choices=("simulator", "vm"),
        default="simulator",
        help="Choose which source the dashboard should arm first.",
    )
    parser.add_argument(
        "--vm-target",
        default=DEFAULT_VM_TARGET,
        help=f"SSH target for the real TPM VM mode. Default: {DEFAULT_VM_TARGET}",
    )
    parser.add_argument(
        "--vm-project-dir",
        default=DEFAULT_VM_PROJECT_DIR,
        help=f"Project path on the VM for TPM mode. Default: {DEFAULT_VM_PROJECT_DIR}",
    )
    args = parser.parse_args()

    run_presentation_server(
        host=args.host,
        port=args.port,
        default_source=args.default_source,
        vm_target=args.vm_target,
        vm_project_dir=args.vm_project_dir,
    )


if __name__ == "__main__":
    main()
