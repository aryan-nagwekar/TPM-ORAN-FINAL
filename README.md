# TPM-ORAN-FINAL

This project demonstrates a TPM-attested integrity verification workflow for AI-based channel output services in O-RAN control loops.

## Overview

The system uses a Producer-Verifier architecture to check:

- Payload integrity
- Freshness using nonce-based protection
- TPM-backed trust state verification
- Tampering detection
- Replay attack detection
- Untrusted producer state rejection

## Main Components

- `presentation_dashboard.py` — dashboard launcher
- `oran_trust_demo/` — producer, verifier, attacks, runtime, and TPM bridge logic
- `presentation_ui/` — frontend dashboard interface
- `demo_inputs/` — safe demo measurement inputs, if included
- `figures/` — safe project figures, if included

## Run

```bash
python3 presentation_dashboard.py --port 8770 --default-source vm --vm-target <user>@<vm-ip> --vm-project-dir /home/<user>/TPM-ORAN-FINAL
