from __future__ import annotations

from copy import deepcopy


def tamper_payload(bundle: dict) -> dict:
    tampered = deepcopy(bundle)
    tampered["payload"]["powers_db"][0] = round(tampered["payload"]["powers_db"][0] + 3.0, 2)
    return tampered


def replay_bundle(bundle: dict) -> dict:
    return deepcopy(bundle)

