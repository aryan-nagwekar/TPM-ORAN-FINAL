from __future__ import annotations

import json
from pathlib import Path

from .attacks import replay_bundle, tamper_payload
from .measurements import clean_measurement_profile
from .project_paths import default_paths
from .runtime import build_clean_producer, build_compromised_producer, build_verifier, prepare_environment


BASELINE_INFERENCE_MS = 2.3


def run_demo() -> dict:
    paths = prepare_environment(default_paths())
    verifier = build_verifier(paths)
    verifier.reset_nonce_state()
    verifier.enroll(clean_measurement_profile(paths))

    clean_producer = build_clean_producer(paths)
    compromised_producer = build_compromised_producer(paths)

    valid_nonce = verifier.issue_nonce()
    valid_bundle = clean_producer.produce_bundle(valid_nonce)
    _write_json(paths.results_dir / "valid_bundle.json", valid_bundle)
    valid_result = verifier.verify_bundle(valid_bundle, valid_nonce)

    tamper_nonce = verifier.issue_nonce()
    tamper_bundle = clean_producer.produce_bundle(tamper_nonce)
    tampered_bundle = tamper_payload(tamper_bundle)
    _write_json(paths.results_dir / "tampered_bundle.json", tampered_bundle)
    tamper_result = verifier.verify_bundle(tampered_bundle, tamper_nonce)

    replay_nonce = verifier.issue_nonce()
    replayed_bundle = replay_bundle(valid_bundle)
    replay_result = verifier.verify_bundle(replayed_bundle, replay_nonce)

    untrusted_nonce = verifier.issue_nonce()
    untrusted_bundle = compromised_producer.produce_bundle(untrusted_nonce)
    _write_json(paths.results_dir / "untrusted_bundle.json", untrusted_bundle)
    untrusted_result = verifier.verify_bundle(untrusted_bundle, untrusted_nonce)

    scenarios = [
        _scenario_record("valid_clean_run", valid_bundle, valid_result.as_dict()),
        _scenario_record("tampering_attack", tamper_bundle, tamper_result.as_dict()),
        _scenario_record("replay_attack", valid_bundle, replay_result.as_dict()),
        _scenario_record("untrusted_state_attack", untrusted_bundle, untrusted_result.as_dict()),
    ]

    results = {
        "project": "TPM-attested integrity demo for O-RAN control loops",
        "baseline_inference_ms": BASELINE_INFERENCE_MS,
        "results": scenarios,
    }
    _write_json(paths.results_dir / "demo_results.json", results)
    _print_summary(results, paths.results_dir / "demo_results.json")
    return results


def _scenario_record(name: str, bundle: dict, verification: dict) -> dict:
    sign_time_ms = float(bundle["metadata"]["sign_time_ms"])
    quote_time_ms = float(bundle["metadata"]["quote_time_ms"])
    verify_time_ms = float(verification["verify_time_ms"])
    total_overhead_ms = round(sign_time_ms + quote_time_ms + verify_time_ms, 3)
    return {
        "scenario": name,
        "accepted": verification["accepted"],
        "reason": verification["reason"],
        "sign_time_ms": sign_time_ms,
        "quote_time_ms": quote_time_ms,
        "verify_time_ms": verify_time_ms,
        "total_overhead_ms": total_overhead_ms,
        "baseline_comparison_x": round(total_overhead_ms / BASELINE_INFERENCE_MS, 2),
    }


def _write_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _print_summary(results: dict, output_path: Path) -> None:
    print("Scenario                  Accepted  Total(ms)  Reason")
    print("------------------------  --------  ---------  -------------------------------")
    for record in results["results"]:
        print(
            f"{record['scenario']:<24}  "
            f"{str(record['accepted']):<8}  "
            f"{record['total_overhead_ms']:<9.3f}  "
            f"{record['reason']}"
        )
    print(f"\nResults written to: {output_path}")


if __name__ == "__main__":
    run_demo()
