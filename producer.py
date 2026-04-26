from __future__ import annotations

import argparse
import json

from oran_trust_demo.runtime import build_clean_producer, build_compromised_producer


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a signed O-RAN channel bundle.")
    parser.add_argument("--nonce", required=True, help="Verifier-supplied challenge nonce.")
    parser.add_argument(
        "--profile",
        choices=("clean", "compromised"),
        default="clean",
        help="Measured-state profile to use.",
    )
    parser.add_argument("--out", help="Optional output file path.")
    args = parser.parse_args()

    producer = build_clean_producer() if args.profile == "clean" else build_compromised_producer()
    bundle = producer.produce_bundle(args.nonce)
    payload = json.dumps(bundle, indent=2) + "\n"

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(payload)
        print(args.out)
        return

    print(payload, end="")


if __name__ == "__main__":
    main()

