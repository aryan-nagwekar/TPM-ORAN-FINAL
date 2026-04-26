from __future__ import annotations

import argparse
import json
import sys

from oran_trust_demo.measurements import clean_measurement_profile
from oran_trust_demo.project_paths import default_paths
from oran_trust_demo.runtime import build_verifier, prepare_environment


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify signed O-RAN channel bundles.")
    parser.add_argument("--enroll", action="store_true", help="Refresh the golden PCR baseline.")
    parser.add_argument("--issue-nonce", action="store_true", help="Issue a new verifier nonce.")
    parser.add_argument("--bundle", help="Path to a bundle JSON file.")
    parser.add_argument("--expected-nonce", help="Nonce that the bundle must satisfy.")
    args = parser.parse_args()

    paths = prepare_environment(default_paths())
    verifier = build_verifier(paths)

    if args.enroll:
        verifier.enroll(clean_measurement_profile(paths))
        print(paths.golden_pcrs_path)
        return

    if args.issue_nonce:
        print(verifier.issue_nonce())
        return

    if not args.bundle or not args.expected_nonce:
        parser.error("--bundle and --expected-nonce are required unless using --enroll or --issue-nonce")

    with open(args.bundle, "r", encoding="utf-8") as handle:
        bundle = json.load(handle)

    if not paths.golden_pcrs_path.exists():
        verifier.enroll(clean_measurement_profile(paths))

    result = verifier.verify_bundle(bundle, args.expected_nonce)
    print(json.dumps(result.as_dict(), indent=2))
    sys.exit(0 if result.accepted else 1)


if __name__ == "__main__":
    main()

