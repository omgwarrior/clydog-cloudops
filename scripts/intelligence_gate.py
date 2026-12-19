"""Command-line enforcement of vulnerability intelligence policy."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from cloudops.security.intelligence_policy import evaluate


def load_report(path: Path) -> dict[str, Any]:
    report = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(report, dict):
        raise ValueError("Invalid report root")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate vulnerability intelligence evidence"
    )

    parser.add_argument("--advisory", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--osv", type=Path, required=True)
    parser.add_argument("--expected-image-id", required=True)
    parser.add_argument(
        "--expected-package-count",
        type=int,
        required=True,
    )

    args = parser.parse_args(argv)

    try:
        decision = evaluate(
            load_report(args.advisory),
            load_report(args.source),
            load_report(args.osv),
            expected_image_id=args.expected_image_id,
            expected_package_count=args.expected_package_count,
        )

    except (OSError, ValueError, KeyError, TypeError) as error:
        print(
            json.dumps(
                {
                    "error": str(error),
                    "intelligence_gate_passed": False,
                    "production_release_authorized": False,
                }
            )
        )
        return 2

    print(json.dumps(asdict(decision), indent=2))

    return 0 if decision.intelligence_gate_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
