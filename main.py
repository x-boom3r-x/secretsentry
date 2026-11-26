import argparse
import json
import sys
from pathlib import Path

from scanner import load_rules, scan_path

BASE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(
        description="Scan files for secrets and API keys."
    )
    parser.add_argument("path", nargs="?", default=".", help="file or folder to scan")
    parser.add_argument(
        "--rules", default=str(BASE / "rules.json"), help="rules file"
    )
    parser.add_argument("--json", action="store_true", help="print JSON output")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="regex of paths to skip (can be repeated)",
    )
    parser.add_argument(
        "--min-entropy",
        type=float,
        default=4.0,
        help="entropy threshold for random strings",
    )
    args = parser.parse_args()

    rules = load_rules(args.rules)
    findings = scan_path(
        args.path, rules, excludes=args.exclude, min_entropy=args.min_entropy
    )

    if args.json:
        print(json.dumps([finding.__dict__ for finding in findings], indent=2))
    elif not findings:
        print("No secrets found.")
    else:
        for finding in findings:
            print(
                "{}:{}  [{}] {}  ->  {}".format(
                    finding.file,
                    finding.line,
                    finding.severity,
                    finding.rule,
                    finding.match,
                )
            )
        print("\n{} finding(s).".format(len(findings)))

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
