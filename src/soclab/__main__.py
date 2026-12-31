"""Command line: `python -m soclab generate`, `evaluate` or `timeline USER_OR_IP`."""

import argparse
import json
import sys
from pathlib import Path

from .evaluate import evaluate, to_markdown
from .generate import write
from .rules import load_rules, run_all

SCHEMA_FILES = ("SigninLogs.json", "AuditLogs.json", "ground_truth.json")


def load(folder: Path) -> tuple[list[dict], list[dict], list[dict]]:
    signins, audits = ([json.loads(line) for line in (folder / name).read_text(encoding="utf-8").splitlines()]
                       for name in SCHEMA_FILES[:2])
    return signins, audits, json.loads((folder / SCHEMA_FILES[2]).read_text(encoding="utf-8"))


def timeline(signins: list[dict], audits: list[dict], entity: str) -> list[str]:
    rows = []
    for r in signins:
        if entity in (r["UserPrincipalName"], r["IPAddress"]):
            rows.append(f"{r['TimeGenerated']}  sign-in {r['ResultType']:<6} {r['UserPrincipalName']:<32} "
                        f"{r['IPAddress']:<15} {r['Location']}  {r['AppDisplayName']}")
    for r in audits:
        actor, target = r["InitiatedBy"]["user"], r["TargetResources"][0]
        if entity in (actor["userPrincipalName"], actor["ipAddress"], target["userPrincipalName"]):
            role = next(c["newValue"] for c in target["modifiedProperties"] if c["displayName"] == "Role.DisplayName")
            rows.append(f"{r['TimeGenerated']}  audit   {r['OperationName']}: {role} to "
                        f"{target['userPrincipalName']} by {actor['userPrincipalName']} from {actor['ipAddress']}")
    return sorted(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soclab", description=__doc__)
    parser.add_argument("--samples", type=Path, default=Path("samples"))
    parser.add_argument("--detections", type=Path, default=Path("detections"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("generate", help="recreate the synthetic logs")
    commands.add_parser("evaluate", help="run the rules and compare with ground truth"
                        ).add_argument("--out", type=Path, help="write the results as Markdown")
    commands.add_parser("timeline", help="show all activity for one user or address").add_argument("entity")
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            print(write(args.samples))
            return 0
        signins, audits, truth = load(args.samples)
        if args.command == "timeline":
            print("\n".join(timeline(signins, audits, args.entity)) or "No activity found.")
            return 0
        result = evaluate(run_all(load_rules(args.detections), signins, audits), truth)
        if args.out:
            args.out.write_text(to_markdown(result, truth, len(signins), len(audits)), encoding="utf-8", newline="\n")
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for alert, label, key in result["alerts"]:
        print(f"{alert.end:%Y-%m-%d %H:%M}  {alert.rule:<23} {label:<16} {key:<3} {alert.entity}  {alert.details}")
    print(f"\nprecision {result['precision']:.0%}, recall {result['detected']}/{result['expected']}, "
          f"missed: {', '.join(f'{r} on {k}' for r, k in result['missed']) or 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
