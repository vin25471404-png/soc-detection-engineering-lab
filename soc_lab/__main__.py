"""Run a named fixture or replay real, locally exported JSONL files."""

import argparse
import json
from pathlib import Path

from .correlation import Approval, Policy, correlate
from .events import INPUT_TYPES, read_events
from .report import report, write_reports


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


def load_json(path: Path):
    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle)


def load_scenario(name: str) -> tuple[list[tuple[str, Path]], Path]:
    scenarios = load_json(FIXTURES / "scenarios.json")
    if name not in scenarios:
        raise ValueError(f"unknown scenario {name!r}; choose from {', '.join(scenarios)}")
    scenario = scenarios[name]
    return ([(kind, FIXTURES / path) for kind, path in scenario["inputs"]],
            FIXTURES / scenario["approvals"])


def _input(value: str) -> tuple[str, Path]:
    kind, separator, path = value.partition("=")
    if not separator or not path or kind not in INPUT_TYPES:
        raise argparse.ArgumentTypeError(f"expected {'|'.join(INPUT_TYPES)}=PATH")
    return kind, Path(path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    replay = commands.add_parser("replay", help="replay JSONL and write two reports")
    source = replay.add_mutually_exclusive_group(required=True)
    source.add_argument("--scenario", help="case-a, case-b, case-c, or evaluation")
    source.add_argument("--input", action="append", type=_input, help="TYPE=PATH; repeat for each file")
    replay.add_argument("--approvals", type=Path, help="approval JSON array; default is empty for --input")
    replay.add_argument("--policy", type=Path, default=FIXTURES / "policy.json")
    replay.add_argument("--output-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()
    try:
        if args.scenario:
            inputs, approval_path = load_scenario(args.scenario)
        else:
            inputs, approval_path = args.input, None
        approval_path = args.approvals or approval_path
        approvals = [Approval.load(item) for item in load_json(approval_path)] if approval_path else []
        policy = Policy.load(load_json(args.policy))
        events = read_events(inputs, ROOT if args.scenario else Path.cwd().resolve())
        cases = correlate(events, approvals, policy)
        data = report(cases, args.scenario or "custom",
                      "synthetic" if args.scenario and not args.approvals and args.policy == FIXTURES / "policy.json"
                      else "operator-supplied", len(events))
        write_reports(args.output_dir, data)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError) as error:
        parser.exit(2, f"replay error: {error}\n")
    print(f"{len(cases)} case record(s) written to {args.output_dir}")


if __name__ == "__main__":
    main()
