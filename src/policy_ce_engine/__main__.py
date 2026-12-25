"""CLI: policy-ce-engine evaluate --trace T.json --policy P.json [--format text|json] [--fail-on-deny]"""
from __future__ import annotations

import argparse
import json
import sys

from . import Call, EngineReport, evaluate


def render_text(r: EngineReport) -> str:
    lines = [f"policy-ce-engine: {len(r.decisions)} decision(s), {len(r.denied)} denied"]
    for d in r.decisions:
        lines.append(f"  {d.verdict:6} {d.severity:6} {d.rule} @call#{d.call_seq}: {d.reason}")
    for note in r.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="policy-ce-engine")
    ap.add_argument("--trace", required=True, help="JSON list of calls")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--fail-on-deny", action="store_true")
    args = ap.parse_args(argv)

    try:
        with open(args.trace, encoding="utf-8") as fh:
            trace_data = json.load(fh)
        calls = [Call(seq=int(c.get("seq", i + 1)), tool=str(c.get("tool", "")),
                      resource=str(c.get("resource", "")), action=str(c.get("action", "")))
                 for i, c in enumerate(trace_data)]
        with open(args.policy, encoding="utf-8") as fh:
            policy = json.load(fh)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"policy-ce-engine: error: {exc}", file=sys.stderr)
        return 2
    report = evaluate(calls, policy)

    if args.format == "json":
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    if args.fail_on_deny and report.denied:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
