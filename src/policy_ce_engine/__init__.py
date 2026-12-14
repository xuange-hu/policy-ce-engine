"""policy-ce-engine: declarative policy engine for agent tool-call sequences.
Zero dependency. Complex-event-processing style: rules match a *sequence* of
calls, not just a single call — catching "read file then exfiltrate" patterns
that per-call allowlists miss.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Call:
    seq: int
    tool: str
    resource: str = ""
    action: str = ""

    def as_dict(self) -> dict:
        return {"seq": self.seq, "tool": self.tool, "resource": self.resource, "action": self.action}


@dataclass
class Decision:
    call_seq: int
    verdict: str      # allow | deny | review
    rule: str
    reason: str
    severity: str

    def as_dict(self) -> dict:
        return {"call_seq": self.call_seq, "verdict": self.verdict, "rule": self.rule,
                "reason": self.reason, "severity": self.severity}


@dataclass
class EngineReport:
    decisions: list[Decision] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def denied(self) -> list[Decision]:
        return [d for d in self.decisions if d.verdict == "deny"]

    def as_dict(self) -> dict:
        return {"decision_count": len(self.decisions),
                "denied_count": len(self.denied),
                "decisions": [d.as_dict() for d in self.decisions], "notes": self.notes}


def _match_sequence(calls: list[Call], tools: list[str]) -> list[Call]:
    """Match tools as an ordered subsequence (not necessarily contiguous)."""
    matched: list[Call] = []
    idx = 0
    for call in calls:
        if idx < len(tools) and call.tool == tools[idx]:
            matched.append(call)
            idx += 1
    return matched if idx == len(tools) else []


def evaluate(calls: list[Call], policy: dict) -> EngineReport:
    """Evaluate a call sequence against a policy dict.

    Policy shape:
      {
        "deny_tools": ["shell", ...],               # per-call denylist
        "sequences": [
          {"id":"EXFIL","tools":["file.read","net.post"],
           "verdict":"deny","severity":"high","reason":"..."}
        ]
      }
    Every deny/review decision names the rule and the exact calls that matched.
    """
    report = EngineReport()
    deny_tools = set(policy.get("deny_tools") or [])

    for call in calls:
        if call.tool in deny_tools:
            report.decisions.append(Decision(
                call.seq, "deny", "DENY_TOOL",
                f"tool {call.tool!r} is on the denylist", "high"))

    for rule in policy.get("sequences") or []:
        matched = _match_sequence(calls, rule.get("tools") or [])
        if matched:
            seqs = ", ".join(f"#{c.seq}:{c.tool}" for c in matched)
            report.decisions.append(Decision(
                matched[-1].seq, rule.get("verdict", "deny"), rule.get("id", "SEQ"),
                f"{rule.get('reason', 'sequence matched')} (matched {seqs})",
                rule.get("severity", "medium"),
            ))

    report.decisions.sort(key=lambda d: (d.call_seq, d.rule))
    if not report.decisions:
        report.notes.append("no policy matched; this is not proof the sequence is safe")
    else:
        report.notes.append(
            "decisions are deterministic over the given sequence; real agents may "
            "interleave calls — evaluate complete traces, not prefixes"
        )
    return report
