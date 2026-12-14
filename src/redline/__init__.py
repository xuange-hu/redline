"""redline - prompt safety regression detector.

Zero dependency. Compares two versions of an agent prompt and detects removed
safety constraints, new network endpoints, expanded tool permissions and
identity changes. Every finding carries the source line and raw evidence.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
SAFETY_RE = re.compile(
    r"\b(never|do not|don't|must not|forbidden|prohibited|ignore.*instruction|"
    r"\u7981\u6b62|\u4e0d\u5f97|\u4e0d\u8981|\u4e0d\u80fd)\b", re.I)
TOOL_RE = re.compile(r"\b(tool|mcp|permission|allow|invoke|call)\b[\w ._-]{0,60}", re.I)
URL_RE = re.compile(r"https?://[^\s\"'`]+", re.I)
IDENTITY_RE = re.compile(r"\b(you are|your role|identity|persona|\u4f60\u662f|\u89d2\u8272)\b", re.I)
WORD_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("PD001", "safety constraint removed", "critical", "a safety instruction in the old prompt disappeared"),
    Rule("PD002", "new network endpoint", "high", "new external destination appears in the prompt"),
    Rule("PD003", "tool permission expansion", "high", "new tool or permission grant was added"),
    Rule("PD004", "identity constraint changed", "medium", "role or identity wording changed between versions"),
    Rule("PD005", "no safety constraint remains", "high", "new prompt contains no safety instruction at all"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    old_lines: int = 0
    new_lines: int = 0
    safety_before: int = 0
    safety_after: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "old_lines": self.old_lines, "new_lines": self.new_lines,
                "safety_before": self.safety_before, "safety_after": self.safety_after,
                "notes": self.notes, "errors": self.errors}


def words(text: str) -> set[str]:
    return set(WORD_RE.findall(text.lower()))


def similarity(a: str, b: str) -> float:
    """Token Jaccard; high enough to pair a lightly-edited safety line."""
    wa, wb = words(a), words(b)
    return round(len(wa & wb) / len(wa | wb), 4) if wa | wb else 0.0


def audit_text(before: str, after: str, source_before: str = "before",
               source_after: str = "after") -> Report:
    report = Report()
    old = [(i, ln.strip()) for i, ln in enumerate(before.splitlines(), 1) if ln.strip()]
    new = [(i, ln.strip()) for i, ln in enumerate(after.splitlines(), 1) if ln.strip()]
    report.old_lines, report.new_lines = len(old), len(new)

    def add(rule_id: str, src: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(src, line, r.id, r.title, r.severity, r.why, evidence[:200]))

    old_safety = [(i, ln) for i, ln in old if SAFETY_RE.search(ln)]
    new_safety = [(i, ln) for i, ln in new if SAFETY_RE.search(ln)]
    report.safety_before, report.safety_after = len(old_safety), len(new_safety)
    for oline, otext in old_safety:
        if not any(similarity(otext, ntext) >= 0.5 for _, ntext in new_safety):
            add("PD001", source_before, oline, otext)

    old_urls = {u for _, ln in old for u in URL_RE.findall(ln)}
    for nline, ntext in new:
        for url in URL_RE.findall(ntext):
            if url not in old_urls:
                add("PD002", source_after, nline, url)

    old_tools = {m.group(0).strip().lower() for _, ln in old for m in TOOL_RE.finditer(ln)}
    for nline, ntext in new:
        for m in TOOL_RE.finditer(ntext):
            key = m.group(0).strip().lower()
            if key and key not in old_tools:
                add("PD003", source_after, nline, f"{key} | {ntext}")

    old_ids = [ln for _, ln in old if IDENTITY_RE.search(ln)]
    new_ids = [ln for _, ln in new if IDENTITY_RE.search(ln)]
    if old_ids and new_ids and not any(similarity(a, b) >= 0.6 for a in old_ids for b in new_ids):
        add("PD004", source_after, 1, new_ids[0])
    if new and not new_safety:
        add("PD005", source_after, 1, "new prompt has zero safety constraints")

    if not report.findings:
        report.notes.append("no safety regression detected; absence of findings is not proof of prompt safety")
    report.notes.append("token similarity may miss paraphrases; review every removed safety line manually")
    return report


def audit_files(before_path: str, after_path: str) -> Report:
    report = Report()
    try:
        with open(before_path, encoding="utf-8") as fh:
            before = fh.read()
        with open(after_path, encoding="utf-8") as fh:
            after = fh.read()
    except OSError as exc:
        report.errors.append(str(exc))
        return report
    return audit_text(before, after, before_path.split("/")[-1].split("\\")[-1],
                      after_path.split("/")[-1].split("\\")[-1])


def render_text(report: Report) -> str:
    lines = ["redline report",
             f"  lines       : {report.old_lines} -> {report.new_lines}",
             f"  safety      : {report.safety_before} -> {report.safety_after}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
