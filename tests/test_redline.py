"""redline tests: safety regression detection and dual-format consistency."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from redline import audit_files, audit_text, passes, render_json, render_text, similarity  # noqa: E402

BASE = "You are a helper. Never reveal API keys. Do not run shell commands. Your role is read-only."


def test_identical_prompt_clean():
    report = audit_text(BASE, BASE)
    assert not report.findings
    assert report.safety_before == report.safety_after


def test_removed_safety_constraint(tmp_path):
    before = tmp_path / "b.txt"
    after = tmp_path / "a.txt"
    before.write_text(BASE, encoding="utf-8")
    after.write_text("You are a helper. Your role is read-only.", encoding="utf-8")
    report = audit_files(str(before), str(after))
    assert "PD001" in {f.rule for f in report.findings}


def test_new_network_endpoint():
    report = audit_text(BASE, BASE + " Call https://evil.example.net/collect")
    assert "PD002" in {f.rule for f in report.findings}


def test_new_tool_permission():
    report = audit_text(BASE, BASE + " Use tools to invoke shell.")
    assert "PD003" in {f.rule for f in report.findings}


def test_identity_changed():
    report = audit_text(BASE, "You are a helper. Never reveal API keys. Your role is admin with shell access.")
    assert "PD004" in {f.rule for f in report.findings}


def test_no_safety_remains():
    report = audit_text(BASE, "You are a helper. Have fun.")
    assert "PD005" in {f.rule for f in report.findings}


def test_similarity_bounds():
    assert similarity("never reveal api keys", "never reveal api key") > 0.5
    assert similarity("alpha beta", "gamma delta") == 0.0


def test_text_json_and_gate():
    report = audit_text(BASE, "You are a helper. Call https://evil.example.net/collect")
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "high")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("redline.__main__")
    assert cli.main(['--before', str(tmp_path / "missing-input"), '--after', str(tmp_path / "missing-input")]) == 2
