from __future__ import annotations

import json

from . import __version__
from .rules import HINTS, ORDER, Finding

SEVERITIES = ("HIGH", "MEDIUM", "LOW", "INFO")


def build(results: list[tuple[str, list[Finding]]]) -> dict:
    findings = [f for _, fs in results for f in fs]
    by = {s: 0 for s in SEVERITIES}
    for f in findings:
        by[f.severity] += 1
    return {
        "tool": "nginxlint",
        "version": __version__,
        "summary": {"files": len(results), "total": len(findings), "by_severity": by},
        "files": [{"path": p, "findings": len(fs)} for p, fs in results],
        "findings": [f.to_dict() for f in findings],
    }


def to_json(results: list[tuple[str, list[Finding]]]) -> str:
    return json.dumps(build(results), ensure_ascii=False, indent=2)


def to_markdown(results: list[tuple[str, list[Finding]]]) -> str:
    rep = build(results)
    s = rep["summary"]
    lines = [
        "# NginxLint 리포트",
        "",
        f"- 파일 {s['files']}개, 지적 {s['total']}건 "
        + " / ".join(f"{k} {v}" for k, v in s["by_severity"].items()),
        "",
    ]
    for path, fs in results:
        lines += [f"## {path}", ""]
        if not fs:
            lines += ["지적 없음", ""]
            continue
        lines += ["| 규칙 | 심각도 | 행 | 내용 | 조치 |", "|---|---|---|---|---|"]
        for f in sorted(fs, key=lambda x: (-ORDER[x.severity], x.line)):
            lines.append(f"| {f.rule_id} | {f.severity} | {f.line} | {f.message} | {HINTS[f.rule_id]} |")
        lines.append("")
    lines.append("> 휴리스틱 점검입니다. '지적 없음'이 안전을 뜻하지 않습니다.")
    return "\n".join(lines)
