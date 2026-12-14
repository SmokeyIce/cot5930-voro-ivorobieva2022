"""Deterministic Markdown report rendering.

Counts and ordering are computed here in Python from the structured
findings — never by the LLM — so the report math cannot be hallucinated.
The LLM's job is explanation and prioritization advice on top of this.
"""

from auditor.findings import SEVERITY_ORDER


def _sort_key(finding):
    return (SEVERITY_ORDER.get(finding.get("severity", "info"), 99), finding.get("check_id", ""))


def render_markdown(report, max_evidence_chars=500):
    target = report.get("target", {})
    summary = report.get("summary", {})
    findings = sorted(report.get("findings", []), key=_sort_key)

    lines = [
        "# Linux Security Audit Report",
        "",
        f"- Generated: {report.get('generated_at', 'unknown')}",
        f"- Host: {target.get('hostname', 'unknown')} — {target.get('os', 'unknown')} "
        f"{target.get('os_version', '')} ({target.get('machine', 'unknown')}), "
        f"kernel {target.get('kernel', 'unknown')}",
        "",
        "## Scope",
        "",
    ]
    lines += [f"- {item}" for item in report.get("scope", [])]
    lines += ["", "## Summary", ""]
    lines.append(f"- Total checks recorded: {summary.get('total_checks', 0)}")
    lines.append(f"- By status: {summary.get('by_status', {})}")
    lines.append(
        "- Actionable findings (finding/warning) by severity: "
        f"{summary.get('actionable_by_severity', {})}"
    )
    lines += ["", "## Findings (prioritized)", ""]

    actionable = [f for f in findings if f["status"] in ("finding", "warning", "error")]
    if not actionable:
        lines.append("No actionable findings in the audited scope.")
    for finding in actionable:
        evidence = str(finding.get("evidence", ""))[:max_evidence_chars]
        lines += [
            f"### [{finding['severity']}/{finding['status']}] {finding['title']} (`{finding['check_id']}`)",
            "",
            f"- Evidence: {evidence}",
            f"- Why it matters: {finding.get('explanation', '')}",
            f"- Recommendation: {finding.get('recommendation', '')}",
            f"- Approval required before any change: {finding.get('requires_approval', True)}",
            "",
        ]

    lines += ["## Limitations", ""]
    lines += [f"- {item}" for item in report.get("limitations", [])]
    lines += [
        "",
        "Pass entries and raw tool output are retained in the JSON report "
        "(`python -m auditor.cli` emits JSON by default) for traceability.",
        "",
    ]
    return "\n".join(lines)
