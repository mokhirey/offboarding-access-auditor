from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from .models import AuditResult

BANNER = (
    "SYNTHETIC / FAKE DATA unless you pointed this tool at real exports. "
    "This report is a draft audit, not proof of a production incident."
)


def render_report(result: AuditResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    lines = [
        "# Offboarding access audit",
        "",
        f"_{BANNER}_",
        "",
        f"As of {result.as_of.isoformat()}.",
        f"{len(result.separations)} separation(s) reviewed, {len(result.findings)} finding(s).",
        "",
        "## Severity rollup",
        "",
        f"- Critical: {counts.get('critical', 0)}",
        f"- High: {counts.get('high', 0)}",
        f"- Medium: {counts.get('medium', 0)}",
        f"- Low: {counts.get('low', 0)}",
        "",
        "## Findings",
        "",
    ]
    if not result.findings:
        lines.append("_No findings. Every reviewed separation looks clean on these exports._")
        lines.append("")
    else:
        lines += [
            "| Severity | Code | Name | Source | Days after last day | Message |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for f in result.findings:
            days = "" if f.days_after_last_day is None else str(f.days_after_last_day)
            msg = f.message.replace("|", "/")
            lines.append(
                f"| {f.severity} | `{f.code}` | {f.name} | {f.source} | {days or '—'} | {msg} |"
            )
        lines.append("")

    if result.clean:
        lines += ["## Clean separations (no findings on these exports)", ""]
        for sep in result.clean:
            lines.append(f"- {sep.full_name} ({sep.employee_id}), last day {sep.last_day.isoformat()}")
        lines.append("")

    lines += [
        "## How to read this",
        "",
        "Critical usually means identity or source-control access still open after the last day, or a privileged role left in place. "
        "High covers Slack, devices still checking in, and accounts that do not belong to anyone on the roster. "
        "Medium covers remaining SaaS access, payroll left open past a short final-pay window, and a missing exit interview.",
        "",
    ]
    return "\n".join(lines)


def render_tickets(result: AuditResult) -> str:
    tickets = [f for f in result.findings if f.ticket_suggested]
    lines = [
        "# Draft revocation tickets",
        "",
        f"_{BANNER}_",
        "",
        "These are drafts. Confirm the last day and the account before anyone revokes access.",
        "",
    ]
    if not tickets:
        lines.append("_No revocation tickets suggested._")
        lines.append("")
        return "\n".join(lines)

    for i, f in enumerate(tickets, start=1):
        lines += [
            f"## Ticket {i}: {f.code} — {f.email} ({f.source})",
            "",
            f"- Severity: {f.severity}",
            f"- Employee: {f.name} ({f.employee_id})",
            f"- Source: {f.source}",
            f"- Days after last day: {f.days_after_last_day if f.days_after_last_day is not None else 'n/a'}",
            f"- Summary: {f.message}",
            "- Requested action: Confirm the last day, revoke or suspend the account, and reply with a timestamp.",
            "",
        ]
    return "\n".join(lines)


def write_outputs(result: AuditResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "audit_report.md").write_text(render_report(result), encoding="utf-8")
    (output_dir / "revocation_tickets.md").write_text(render_tickets(result), encoding="utf-8")
    path = output_dir / "findings.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "severity", "code", "employee_id", "name", "email",
                "source", "days_after_last_day", "ticket_suggested", "message",
            ],
        )
        writer.writeheader()
        for f in result.findings:
            writer.writerow(
                {
                    "severity": f.severity,
                    "code": f.code,
                    "employee_id": f.employee_id,
                    "name": f.name,
                    "email": f.email,
                    "source": f.source,
                    "days_after_last_day": f.days_after_last_day if f.days_after_last_day is not None else "",
                    "ticket_suggested": "yes" if f.ticket_suggested else "no",
                    "message": f.message,
                }
            )
    (output_dir / "README.txt").write_text(BANNER + "\n\nOpen audit_report.md first.\n", encoding="utf-8")
    return output_dir
