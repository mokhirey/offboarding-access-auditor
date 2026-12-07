from __future__ import annotations

from datetime import date

from .models import AccessRow, AuditResult, Finding, Separation

# Systems where leftover access is treated as a security issue, not just clutter.
CRITICAL_SOURCES = {"idp_google", "github"}
HIGH_SOURCES = {"slack", "mdm"}
PRIVILEGED_ROLES = {
    "owner",
    "admin",
    "super_admin",
    "super admin",
    "system administrator",
    "system_admin",
    "org_owner",
    "hris_admin",
    "billing_admin",
}


def _days_after(last_day: date, as_of: date) -> int:
    return (as_of - last_day).days


def _is_privileged(row: AccessRow) -> bool:
    role = (row.role or "").lower().replace("-", "_")
    if role in PRIVILEGED_ROLES:
        return True
    if (row.extras.get("admin") or "").lower() in {"yes", "true", "1"}:
        return True
    return False


def _index_by_email(rows: list[AccessRow]) -> dict[str, list[AccessRow]]:
    out: dict[str, list[AccessRow]] = {}
    for row in rows:
        out.setdefault(row.email_key, []).append(row)
    return out


def audit_access_for_hire(
    sep: Separation,
    rows: list[AccessRow],
    as_of: date,
) -> list[Finding]:
    findings: list[Finding] = []
    days = _days_after(sep.last_day, as_of)
    if days < 0:
        # Future last day — only flag if something looks premature? Skip access SLA.
        return findings

    for row in rows:
        if not row.is_active:
            continue
        privileged = _is_privileged(row)
        if row.source in CRITICAL_SOURCES or privileged:
            severity = "critical"
        elif row.source in HIGH_SOURCES or row.source.startswith("saas:"):
            severity = "high" if privileged or row.source in HIGH_SOURCES else "medium"
        elif row.source == "payroll":
            # Payroll can stay "active" through the final pay cycle. Flag after 14 days.
            if days <= 14:
                continue
            severity = "medium"
        else:
            severity = "medium"

        who = row.extras.get("device_id") or row.extras.get("username") or row.role
        findings.append(
            Finding(
                severity=severity,
                code="access_still_active",
                employee_id=sep.employee_id,
                name=sep.full_name,
                email=sep.work_email,
                source=row.source,
                message=(
                    f"{sep.full_name}'s {row.source} access is still {row.status}"
                    + (f" with privileged role '{row.role}'" if privileged else f" (role: {row.role})")
                    + (f" [{who}]" if who and who != row.role else "")
                    + f", {days} day(s) after last day {sep.last_day.isoformat()}."
                ),
                days_after_last_day=days,
                ticket_suggested=True,
            )
        )
    return findings


def audit_process(sep: Separation, mdm_rows: list[AccessRow], as_of: date) -> list[Finding]:
    findings: list[Finding] = []
    days = _days_after(sep.last_day, as_of)
    if days < 0:
        return findings

    if sep.employment_type.lower() not in {"contractor", "contract"}:
        if sep.exit_interview.lower() in {"not_scheduled", "", "missing"}:
            findings.append(
                Finding(
                    severity="medium",
                    code="exit_interview_missing",
                    employee_id=sep.employee_id,
                    name=sep.full_name,
                    email=sep.work_email,
                    source="people_process",
                    message=f"No exit interview scheduled or completed for {sep.full_name} (last day {sep.last_day.isoformat()}).",
                    days_after_last_day=days,
                    ticket_suggested=False,
                )
            )

    device_returned = sep.equipment_returned.lower()
    still_enrolled = [r for r in mdm_rows if r.is_active]
    if device_returned in {"no", "pending"} or still_enrolled:
        # Avoid double-counting if access_still_active already covers enrolled devices;
        # still flag the process gap when HR says it is not returned.
        if device_returned in {"no", "pending"}:
            findings.append(
                Finding(
                    severity="high",
                    code="device_not_returned",
                    employee_id=sep.employee_id,
                    name=sep.full_name,
                    email=sep.work_email,
                    source="mdm",
                    message=(
                        f"Equipment for {sep.full_name} is marked '{sep.equipment_returned}'"
                        + (f"; {len(still_enrolled)} device(s) still enrolled." if still_enrolled else ".")
                    ),
                    days_after_last_day=days,
                    ticket_suggested=True,
                )
            )
    return findings


def find_ghosts(
    access_rows: list[AccessRow],
    known_emails: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for row in access_rows:
        if not row.is_active:
            continue
        if row.email_key in known_emails:
            continue
        key = (row.email_key, row.source)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Finding(
                severity="high",
                code="ghost_account",
                employee_id=row.employee_id or "UNKNOWN",
                name="(not on roster or separations)",
                email=row.email_key,
                source=row.source,
                message=(
                    f"Active {row.source} account {row.email_key} "
                    f"(role: {row.role}) does not appear on the current roster or the separations list."
                ),
                ticket_suggested=True,
            )
        )
    return findings


def run_audit(
    separations: list[Separation],
    roster_emails: set[str],
    access: list[AccessRow],
    as_of: date,
) -> AuditResult:
    by_email = _index_by_email(access)
    findings: list[Finding] = []
    clean: list[Separation] = []

    sep_emails = {s.work_email for s in separations}
    known = {e.lower() for e in roster_emails} | sep_emails

    for sep in separations:
        rows = by_email.get(sep.work_email, [])
        mdm_rows = [r for r in rows if r.source == "mdm"]
        person_findings = audit_access_for_hire(sep, rows, as_of) + audit_process(sep, mdm_rows, as_of)
        findings.extend(person_findings)
        if not person_findings:
            clean.append(sep)

    findings.extend(find_ghosts(access, known))
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (severity_order.get(f.severity, 9), f.source, f.email))
    return AuditResult(as_of=as_of, separations=separations, findings=findings, clean=clean)
