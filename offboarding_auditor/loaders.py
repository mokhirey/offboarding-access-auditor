from __future__ import annotations

import csv
from datetime import date, datetime
from pathlib import Path
from typing import Optional

from .models import AccessRow, Separation


def parse_date(value: str) -> Optional[date]:
    value = (value or "").strip()
    if not value:
        return None
    for fmt in ("%Y-%m-%d", "%m/%d/%Y"):
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized date: {value!r}")


def _rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return [{k: (v or "").strip() for k, v in row.items()} for row in csv.DictReader(handle) if any((v or "").strip() for v in row.values())]


def load_separations(path: Path) -> list[Separation]:
    out = []
    for row in _rows(path):
        last_day = parse_date(row["last_day"])
        if last_day is None:
            raise ValueError(f"Separation {row.get('employee_id')} is missing last_day.")
        out.append(
            Separation(
                employee_id=row["employee_id"],
                full_name=row["full_name"],
                work_email=row["work_email"].lower(),
                department=row.get("department", ""),
                title=row.get("title", ""),
                employment_type=row.get("employment_type", "full_time"),
                last_day=last_day,
                separation_type=row.get("separation_type", "voluntary"),
                manager_email=row.get("manager_email", ""),
                exit_interview=row.get("exit_interview", "not_scheduled"),
                equipment_returned=row.get("equipment_returned", "pending"),
            )
        )
    return out


def load_roster_emails(path: Path) -> set[str]:
    return {row["work_email"].lower() for row in _rows(path) if row.get("work_email")}


def load_idp(path: Path) -> list[AccessRow]:
    rows = []
    for row in _rows(path):
        rows.append(
            AccessRow(
                source="idp_google",
                email=row["email"].lower(),
                employee_id=row.get("employee_id", ""),
                status=row["status"],
                role=row.get("role", "user"),
                last_activity=parse_date(row.get("last_login", "")),
                extras={"admin": row.get("admin", "no")},
            )
        )
    return rows


def load_slack(path: Path) -> list[AccessRow]:
    return [
        AccessRow(
            source="slack",
            email=row["email"].lower(),
            employee_id=row.get("employee_id", ""),
            status=row["status"],
            role=row.get("account_type", "member"),
            last_activity=parse_date(row.get("last_active", "")),
        )
        for row in _rows(path)
    ]


def load_github(path: Path) -> list[AccessRow]:
    return [
        AccessRow(
            source="github",
            email=row["email"].lower(),
            employee_id=row.get("employee_id", ""),
            status=row["status"],
            role=row.get("role", "member"),
            last_activity=parse_date(row.get("last_active", "")),
            extras={"username": row.get("username", "")},
        )
        for row in _rows(path)
    ]


def load_mdm(path: Path) -> list[AccessRow]:
    return [
        AccessRow(
            source="mdm",
            email=row["email"].lower(),
            employee_id=row.get("employee_id", ""),
            status=row["enrollment_status"],
            role="device",
            last_activity=parse_date(row.get("last_checkin", "")),
            extras={
                "device_id": row.get("device_id", ""),
                "returned": row.get("returned", "unknown"),
            },
        )
        for row in _rows(path)
    ]


def load_saas(path: Path) -> list[AccessRow]:
    return [
        AccessRow(
            source=f"saas:{row['system'].lower()}",
            email=row["email"].lower(),
            employee_id=row.get("employee_id", ""),
            status=row["status"],
            role=row.get("role", "user"),
            last_activity=parse_date(row.get("last_active", "")),
            extras={"system": row.get("system", "")},
        )
        for row in _rows(path)
    ]


def load_payroll(path: Path) -> list[AccessRow]:
    return [
        AccessRow(
            source="payroll",
            email=row["email"].lower(),
            employee_id=row.get("employee_id", ""),
            status=row["status"],
            role="payroll",
            last_activity=parse_date(row.get("last_pay_date", "")),
        )
        for row in _rows(path)
    ]
