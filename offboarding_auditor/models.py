from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Optional


@dataclass(frozen=True)
class Separation:
    employee_id: str
    full_name: str
    work_email: str
    department: str
    title: str
    employment_type: str
    last_day: date
    separation_type: str  # voluntary | involuntary | contract_end
    manager_email: str
    exit_interview: str  # completed | scheduled | not_scheduled | not_applicable
    equipment_returned: str  # yes | no | pending | not_applicable


@dataclass(frozen=True)
class AccessRow:
    source: str
    email: str
    employee_id: str
    status: str
    role: str
    last_activity: Optional[date]
    extras: dict = field(default_factory=dict)

    @property
    def is_active(self) -> bool:
        return self.status.lower() in {"active", "enabled", "member", "enrolled", "owner"}

    @property
    def email_key(self) -> str:
        return self.email.strip().lower()


@dataclass(frozen=True)
class Finding:
    severity: str  # critical | high | medium | low | info
    code: str
    employee_id: str
    name: str
    email: str
    source: str
    message: str
    days_after_last_day: Optional[int] = None
    ticket_suggested: bool = False


@dataclass
class AuditResult:
    as_of: date
    separations: list[Separation]
    findings: list[Finding]
    clean: list[Separation] = field(default_factory=list)
