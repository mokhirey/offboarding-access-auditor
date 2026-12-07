from __future__ import annotations

import argparse
import sys
from datetime import date, datetime
from pathlib import Path

from .engine import run_audit
from .loaders import (
    load_github,
    load_idp,
    load_mdm,
    load_payroll,
    load_roster_emails,
    load_saas,
    load_separations,
    load_slack,
)
from .report import write_outputs

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DATA = PACKAGE_ROOT / "data"
DEFAULT_OUTPUT = PACKAGE_ROOT / "output"


def _parse_date(value: str) -> date:
    return datetime.strptime(value, "%Y-%m-%d").date()


def load_all(data_dir: Path):
    separations = load_separations(data_dir / "fake_separations.csv")
    roster = load_roster_emails(data_dir / "fake_current_roster.csv")
    access = (
        load_idp(data_dir / "fake_idp_users.csv")
        + load_slack(data_dir / "fake_slack_members.csv")
        + load_github(data_dir / "fake_github_members.csv")
        + load_mdm(data_dir / "fake_mdm_devices.csv")
        + load_saas(data_dir / "fake_saas_access.csv")
        + load_payroll(data_dir / "fake_payroll_status.csv")
    )
    return separations, roster, access


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit leftover access and offboarding process gaps against system exports.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser("run", help="Audit exports in a data folder.")
    run_p.add_argument("--data", type=Path, default=DATA, help="Folder of CSV exports.")
    run_p.add_argument("--output", "-o", type=Path, default=DEFAULT_OUTPUT)
    run_p.add_argument("--as-of", type=_parse_date, default=None)
    sub.add_parser("demo", help="Run the bundled synthetic sample.")
    return parser


def _execute(data_dir: Path, output: Path, as_of: date) -> int:
    if not data_dir.exists():
        print(f"Data folder not found: {data_dir}", file=sys.stderr)
        return 1
    separations, roster, access = load_all(data_dir)
    result = run_audit(separations, roster, access, as_of)
    write_outputs(result, output)
    counts: dict[str, int] = {}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print(f"Reviewed {len(separations)} separation(s) and {len(access)} access row(s) as of {as_of.isoformat()}.")
    print(f"Findings: {len(result.findings)} {counts}")
    print(f"Clean separations: {len(result.clean)}")
    print(f"Wrote {output / 'audit_report.md'}")
    for f in result.findings:
        if f.severity in {"critical", "high"}:
            print(f"  - [{f.severity}] {f.code} {f.email} @ {f.source}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return _execute(DATA, DEFAULT_OUTPUT, date(2026, 1, 9))
    as_of = args.as_of or date.today()
    return _execute(args.data, args.output, as_of)


if __name__ == "__main__":
    raise SystemExit(main())
