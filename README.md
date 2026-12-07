# Offboarding access auditor

A Python auditor that compares a separations list to access exports (identity provider, Slack, GitHub, MDM, a few SaaS apps, and payroll) and tells you what is still open after someone's last day.

All files in `data/` are fake. This tool only reads CSVs you give it. It does not log into anything or revoke access on its own.

## Problem

The hard part of offboarding is not writing the checklist. It is noticing the one GitHub owner seat, Salesforce admin, or laptop that is still checking in a week later.

A real revocation should happen in the identity provider and the HRIS. This repo is the audit step I want after that — a second pass across the exports, so leftovers do not sit quietly.

## What it does

A local command that:

- Loads a separations file plus the current roster and a stack of system exports
- Flags accounts that are still active after the last day, with stricter severity for identity, source control, and privileged roles
- Flags devices that are still enrolled or marked as not returned
- Flags a missing exit interview (skipped for contractors)
- Flags payroll that is still "active" more than 14 days after the last day, long enough that a final paycheck should have landed
- Looks for ghost accounts: an active user who is not on the current roster and not on the separations list
- Writes a markdown audit report, a findings CSV, and draft revocation tickets for a human to review

It will not disable an account. That is intentional.

Severity, in short:

- **Critical** — identity or GitHub still open, or any leftover privileged role (org owner, system admin, IdP admin)
- **High** — Slack still active, a device still enrolled or not returned, or an account that belongs to nobody on the roster
- **Medium** — remaining ordinary SaaS access, payroll left open past the final-pay window, or a missing exit interview

## How to run

Python 3.11+, no third-party packages.

```bash
cd offboarding-access-auditor

# Bundled synthetic demo (as of 2026-01-09)
python3 -m offboarding_auditor demo

python3 -m offboarding_auditor run --data data --output output --as-of 2026-01-09

python3 -m unittest discover -s tests -v
```

Open `output/audit_report.md` first, then `output/revocation_tickets.md`.

If you swap in real exports, keep them out of git and match the column names in `data/README.md`.

## Result

I ran the demo against six fake separations and a handful of system exports. This is what the tool actually flagged — not a claim about any real company:

- Nina Volkova comes through clean: access revoked, device returned, exit interview done
- Omar Haddad still has an active IdP admin account, a GitHub org owner seat, and Jira admin — all critical
- Leah Kim still has Slack, Salesforce, and Notion access
- Theo Brooks (contractor) has a laptop still enrolled in MDM and marked pending return
- Maya Chen still has a Salesforce system admin seat, and no exit interview has been scheduled
- Jonah Reeves left in mid-November but payroll is still marked active
- `zoe.ghost@fake-cedar.example` shows up in the IdP, Slack, and GitHub, and on neither the roster nor the separations list

The report also writes a draft ticket for each leftover so IT or People can close it with a timestamp.
