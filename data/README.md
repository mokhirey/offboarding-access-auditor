# Sample data

Every file in this folder is **synthetic**. The company domain `fake-cedar.example`, the people, and the devices are made up for a local demo.

The exports mimic what you would pull for a real offboarding audit:

- `fake_separations.csv` — people whose last day has passed
- `fake_current_roster.csv` — people who should still have access
- `fake_idp_users.csv` — Google Workspace / IdP style export
- `fake_slack_members.csv`
- `fake_github_members.csv`
- `fake_mdm_devices.csv`
- `fake_saas_access.csv` — Notion, Jira, Salesforce, QuickBooks
- `fake_payroll_status.csv`

A few rows are intentionally messy (leftover admin access, a device still checking in, a ghost account) so the auditor has something to flag.

Do not commit real access exports to a public repo.
