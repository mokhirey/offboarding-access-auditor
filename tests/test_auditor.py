from __future__ import annotations

import tempfile
import unittest
from datetime import date
from pathlib import Path

from offboarding_auditor.cli import load_all
from offboarding_auditor.engine import run_audit
from offboarding_auditor.report import write_outputs

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
AS_OF = date(2026, 1, 9)


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        seps, roster, access = load_all(DATA)
        cls.result = run_audit(seps, roster, access, AS_OF)
        cls.by_person = {}
        for f in cls.result.findings:
            cls.by_person.setdefault(f.email, []).append(f)

    def test_nina_is_clean(self):
        emails = {s.work_email for s in self.result.clean}
        self.assertIn("nina.volkova@fake-cedar.example", emails)
        self.assertFalse(any(f.email == "nina.volkova@fake-cedar.example" for f in self.result.findings))

    def test_omar_idp_and_github_owner_are_critical(self):
        findings = self.by_person["omar.haddad@fake-cedar.example"]
        sources = {(f.source, f.severity, f.code) for f in findings}
        self.assertIn(("idp_google", "critical", "access_still_active"), sources)
        self.assertIn(("github", "critical", "access_still_active"), sources)
        self.assertTrue(any(f.source == "saas:jira" and f.severity == "critical" for f in findings))

    def test_leah_slack_and_saas_leftovers(self):
        findings = self.by_person["leah.kim@fake-cedar.example"]
        by_source = {f.source: f for f in findings}
        self.assertEqual(by_source["slack"].severity, "high")
        self.assertEqual(by_source["saas:salesforce"].severity, "medium")
        self.assertEqual(by_source["saas:notion"].severity, "medium")

    def test_theo_device_still_enrolled(self):
        findings = self.by_person["theo.brooks@fake-cedar.example"]
        codes = {f.code for f in findings}
        self.assertIn("access_still_active", codes)
        self.assertIn("device_not_returned", codes)
        self.assertTrue(all(f.severity == "high" for f in findings))
        # Contractors should not be flagged for a missing exit interview.
        self.assertNotIn("exit_interview_missing", codes)

    def test_maya_privileged_salesforce_and_missing_exit_interview(self):
        findings = self.by_person["maya.chen@fake-cedar.example"]
        codes = {f.code: f for f in findings}
        self.assertEqual(codes["access_still_active"].severity, "critical")
        self.assertEqual(codes["access_still_active"].source, "saas:salesforce")
        self.assertEqual(codes["exit_interview_missing"].severity, "medium")

    def test_jonah_payroll_left_open(self):
        findings = self.by_person["jonah.reeves@fake-cedar.example"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].source, "payroll")
        self.assertEqual(findings[0].severity, "medium")
        self.assertGreater(findings[0].days_after_last_day, 14)

    def test_ghost_account_across_systems(self):
        ghosts = [f for f in self.result.findings if f.code == "ghost_account"]
        sources = {f.source for f in ghosts}
        self.assertEqual(ghosts[0].email, "zoe.ghost@fake-cedar.example")
        self.assertTrue({"idp_google", "slack", "github"} <= sources)
        self.assertTrue(all(f.severity == "high" for f in ghosts))

    def test_current_employees_are_not_flagged(self):
        flagged = {f.email for f in self.result.findings}
        self.assertNotIn("priya.shah@fake-cedar.example", flagged)
        self.assertNotIn("alex.chen@fake-cedar.example", flagged)

    def test_writes_report_and_tickets(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = write_outputs(self.result, Path(tmp))
            report = (out / "audit_report.md").read_text(encoding="utf-8")
            self.assertIn("Omar Haddad", report)
            self.assertIn("ghost_account", report)
            self.assertIn("Nina Volkova", report)
            tickets = (out / "revocation_tickets.md").read_text(encoding="utf-8")
            self.assertIn("omar.haddad@fake-cedar.example", tickets)
            self.assertTrue((out / "findings.csv").exists())


if __name__ == "__main__":
    unittest.main()
