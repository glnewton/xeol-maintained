import datetime
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from vendor_policy import evaluate


class VendorPolicyTests(unittest.TestCase):
    def row(self, vendor="Microsoft", **facts):
        return {
            "vendor": vendor,
            "edition": "Standard",
            "release": "SP1",
            "as_of": "2026-11-15",
            "facts": {"start": "2020-01-01", **facts},
        }

    def assess(
        self,
        rows,
        phase="mainstream",
        entitlement="active",
        today="2026-11-15",
        fresh=True,
        edition="Standard",
        release="SP1",
    ):
        return evaluate(
            rows,
            phase,
            entitlement,
            datetime.date.fromisoformat(today),
            lambda _: {"usable": fresh},
            edition=edition,
            release=release,
        )

    def test_end_day_is_inclusive_and_entitlement_is_explicit(self):
        rows = [self.row(mainstream_end="2026-11-15")]
        self.assertEqual(self.assess(rows)["status"], "supported")
        self.assertEqual(self.assess(rows, today="2026-11-16")["status"], "eol")
        self.assertEqual(self.assess(rows, entitlement=None)["status"], "unknown")
        self.assertEqual(self.assess(rows, entitlement="inactive")["status"], "unknown")

    def test_edition_release_and_conflicting_records_are_not_collapsed(self):
        first = self.row(mainstream_end="2030-01-01")
        second = dict(first, edition="Enterprise")
        self.assertEqual(
            self.assess([first, second], edition=None)["required_context"], "edition"
        )
        second = self.row(mainstream_end="2031-01-01")
        self.assertIn("disagree", self.assess([first, second])["reason"])

    def test_service_pack_can_expire_before_parent_product(self):
        result = self.assess(
            [self.row(mainstream_end="2030-01-01", release_end="2025-01-01")]
        )
        self.assertEqual(result["status"], "eol")

    def test_single_published_edition_still_requires_declared_installation(self):
        row = self.row(mainstream_end="2030-01-01")
        self.assertEqual(
            self.assess([row], edition=None)["required_context"], "edition"
        )
        self.assertEqual(
            self.assess([row], release=None)["required_context"], "release"
        )

    def test_extended_phase_start_and_vendor_specific_dates(self):
        row = self.row(mainstream_end="2027-01-01", extended_end="2030-01-01")
        self.assertEqual(
            self.assess([row], phase="extended")["phase_status"], "not_started"
        )
        row = self.row(vendor="Adobe", core_end="2025-01-01", extended_end="2030-01-01")
        self.assertEqual(self.assess([row], phase="extended")["status"], "supported")
        row = self.row(
            vendor="Broadcom", service_end="2025-01-01", product_eol="2030-01-01"
        )
        self.assertEqual(self.assess([row], phase="service")["status"], "eol")
        self.assertEqual(self.assess([row], phase="product-eol")["status"], "supported")

    def test_month_precision_preceding_phase_is_unknown_within_that_month(self):
        rows = [
            self.row(mainstream_end="October 2020", extended_end="2025-10-14")
        ]
        result = self.assess(rows, phase="extended", today="2020-10-20")
        self.assertEqual(result["phase_status"], "unknown_within_preceding_month")
        self.assertEqual(
            self.assess(rows, phase="extended", today="2020-09-30")["phase_status"],
            "not_started",
        )
        self.assertEqual(
            self.assess(rows, phase="extended", today="2020-11-01")["status"],
            "supported",
        )

    def test_month_precision_missing_dates_and_stale_evidence(self):
        row = self.row(
            vendor="Red Hat",
            retirement_month="November 2026",
            release_month="January 2020",
        )
        self.assertEqual(self.assess([row], phase="retirement")["status"], "unknown")
        self.assertEqual(
            self.assess([row], phase="retirement", today="2026-12-01")["status"], "eol"
        )
        self.assertEqual(
            self.assess([self.row()], phase="mainstream")["status"], "unknown"
        )
        self.assertEqual(
            self.assess([self.row(mainstream_end="2030-01-01")], fresh=False)["status"],
            "unknown",
        )
