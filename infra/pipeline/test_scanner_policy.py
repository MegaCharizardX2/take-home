from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import scanner_policy
from scanner_policy import ROOT, render


class ScannerPolicyTests(unittest.TestCase):
    def test_exceptions_never_depend_on_the_date(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "infra").mkdir()
            (root / "policy").symlink_to(ROOT / "policy")
            (root / "infra/public-access.tf").symlink_to(ROOT / "infra/public-access.tf")
            self.assertIn("CKV_AZURE_160:", render("checkov.yaml", root))
            trivy = render("trivy.yaml", root)
            self.assertIn("KSV-0113", trivy)
            self.assertNotIn("expired_at", trivy)
            self.assertIn('#trivy:ignore:AZU-0047\nresource "azurerm_network_security_rule" "ingress"',
                          render("public-access.tf", root))
        self.assertFalse(hasattr(scanner_policy, "datetime"))
        self.assertFalse((ROOT / "infra/lab-expiry.txt").exists())

    def test_no_reviewed_policy_or_gate_reads_a_date(self):
        paths = ["infra/pipeline/plan_gate.py", "infra/pipeline/scanner_policy.py", "infra/pipeline/scan-iac.sh",
                 "policy/.trivyignore.yaml", "policy/.checkov.yaml", "infra/main.tf", "infra/automation.tf",
                 "infra/public-access.tf"] + [str(p.relative_to(ROOT)) for p in (ROOT / ".github/workflows").glob("*.yml")]
        for path in paths:
            text = (ROOT / path).read_text()
            with self.subTest(path=path):
                for marker in ("lab-expiry", "LAB_EXPIRY", "expired_at", "date.today", "datetime.now", "exp:"):
                    self.assertNotIn(marker, text)


if __name__ == "__main__":
    unittest.main()
