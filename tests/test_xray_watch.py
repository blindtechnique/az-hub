"""Exercise release direction and advisory windows without GitHub or credentials."""
from datetime import datetime, timezone
import unittest

from check_xray_upstream import review


class Watch(unittest.TestCase):
    def run_review(self, status, date=None):
        def get(path):
            if path == "releases/latest":
                return {"tag_name": "v1.2.3"}
            if path.startswith("compare/"):
                self.assertRegex(path, r"^compare/[0-9a-f]{40}\.\.\.v1\.2\.3\?")
                return {"status": status}
            self.assertTrue(path.startswith("security-advisories?state=published&"))
            return [{"updated_at": date, "ghsa_id": "GHSA-1234"}] if date else []
        return review(get, datetime(2026, 12, 11, tzinfo=timezone.utc))

    def test_release(self):
        for state in ("identical", "behind"):
            self.assertFalse(self.run_review(state))
        for state in ("ahead", "diverged"):
            self.assertTrue(self.run_review(state))
        with self.assertRaises(ValueError):
            self.run_review("unknown")

    def test_advisory(self):
        self.assertTrue(self.run_review("behind", "2026-12-10T18:12:00Z"))
        self.assertFalse(self.run_review("identical", "2026-10-10T18:12:00Z"))


if __name__ == "__main__":
    unittest.main()
