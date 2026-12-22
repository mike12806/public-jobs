"""Tests for scripts/harbor_scan_report.py: python3 -m unittest discover tests"""
import datetime as dt
import importlib.util
import pathlib
import unittest

PATH = pathlib.Path(__file__).parent.parent / "scripts" / "harbor_scan_report.py"
spec = importlib.util.spec_from_file_location("harbor_scan_report", PATH)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

DAY = dt.date(2026, 12, 22)
NOW = dt.datetime(2026, 12, 22, 12, tzinfo=dt.timezone.utc)


def vuln(cve, severity="Critical", fix="2"):
    return {"id": cve, "severity": severity, "fix_version": fix, "package": "p", "version": "1"}


def result(vulns=(), problem=None):
    return {"name": "a/b", "tag": "1", "problem": problem, "vulns": list(vulns)}


def scanned(status="Success", end="2026-12-22T00:10:00.000Z"):
    return {"scan_overview": {"x": {"scan_status": status, "end_time": end}}}


class HarborScanReport(unittest.TestCase):
    def test_parse_image(self):
        self.assertEqual(h.parse_image("h/p/a/b:1"), ("p", "a/b", "1", ""))
        self.assertEqual(h.parse_image("h/p/a/b:1@sha256:c"), ("p", "a/b", "1", "sha256:c"))
        self.assertEqual(h.parse_image("h/p/a@sha256:c"), ("p", "a", "", "sha256:c"))
        self.assertEqual(h.parse_image("h/p/a"), ("p", "a", "latest", ""))

    def test_only_fixable_criticals_and_exploited(self):
        found = h.collect_issues([result([
            vuln("fixable"), vuln("nofix", fix=""), vuln("high", "High"), vuln("kev", "High", "")])], {"kev"})
        self.assertEqual({i for _, i in found}, {"fixable", "kev"})
        self.assertIn("EXPLOITED", found["a/b", "kev"])

    def test_scan_problem(self):
        self.assertIsNone(h.scan_problem(scanned(), NOW))
        self.assertIsNotNone(h.scan_problem(None, NOW))
        self.assertIsNotNone(h.scan_problem({"scan_overview": None}, NOW))
        self.assertIsNotNone(h.scan_problem(scanned("Pending"), NOW))
        self.assertIsNotNone(h.scan_problem(scanned(end="2026-12-17T00:10:00.000Z"), NOW))

    def test_reported_once(self):
        issues = h.collect_issues([result([vuln("c")])], set())
        state, new = h.update_state({}, issues, b"k", DAY)
        self.assertEqual(new, [("a/b", "c")])
        self.assertNotIn("a/b", str(state))
        state, new = h.update_state(state, issues, b"k", DAY + dt.timedelta(1))
        self.assertEqual(new, [])
        # Gone for a week (a CronJob image, say), then back: still not news.
        state, _ = h.update_state(state, {}, b"k", DAY + dt.timedelta(5))
        self.assertEqual(h.update_state(state, issues, b"k", DAY + dt.timedelta(8))[1], [])
        self.assertEqual(h.update_state(state, {}, b"k", DAY + dt.timedelta(60))[0], {})

    def test_unscanned_waits_a_day_and_rearms(self):
        issues = h.collect_issues([result(problem="never scanned")], set())
        state, new = h.update_state({}, issues, b"k", DAY)
        self.assertEqual(new, [])
        state, new = h.update_state(state, issues, b"k", DAY + dt.timedelta(1))
        self.assertEqual(len(new), 1)
        state, new = h.update_state(state, issues, b"k", DAY + dt.timedelta(9))
        self.assertEqual(new, [])
        self.assertEqual(len(h.update_state(state, issues, b"k", DAY + dt.timedelta(10))[1]), 1)

    def test_render(self):
        r = [result([vuln("c"), vuln("n", fix="")])]
        text = h.render([("a/b", "c")], h.collect_issues(r, set()), r, 5, [])
        self.assertIn("1 of the 5 images", text)
        self.assertIn("1 other critical", text)
        self.assertNotIn("Also open", text)


if __name__ == "__main__":
    unittest.main()
