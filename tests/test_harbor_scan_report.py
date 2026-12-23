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

    def test_images_in_use(self):
        spec = {"containers": [{"image": "a:1"}]}
        pods = [{"metadata": {"namespace": n}, "spec": s} for n, s in (
            ("x", spec), ("y", {**spec, "initContainers": [{"image": "b:1"}]}))]
        cron = {"metadata": {"namespace": "z"}, "spec": {"jobTemplate": {"spec": {"template": {"spec": spec}}}}}
        self.assertEqual(h.images_in_use(pods, [cron]), {"a:1": {"x", "y", "z"}, "b:1": {"y"}})

    def test_overview(self):
        def image(name, app, *vulns, problem=None):
            return {**result(vulns, problem), "name": name, "apps": {app}}
        r = [image("one", "big", vuln("c1"), vuln("c2"), vuln("nofix", fix="")),
             image("two", "big", vuln("c1"), vuln("c2")),
             image("three", "small", vuln("kev", "High", "")),
             image("four", "lost", problem="never scanned")]
        text = h.render_overview(h.collect_issues(r, {"kev"}), r, {"kev"}, 4, ["a note"])
        self.assertIn("6 open issues", text)
        # The same outdated package in two images is one entry.
        self.assertIn("big (2)\n  - p 1, fixed in 2\n      c1, c2\n      in one:1\n      in two:1\n", text)
        self.assertEqual(text.count("p 1, fixed in 2"), 1)
        # Exploited first, on its own and in the list of apps.
        self.assertLess(text.index("Known to be exploited"), text.index("By app"))
        self.assertLess(text.index("small (1)"), text.index("big (2)"))
        self.assertIn("p 1, no fix yet", text)
        self.assertIn("never scanned", text)
        self.assertIn("1 other critical", text)
        self.assertIn("a note", text)

    def test_overview_with_nothing_open(self):
        text = h.render_overview({}, [{**result(), "apps": {"x"}}], set(), 1, [])
        self.assertIn("0 open issues", text)
        self.assertNotIn("By app", text)
        self.assertNotIn("exploited in the wild", text)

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

    def test_image_name(self):
        self.assertEqual(h.image_name("quay.io/a/b:v1"), "quay.io/a/b")
        self.assertEqual(h.image_name("h:5000/a/b"), "h:5000/a/b")
        self.assertEqual(h.image_name("a/b:v1@sha256:c"), "a/b")

    def test_parse_trivy(self):
        report = {"Results": [{"Target": "os"}, {"Vulnerabilities": [
            {"VulnerabilityID": "c", "Severity": "CRITICAL", "PkgName": "p", "InstalledVersion": "1", "FixedVersion": "2"},
            {"VulnerabilityID": "n", "Severity": "CRITICAL", "PkgName": "p", "InstalledVersion": "1"}]}]}
        self.assertEqual(h.parse_trivy({}), [])
        found = h.collect_issues([result(h.parse_trivy(report))], set())
        self.assertEqual({i for _, i in found}, {"c"})

    def test_render(self):
        r = [result([vuln("c"), vuln("n", fix="")])]
        text = h.render([("a/b", "c")], h.collect_issues(r, set()), r, 1, [])
        self.assertIn("All 1 images the cluster runs: 1 through Harbor, 0 pulled directly", text)
        self.assertIn("1 other critical", text)
        self.assertNotIn("Also open", text)


if __name__ == "__main__":
    unittest.main()
