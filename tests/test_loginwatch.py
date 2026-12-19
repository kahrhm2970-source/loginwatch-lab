import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import loginwatch as lw  # noqa: E402

T0 = datetime(2026, 12, 19, 8, 0, 0)


def ev(sec, user, ip, ok, line=0):
    return lw.Event(line, T0 + timedelta(seconds=sec), user, ip, ok)


def write_csv(text):
    fd, path = tempfile.mkstemp(suffix=".csv")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


class DetectTests(unittest.TestCase):
    def rules(self, events, **kw):
        return [a["rule"] for a in lw.detect(sorted(events, key=lambda e: e.time), **kw)]

    def test_brute_force_threshold(self):
        five = [ev(i * 30, "admin", "203.0.113.5", False) for i in range(5)]
        self.assertEqual(self.rules(five), ["brute_force"])
        self.assertEqual(self.rules(five[:4]), [])

    def test_brute_force_outside_window_is_ignored(self):
        spread = [ev(i * 200, "admin", "203.0.113.5", False) for i in range(5)]  # 800s apart overall
        self.assertEqual(self.rules(spread), [])

    def test_password_spray(self):
        evs = [ev(i * 20, u, "198.51.100.7", False) for i, u in enumerate("abcd")]
        self.assertEqual(self.rules(evs), ["password_spray"])

    def test_success_after_failures_any_ip(self):
        evs = [ev(0, "lina", "203.0.113.1", False), ev(10, "lina", "203.0.113.2", False),
               ev(20, "lina", "203.0.113.1", False), ev(30, "lina", "192.0.2.4", True)]
        alerts = lw.detect(evs)
        self.assertEqual([a["rule"] for a in alerts], ["success_after_failures"])
        self.assertEqual(alerts[0]["failure_ips"], ["203.0.113.1", "203.0.113.2"])

    def test_success_resets_counter(self):
        evs = [ev(0, "u", "192.0.2.1", False), ev(5, "u", "192.0.2.1", True),
               ev(10, "u", "192.0.2.1", False), ev(15, "u", "192.0.2.1", False),
               ev(20, "u", "192.0.2.1", True)]
        self.assertEqual(self.rules(evs), [])

    def test_ids_and_mitre(self):
        evs = [ev(i * 10, "admin", "203.0.113.5", False) for i in range(6)]
        a = lw.detect(evs)[0]
        self.assertEqual(a["id"], "ALERT-001")
        self.assertIn("T1110.001", a["mitre_attack"])


class InputTests(unittest.TestCase):
    def load(self, text):
        path = write_csv(text)
        self.addCleanup(os.remove, path)
        return lw.load_events(path)

    def test_valid_file_with_bom(self):
        evs = self.load("\ufefftimestamp,username,source_ip,result\n2026-12-19T08:00:00,Sara,192.0.2.1,SUCCESS\n")
        self.assertEqual(evs[0].user, "sara")
        self.assertTrue(evs[0].success)

    def test_rejects_bad_header(self):
        with self.assertRaises(lw.InputError):
            self.load("time,user,ip,result\n")

    def test_rejects_bad_ip_result_user_time(self):
        hdr = "timestamp,username,source_ip,result\n"
        for row in ["2026-12-19T08:00:00,sara,999.1.1.1,success",
                    "2026-12-19T08:00:00,sara,192.0.2.1,maybe",
                    "2026-12-19T08:00:00,sa ra,192.0.2.1,success",
                    "yesterday,sara,192.0.2.1,success",
                    "2026-12-19T08:00:00+03:00,sara,192.0.2.1,success",
                    "2026-12-19T08:00:00,sara,192.0.2.1"]:
            with self.subTest(row=row), self.assertRaises(lw.InputError):
                self.load(hdr + row + "\n")

    def test_rejects_empty(self):
        with self.assertRaises(lw.InputError):
            self.load("timestamp,username,source_ip,result\n")


class CliTests(unittest.TestCase):
    def test_example_end_to_end(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as out:
            code = lw.main([os.path.join(here, "examples", "auth_log.csv"), "--out", out])
            self.assertEqual(code, 1)
            with open(os.path.join(out, "report.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(sorted(a["rule"] for a in report["alerts"]),
                             ["brute_force", "password_spray", "success_after_failures"])
            with open(os.path.join(out, "report.html"), encoding="utf-8") as fh:
                self.assertIn("LoginWatch Lab report", fh.read())

    def test_html_is_escaped(self):
        report = lw.build_report([ev(0, "u", "192.0.2.1", False)], [], {})
        report["notice"] = "<script>x</script>"
        self.assertNotIn("<script>", lw.render_html(report))

    def test_error_exit_code(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(lw.main([os.path.join(out, "missing.csv"), "--out", out]), 2)


if __name__ == "__main__":
    unittest.main()
