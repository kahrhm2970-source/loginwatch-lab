"""LoginWatch Lab: offline detection of suspicious login patterns in a CSV log.

Educational portfolio project. Standard library only. Reads a CSV of
authentication events and reports three patterns:

  brute_force            many failures for one user from one source IP
  password_spray         one source IP failing against many different users
  success_after_failures a successful login shortly after repeated failures

Exit codes: 0 = no alerts, 1 = alerts found (reports written), 2 = error.
"""
from __future__ import annotations

import argparse
import csv
import html
import io
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

HEADER = ["timestamp", "username", "source_ip", "result"]
MAX_BYTES = 1_048_576
MAX_ROWS = 10_000
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SEVERITY_ORDER = {"high": 0, "medium": 1}

MITRE = {
    "brute_force": "T1110.001 Password Guessing",
    "password_spray": "T1110.003 Password Spraying",
    "success_after_failures": "T1110 Brute Force → possible T1078 Valid Accounts",
}


class InputError(ValueError):
    """Raised when the input file cannot be trusted as a whole."""


@dataclass(frozen=True)
class Event:
    line: int
    time: datetime
    user: str
    ip: str
    success: bool


def parse_time(value: str, line: int) -> datetime:
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        raise InputError(f"line {line}: invalid timestamp (use ISO 8601, e.g. 2026-12-19T08:00:05)")
    if t.tzinfo is not None:
        raise InputError(f"line {line}: timestamps must not include a time zone; use one local clock for the whole file")
    return t


def load_events(path: str) -> list[Event]:
    try:
        size = os.path.getsize(path)
        if size > MAX_BYTES:
            raise InputError(f"file larger than {MAX_BYTES} bytes")
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise InputError(f"cannot read input: {exc.strerror}")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("file is not valid UTF-8")

    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = next(reader)
    except StopIteration:
        raise InputError("file is empty")
    if [h.strip().lower() for h in header] != HEADER:
        raise InputError("header must be exactly: " + ",".join(HEADER))

    events: list[Event] = []
    for row in reader:
        line = reader.line_num
        if not row or all(not c.strip() for c in row):
            continue
        if len(row) != 4:
            raise InputError(f"line {line}: expected 4 columns, got {len(row)}")
        ts, user, ip, result = (c.strip() for c in row)
        if not USER_RE.match(user):
            raise InputError(f"line {line}: username must be 1-64 chars of A-Z a-z 0-9 . _ -")
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise InputError(f"line {line}: invalid source_ip")
        result = result.lower()
        if result not in ("success", "failure"):
            raise InputError(f"line {line}: result must be success or failure")
        events.append(Event(line, parse_time(ts, line), user.lower(), ip, result == "success"))
        if len(events) > MAX_ROWS:
            raise InputError(f"more than {MAX_ROWS} events")
    if not events:
        raise InputError("no events found")
    events.sort(key=lambda e: (e.time, e.line))
    return events


def _fmt(t: datetime) -> str:
    return t.isoformat(timespec="seconds")


def detect(events: list[Event], window_min: int = 10, brute: int = 5,
           spray_users: int = 4, prior_fail: int = 3) -> list[dict]:
    window = timedelta(minutes=window_min)
    alerts: list[dict] = []
    failures = [e for e in events if not e.success]

    # 1) brute force: peak failures for (user, ip) inside any window
    by_pair: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in failures:
        by_pair[(e.user, e.ip)].append(e)
    for (user, ip), evs in sorted(by_pair.items()):
        best, best_span, q = 0, None, deque()
        for e in evs:
            q.append(e)
            while e.time - q[0].time > window:
                q.popleft()
            if len(q) > best:
                best, best_span = len(q), (q[0].time, e.time)
        if best >= brute:
            alerts.append({
                "rule": "brute_force", "severity": "medium", "user": user, "source_ip": ip,
                "count": best, "first_seen": _fmt(best_span[0]), "last_seen": _fmt(best_span[1]),
                "detail": f"{best} failed logins for one account from one IP within {window_min} min",
            })

    # 2) password spray: peak distinct users failed from one ip inside any window
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in failures:
        by_ip[e.ip].append(e)
    for ip, evs in sorted(by_ip.items()):
        best_users: set[str] = set()
        best_span = None
        q: deque[Event] = deque()
        for e in evs:
            q.append(e)
            while e.time - q[0].time > window:
                q.popleft()
            users = {x.user for x in q}
            if len(users) > len(best_users):
                best_users, best_span = users, (q[0].time, e.time)
        if len(best_users) >= spray_users:
            alerts.append({
                "rule": "password_spray", "severity": "high", "user": None, "source_ip": ip,
                "count": len(best_users), "users": sorted(best_users),
                "first_seen": _fmt(best_span[0]), "last_seen": _fmt(best_span[1]),
                "detail": f"failed logins against {len(best_users)} different accounts from one IP within {window_min} min",
            })

    # 3) success after repeated failures for the same user (any ip)
    by_user: dict[str, deque[Event]] = defaultdict(deque)
    for e in events:
        q = by_user[e.user]
        while q and e.time - q[0].time > window:
            q.popleft()
        if e.success:
            if len(q) >= prior_fail:
                ips = sorted({x.ip for x in q})
                alerts.append({
                    "rule": "success_after_failures", "severity": "high", "user": e.user,
                    "source_ip": e.ip, "count": len(q), "failure_ips": ips,
                    "first_seen": _fmt(q[0].time), "last_seen": _fmt(e.time),
                    "detail": f"successful login after {len(q)} failures within {window_min} min; verify with the account owner",
                })
            q.clear()
        else:
            q.append(e)

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], a["first_seen"], a["rule"]))
    for i, a in enumerate(alerts, 1):
        a["id"] = f"ALERT-{i:03d}"
        a["mitre_attack"] = MITRE[a["rule"]]
    return alerts


def build_report(events: list[Event], alerts: list[dict], settings: dict) -> dict:
    return {
        "tool": "LoginWatch Lab",
        "notice": "Educational heuristics on supplied data. Alerts need human review; absence of alerts is not proof of safety.",
        "settings": settings,
        "summary": {
            "events": len(events),
            "failures": sum(not e.success for e in events),
            "successes": sum(e.success for e in events),
            "accounts": len({e.user for e in events}),
            "source_ips": len({e.ip for e in events}),
            "time_range": [_fmt(events[0].time), _fmt(events[-1].time)],
            "alerts": len(alerts),
        },
        "alerts": alerts,
    }


def render_html(report: dict) -> str:
    e = html.escape
    s = report["summary"]
    rows = []
    for a in report["alerts"]:
        extra = ", ".join(a.get("users") or a.get("failure_ips") or [])
        rows.append(
            f"<tr class='{e(a['severity'])}'><td>{e(a['id'])}</td><td>{e(a['severity'])}</td>"
            f"<td>{e(a['rule'])}</td><td>{e(a['user'] or '-')}</td><td>{e(a['source_ip'])}</td>"
            f"<td>{a['count']}</td><td>{e(a['first_seen'])} → {e(a['last_seen'])}</td>"
            f"<td>{e(a['detail'])}<br><small>{e(extra)}</small></td><td>{e(a['mitre_attack'])}</td></tr>"
        )
    body = "\n".join(rows) or "<tr><td colspan='9'>No alerts with the current thresholds.</td></tr>"
    cards = "".join(
        f"<div class='card'><b>{v}</b><span>{e(k.replace('_', ' '))}</span></div>"
        for k, v in s.items() if k != "time_range"
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LoginWatch Lab report</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;background:#0b1526;color:#e6edf6}}
h1{{color:#38bdf8;margin-bottom:4px}} p.note{{color:#94a3b8}}
.cards{{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}}
.card{{background:#13233d;border:1px solid #1e3a5f;border-radius:10px;padding:12px 16px;min-width:110px}}
.card b{{display:block;font-size:24px;color:#38bdf8}} .card span{{color:#94a3b8;font-size:13px}}
table{{border-collapse:collapse;width:100%;font-size:14px}}
th,td{{border-bottom:1px solid #1e3a5f;padding:8px;text-align:left;vertical-align:top}}
th{{color:#94a3b8}} tr.high td:nth-child(2){{color:#f87171;font-weight:700}}
tr.medium td:nth-child(2){{color:#fbbf24;font-weight:700}} small{{color:#94a3b8}}
</style></head><body>
<h1>LoginWatch Lab report</h1>
<p class="note">{e(report['notice'])}<br>Range: {e(s['time_range'][0])} → {e(s['time_range'][1])}</p>
<div class="cards">{cards}</div>
<table><thead><tr><th>ID</th><th>Severity</th><th>Rule</th><th>User</th><th>Source IP</th>
<th>Count</th><th>Window</th><th>Detail</th><th>MITRE ATT&amp;CK</th></tr></thead>
<tbody>
{body}
</tbody></table>
</body></html>
"""


def write_reports(report: dict, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    for name, content in (("report.json", json.dumps(report, ensure_ascii=False, indent=2)),
                          ("report.html", render_html(report))):
        tmp = os.path.join(out_dir, name + ".tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content + "\n")
        os.replace(tmp, os.path.join(out_dir, name))


def positive(value: str) -> int:
    n = int(value)
    if not 1 <= n <= 1000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000")
    return n


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Detect suspicious login patterns in a CSV authentication log.")
    p.add_argument("csv_file")
    p.add_argument("--out", default="reports", help="output directory (default: reports)")
    p.add_argument("--window", type=positive, default=10, help="time window in minutes (default 10)")
    p.add_argument("--brute", type=positive, default=5, help="failures for one user+IP (default 5)")
    p.add_argument("--spray-users", type=positive, default=4, help="distinct users from one IP (default 4)")
    p.add_argument("--prior-fail", type=positive, default=3, help="failures before a success (default 3)")
    args = p.parse_args(argv)
    settings = {"window_minutes": args.window, "brute_force_failures": args.brute,
                "spray_distinct_users": args.spray_users, "failures_before_success": args.prior_fail}
    try:
        events = load_events(args.csv_file)
        alerts = detect(events, args.window, args.brute, args.spray_users, args.prior_fail)
        report = build_report(events, alerts, settings)
        write_reports(report, args.out)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot write reports: {exc.strerror}", file=sys.stderr)
        return 2
    s = report["summary"]
    print(f"events={s['events']} failures={s['failures']} alerts={s['alerts']}")
    for a in alerts:
        print(f"[{a['severity'].upper():6}] {a['id']} {a['rule']}: {a['detail']} (ip {a['source_ip']})")
    print(f"reports: {os.path.join(args.out, 'report.html')}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
