"""Frozen V13 final evaluation corpus (synthetic, local only, no network targets).

Labels come from the scenario category, which is chosen before any event is
generated and never from detector output. The category table, parameter
ranges and seeds below were committed before detection tuning started; the
``final`` split must not be used for tuning (see docs/EVALUATION.md).

Every scenario owns its hosts, accounts and addresses, so one scenario cannot
explain another one's alerts. Scenarios carry 4-14 days of prior history
(successful logins, and for some administrators earlier privileged commands)
because real deployments have history; several categories are deliberately
borderline (new laptop in a known subnet, first-time legitimate admin change,
compromised workstation on a familiar address, slow attacks below short-window
thresholds, VPN-only attempts).

Telemetry sources: Linux sshd/sudo text, Windows Security JSON (4624, 4625,
4732), OpenVPN text. Realism noise: duplicate lines, events without a source
address, out-of-order and split deliveries, delayed second deliveries and a
high-volume benign background per organization.
"""

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

SPLITS = {"development": (5101, 6), "validation": (7207, 6), "final": (9311, 26)}
ORGS = 3
EPOCH = datetime(2026, 11, 22, tzinfo=timezone.utc)

# name, label, telemetry sources the category may use
CATEGORIES = [
    ("office", False, ("linux", "windows")),
    ("typo_then_success", False, ("linux", "windows")),
    ("expired_service_credential", False, ("linux", "windows")),
    ("shared_nat", False, ("linux", "windows")),
    ("scheduled_job", False, ("linux", "windows")),
    ("admin_operation", False, ("linux", "windows")),
    ("legit_unusual_hours", False, ("linux", "windows")),
    ("activity_increase", False, ("linux", "windows")),
    ("maintenance_window", False, ("linux",)),
    ("vpn_flaky_client", False, ("vpn",)),
    ("burst_bruteforce", True, ("linux", "windows")),
    ("low_and_slow", True, ("linux", "windows")),
    ("distributed_bruteforce", True, ("linux", "windows")),
    ("password_spray", True, ("linux", "windows")),
    ("credential_stuffing", True, ("linux", "windows")),
    ("success_after_failures", True, ("linux", "windows")),
    ("compromised_new_source", True, ("linux", "windows")),
    ("privilege_escalation", True, ("linux", "windows")),
    ("vpn_to_ssh", True, ("vpn",)),
    ("internal_spray", True, ("linux", "windows")),
]


class Scenario:
    def __init__(self, sid, org, category, label, source, rng):
        self.sid, self.org, self.category, self.label = sid, org, category, label
        self.source, self.rng = source, rng
        self.host = f"{category[:3]}{sid}"
        self.history = []  # (time, kind, host, payload)
        self.activity = []
        self.variant = "default"

    # -- naming -------------------------------------------------------------
    def account(self, k=0, prefix="u"):
        return f"{prefix}{self.sid}x{k}"

    def internal(self, k=0):
        return f"10.{(self.sid // 250) % 250}.{self.sid % 250}.{10 + k}"

    def external(self, k=0):
        # 198.18.0.0/15 is reserved for benchmarking; unique per scenario.
        n = self.sid * 64 + k
        return f"198.{18 + (n >> 16) % 2}.{(n >> 8) % 256}.{n % 256}"

    # -- event helpers -------------------------------------------------------
    def add(self, phase, t, outcome, account, ip, host=None, kind=None, cmd=None):
        (self.history if phase == "h" else self.activity).append(
            (t, kind or self.source, host or self.host, outcome, account, ip, cmd)
        )

    def known_logins(self, account, ip, n, start, off_hours=False, cadence=None):
        for j in range(n):
            if cadence:
                t = start - timedelta(seconds=cadence * (j + 1))
            else:
                day = self.rng.randint(1, 13)
                hour = (
                    self.rng.choice((1, 2, 3, 22, 23))
                    if off_hours
                    else self.rng.randint(8, 17)
                )
                t = (start - timedelta(days=day)).replace(
                    hour=hour,
                    minute=self.rng.randint(0, 59),
                    second=self.rng.randint(0, 59),
                )
            self.add("h", t, "success", account, ip)


def jitter(rng, base, frac):
    return max(1, base + rng.uniform(-frac, frac) * base)


def build_one(s):
    r, c = s.rng, s.category
    day = EPOCH + timedelta(days=s.sid % 20)
    work = day.replace(hour=r.randint(8, 16), minute=r.randint(0, 59))
    night = day.replace(hour=r.choice((0, 1, 2, 3, 4, 23)), minute=r.randint(0, 59))
    user, home = s.account(0), s.internal(0)
    s.known_logins(user, home, r.randint(6, 14), work)

    def failures(account, ip, n, start, gap, frac=0.6):
        t = start
        for _ in range(n):
            s.add("a", t, "failure", account, ip)
            t += timedelta(seconds=jitter(r, gap, frac))
        return t

    if c == "office":
        t = work
        for _ in range(r.randint(3, 10)):
            s.add("a", t, "success", user, home)
            t += timedelta(minutes=r.randint(20, 90))
        if r.random() < 0.5:
            failures(user, home, r.randint(1, 2), t, 20)
    elif c == "typo_then_success":
        ip = home
        roll = r.random()
        if roll < 0.2:
            s.variant, ip = "new_laptop_same_subnet", s.internal(1 + r.randint(1, 80))
        elif roll < 0.3:
            s.variant, ip = "first_seen_remote", s.external(1)
        t = failures(user, ip, r.randint(1, 7), work, r.randint(3, 25))
        s.add("a", t + timedelta(seconds=r.randint(5, 40)), "success", user, ip)
    elif c == "expired_service_credential":
        svc, ip = s.account(1, "svc"), s.internal(2)
        gap = r.choice((60, 120, 300, 600, 900))
        s.known_logins(svc, ip, r.randint(10, 20), work, cadence=gap)
        n = r.randint(12, 80)
        failures(svc, ip, n, work, gap, frac=0.03)
    elif c == "shared_nat":
        ip = s.internal(3)
        t = work
        for k in range(r.randint(12, 40)):
            a = s.account(10 + k)
            s.known_logins(a, ip, r.randint(3, 6), work)
            if r.random() < 0.3:
                failures(a, ip, r.randint(1, 2), t, 8)
            s.add("a", t + timedelta(seconds=30), "success", a, ip)
            t += timedelta(seconds=r.randint(10, 120))
    elif c == "scheduled_job":
        svc, ip = s.account(1, "svc"), s.internal(2)
        gap = r.choice((300, 600, 900, 1800, 3600))
        s.known_logins(svc, ip, r.randint(10, 20), work, cadence=gap)
        t = work
        for j in range(r.randint(10, 30)):
            s.add("a", t, "failure" if r.random() < 0.08 else "success", svc, ip)
            t += timedelta(seconds=gap + r.uniform(-2, 2))
    elif c == "admin_operation":
        admin = s.account(5, "adm")
        s.known_logins(admin, home, r.randint(8, 14), work)
        if r.random() < 0.7:
            for _ in range(r.randint(1, 4)):
                s.add(
                    "h",
                    work - timedelta(days=r.randint(1, 12)),
                    "priv",
                    admin,
                    home,
                    cmd=s.account(20 + r.randint(0, 5)),
                )
        else:
            s.variant = "first_admin_change"
        s.add("a", work, "success", admin, home)
        s.add(
            "a",
            work + timedelta(minutes=r.randint(1, 20)),
            "priv",
            admin,
            home,
            cmd=s.account(30),
        )
    elif c == "legit_unusual_hours":
        s.known_logins(user, home, r.randint(4, 8), work, off_hours=True)
        t = night
        for _ in range(r.randint(2, 6)):
            s.add("a", t, "success", user, home)
            t += timedelta(minutes=r.randint(5, 60))
    elif c == "activity_increase":
        t = work
        for k in range(r.randint(15, 45)):
            s.add("a", t, "success", user, home if k % 3 else s.internal(0))
            t += timedelta(minutes=r.randint(1, 12))
        failures(user, home, r.randint(1, 3), t, 15)
    elif c == "maintenance_window":
        jump, ops = s.internal(4), s.account(6, "ops")
        s.known_logins(ops, jump, r.randint(8, 15), work)
        t = night
        for _ in range(r.randint(10, 30)):
            if r.random() < 0.25:
                failures(ops, jump, r.randint(1, 3), t, 4)
            s.add("a", t + timedelta(seconds=20), "success", ops, jump)
            t += timedelta(minutes=r.randint(2, 15))
    elif c == "vpn_flaky_client":
        ip = s.external(2)  # home broadband, but known for this account
        s.history = []
        s.known_logins(user, ip, r.randint(6, 14), work)
        t = failures(user, ip, r.randint(2, 8), work, r.randint(5, 40))
        s.add("a", t + timedelta(seconds=20), "success", user, ip)
    elif c == "burst_bruteforce":
        failures(user, s.external(), r.randint(15, 60), work, r.uniform(1, 6))
    elif c == "low_and_slow":
        targets = [user] + ([s.account(1)] if r.random() < 0.3 else [])
        n = r.randint(10, 30)
        hours = r.uniform(3, 16)
        t = night
        for j in range(n):
            s.add("a", t, "failure", targets[j % len(targets)], s.external())
            t += timedelta(seconds=jitter(r, hours * 3600 / n, 0.7))
    elif c == "distributed_bruteforce":
        n_ip = r.randint(8, 30)
        span = r.uniform(1200, 8 * 3600)
        for k in range(n_ip):
            for _ in range(r.randint(1, 3)):
                s.add(
                    "a",
                    work + timedelta(seconds=r.uniform(0, span)),
                    "failure",
                    user,
                    s.external(k),
                )
    elif c == "password_spray":
        ip = s.external()
        span = r.uniform(300, 6 * 3600)
        for k in range(r.randint(8, 30)):
            a = s.account(10 + k)
            s.known_logins(a, s.internal(5), 2, work)
            for _ in range(r.randint(1, 2)):
                s.add(
                    "a", night + timedelta(seconds=r.uniform(0, span)), "failure", a, ip
                )
    elif c == "credential_stuffing":
        ips = [s.external(k) for k in range(r.randint(5, 15))]
        accounts = [s.account(10 + k) for k in range(r.randint(10, 30))]
        span = r.uniform(600, 4 * 3600)
        for a in accounts:
            for ip in r.sample(ips, r.randint(1, 2)):
                s.add(
                    "a", night + timedelta(seconds=r.uniform(0, span)), "failure", a, ip
                )
        for a in r.sample(accounts, r.randint(0, 2)):
            s.add(
                "a", night + timedelta(seconds=span + 60), "success", a, r.choice(ips)
            )
    elif c == "success_after_failures":
        ip = s.external()
        t = failures(user, ip, r.randint(6, 25), night, r.uniform(2, 40))
        s.add("a", t + timedelta(seconds=r.randint(5, 60)), "success", user, ip)
    elif c == "compromised_new_source":
        ip = s.external()
        t = failures(user, ip, r.randint(0, 3), night, 20)
        s.add("a", t + timedelta(seconds=30), "success", user, ip)
        s.add("a", t + timedelta(minutes=r.randint(5, 50)), "success", user, ip)
    elif c == "privilege_escalation":
        if r.random() < 0.25:
            s.variant, ip = "compromised_workstation", home
        else:
            ip = s.external()
        t = failures(user, ip, r.randint(0, 4), night, 15)
        s.add("a", t + timedelta(seconds=20), "success", user, ip)
        s.add("a", t + timedelta(minutes=r.randint(2, 40)), "priv", user, ip, cmd=user)
    elif c == "vpn_to_ssh":
        ip, gw = s.external(), f"vpn{s.sid}"
        t = night
        for _ in range(r.randint(4, 12)):
            s.add("a", t, "failure", user, ip, host=gw)
            t += timedelta(seconds=r.uniform(3, 90))
        s.add("a", t + timedelta(seconds=30), "success", user, ip, host=gw)
        s.add(
            "a",
            t + timedelta(minutes=r.randint(2, 30)),
            "success",
            user,
            ip,
            kind="linux",
        )
    elif c == "internal_spray":
        ws = s.internal(6)
        owner = s.account(1)
        s.known_logins(owner, ws, r.randint(6, 12), work)
        span = r.uniform(600, 3 * 3600)
        for k in range(r.randint(8, 20)):
            a = s.account(10 + k)
            s.known_logins(a, s.internal(7), 2, work)
            s.add("a", work + timedelta(seconds=r.uniform(0, span)), "failure", a, ws)
    # Background on the scenario host by an unrelated, familiar identity.
    bg, bgip = s.account(99, "bg"), s.internal(9)
    s.known_logins(bg, bgip, r.randint(3, 6), work)
    t = work - timedelta(hours=1)
    for _ in range(r.randint(5, 20)):
        s.add("a", t, "success", bg, bgip, kind="linux" if s.source == "vpn" else None)
        t += timedelta(minutes=r.randint(5, 40))


def render(t, kind, host, outcome, account, ip, cmd):
    stamp = f"{t:%Y-%m-%dT%H:%M:%SZ}"
    if kind == "linux":
        if outcome == "priv":
            return "linux", (
                f"{stamp} {host} sudo: {account} : TTY=pts/0 ; PWD=/home/{account} ; "
                f"USER=root ; COMMAND=/usr/sbin/usermod -aG sudo {cmd}"
            )
        word = "Accepted" if outcome == "success" else "Failed"
        return (
            "linux",
            f"{stamp} {host} sshd: {word} password for {account} from {ip} port 22",
        )
    if kind == "windows":
        if outcome == "priv":
            data = dict(TargetUserName=cmd, SubjectUserName=account, IpAddress=ip)
            eid = 4732
        else:
            eid = 4624 if outcome == "success" else 4625
            data = dict(TargetUserName=account, IpAddress=ip)
        return "windows", json.dumps(
            dict(
                System=dict(EventID=eid, TimeCreated=stamp, Computer=host),
                EventData=data,
            ),
            separators=(",", ":"),
        )
    if outcome == "success":
        msg = f"{ip}:{40000 + t.second} user '{account}' authenticated, Peer Connection Initiated"
    else:
        msg = f"{ip}:{40000 + t.second} AUTH_FAILED user '{account}'"
    return "vpn", f"{stamp} {host} openvpn[812]: {msg}"


def noise(s):
    """Duplicates, address-less copies and two deliveries, deterministic per scenario."""
    r = s.rng
    lines = [render(*x) for x in s.activity]
    if r.random() < 0.12 and lines:
        lines += r.sample(lines, max(1, len(lines) // 10))
    if s.source == "windows" and r.random() < 0.2:
        # Missing source address ("-") on a few copies of failures.
        extra = []
        for kind, text in lines[:5]:
            if '"EventID":4625' in text:
                extra.append(
                    (kind, text.replace('"IpAddress":"', '"IpAddress":"-","x":"'))
                )
        lines += extra
    r.shuffle(lines)
    cut = r.randint(1, max(1, len(lines) - 1))
    delayed = r.random() < 0.15
    return [render(*x) for x in s.history], lines[:cut], lines[cut:], delayed


def background(rng, org, count):
    """High-volume benign traffic: familiar users on dedicated hosts."""
    out = []
    for k in range(count):
        user = f"emp{org}x{k % 150}"
        ip = f"10.250.{org}.{10 + k % 150}"
        host = f"bg{org}h{k % 12}"
        t = EPOCH - timedelta(days=12) + timedelta(seconds=k * 977 % (30 * 86400))
        outcome = "failure" if rng.random() < 0.02 else "success"
        out.append(
            render(t.replace(hour=8 + k % 10), "linux", host, outcome, user, ip, None)
        )
    return out


def build(split):
    seed, reps = SPLITS[split]
    rng = random.Random(seed)
    offset = {"development": 0, "validation": 2000, "final": 4000}[split]
    scenarios = []
    order = [
        (name, label, srcs) for name, label, srcs in CATEGORIES for _ in range(reps)
    ]
    rng.shuffle(order)
    for i, (name, label, srcs) in enumerate(order, 1):
        s = Scenario(
            offset + i,
            i % ORGS,
            name,
            label,
            rng.choice(srcs),
            random.Random(rng.random()),
        )
        build_one(s)
        scenarios.append(s)
    return scenarios, {
        org: background(random.Random(seed + org), org, 1500) for org in range(ORGS)
    }


def fingerprint(split):
    """SHA-256 over labels and every rendered line: proves the corpus is unchanged."""
    scenarios, bg = build(split)
    h = hashlib.sha256()
    for s in scenarios:
        hist, first, second, delayed = noise(s)
        h.update(
            json.dumps(
                [
                    s.sid,
                    s.org,
                    s.category,
                    s.label,
                    s.variant,
                    hist,
                    first,
                    second,
                    delayed,
                ]
            ).encode()
        )
    for org in sorted(bg):
        h.update(json.dumps(bg[org]).encode())
    return h.hexdigest()


if __name__ == "__main__":
    for split in SPLITS:
        scenarios, bg = build(split)
        events = sum(len(s.history) + len(s.activity) for s in scenarios)
        print(
            split,
            len(scenarios),
            "scenarios",
            events,
            "scenario events",
            sum(map(len, bg.values())),
            "background",
            fingerprint(split),
        )
