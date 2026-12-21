import json
from . import connectors
import re
from datetime import datetime, timezone
from ipaddress import ip_address

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def local_time(value, zone):
    if value.tzinfo is None:
        value = value.replace(tzinfo=zone)
        if value.astimezone(timezone.utc).astimezone(zone) != value:
            raise ValueError
    return value.astimezone(timezone.utc)


def linux_time(stamp, zone, ref):
    month, day, clock = stamp.split()
    ref = ref.astimezone(zone)
    candidates = []
    for year in range(ref.year - 1, ref.year + 2):
        try:
            candidates.append(
                datetime(
                    year,
                    MONTHS.index(month) + 1,
                    int(day),
                    *map(int, clock.split(":")),
                    tzinfo=zone,
                )
            )
        except ValueError:
            continue
    return min(candidates, key=lambda d: abs(d - ref)).replace(tzinfo=None)


SYSLOG_5424 = re.compile(
    r"<\d{1,3}>1 (\S+) (\S+) (\S+) \S+ \S+ (?:-|(?:\[[^]]*\])+) ?(.*)"
)
SYSLOG_3164 = re.compile(r"<\d{1,3}>(.*)")


def from_syslog(line):
    """Turn RFC 5424 / RFC 3164 syslog into the Linux auth log layout."""
    if m := SYSLOG_5424.fullmatch(line):
        stamp, host, app, msg = m.groups()
        return f"{stamp} {host} {app}: {msg.removeprefix(chr(0xFEFF))}"
    if m := SYSLOG_3164.fullmatch(line):
        return m[1]
    return line


def parse(kind, line, zone, ref):
    if kind == "syslog":
        kind, line = "linux", from_syslog(line)
    elif kind == "apache":
        kind = "nginx"  # combined log format
    ip = account = host = None
    outcome = "unknown"
    attrs = {}
    raw = connectors.parse(kind, line, zone, ref)
    if raw is not None:
        dt, ip, account, host = raw["dt"], raw["ip"], raw["account"], raw["host"]
        action, outcome = raw["action"], raw["outcome"]
        attrs = {k: v for k, v in raw["attrs"].items() if v is not None}
    elif kind == "linux":
        stamp, host, action, msg = re.fullmatch(
            r"(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) (\S+) ([^:\s]+): (.*)",
            line,
        ).groups()
        dt = (
            datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if stamp[0].isdigit()
            else linux_time(stamp, zone, ref)
        )
        action = action.split("[")[0]
        attrs = {"message": msg}
        repeated = re.match(r"message repeated (\d+) times?:\s*", msg)
        if repeated:
            count = int(repeated[1])
            if not 1 <= count <= 2147483647:
                raise ValueError
            attrs["attempts"] = count
            msg = (
                msg[repeated.end() :]
                .strip()
                .removeprefix("[")
                .removesuffix("]")
                .strip()
            )
        match = re.search(
            r"(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)", msg
        )
        if match:
            state, account, ip = match.groups()
            outcome = "success" if state == "Accepted" else "failure"
            action = "login"
        elif repeated and "authentication failure;" in msg:
            fields = dict(re.findall(r"\b(rhost|user)=(\S+)", msg))
            ip = fields.get("rhost")
            account = fields.get("user")
            action, outcome = "login", "failure"
    elif kind == "nginx":
        ip, account, stamp, request, status, size = re.fullmatch(
            r'(\S+) \S+ (\S+) \[([^]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: .*)?', line
        ).groups()
        dt = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
        action = request.split()[0]
        outcome = "failure" if int(status) >= 400 else "success"
        attrs = dict(request=request, status=int(status), bytes=size)
    else:
        attrs = json.loads(line)
        if not isinstance(attrs, dict) or "\\u0000" in line:
            raise ValueError
        json.dumps(attrs, allow_nan=False, ensure_ascii=False).encode()
        if kind == "windows":
            event = attrs.get("Event", attrs)
            system = event.get("System", event)
            data = event.get("EventData", event)
            if "Data" in data:
                items = data["Data"]
                data = (
                    {
                        x.get("@Name", x.get("Name")): x.get("#text", x.get("Value"))
                        for x in items
                    }
                    if isinstance(items, list)
                    else items
                )
            stamp = system["TimeCreated"]
            if isinstance(stamp, dict):
                stamp = stamp.get("@SystemTime", stamp.get("SystemTime"))
            if isinstance(stamp, str) and (
                ms := re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/", stamp)
            ):
                stamp = datetime.fromtimestamp(
                    int(ms[1]) / 1000, timezone.utc
                ).isoformat()
            action = str(system["EventID"] if "EventID" in system else system["Id"])
            host = system.get("Computer", system.get("MachineName"))
            if action in ("4624", "4625") and isinstance(event.get("Properties"), list):
                props = event["Properties"]

                def prop(i):
                    if i >= len(props):
                        return None
                    return (
                        props[i].get("Value")
                        if isinstance(props[i], dict)
                        else props[i]
                    )

                data = {
                    "TargetUserName": prop(5),
                    "IpAddress": prop(18 if action == "4624" else 19),
                    **data,
                }
            ip = data.get("IpAddress")
            account = data.get("TargetUserName")
            outcome = {"4624": "success", "4625": "failure"}.get(action, "unknown")
        else:
            stamp = attrs.get("occurred_at", attrs.get("timestamp"))
            action = attrs["action"]
            ip = attrs.get("src_ip", attrs.get("ip"))
            account = attrs.get("account")
            host = attrs.get("host")
            outcome = attrs.get("outcome", "unknown")
        dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if (
        (ip and isinstance(ip, str) and "%" in ip)
        or not action
        or not outcome
        or any(
            v is not None and (not isinstance(v, str) or len(v) > 512)
            for v in (account, host, action, outcome, ip)
        )
    ):
        raise ValueError
    return dict(
        occurred_at=local_time(dt, zone),
        src_ip=str(ip_address(ip)) if ip and ip != "-" else None,
        account=None if account == "-" else account,
        host=host,
        action=action,
        outcome=outcome,
        attributes=attrs,
    )
