"""Strict Sigma subset for normalized CyberShield fields, without a YAML object loader."""

import re
import yaml
from yaml.nodes import MappingNode, SequenceNode, ScalarNode
from .custom_rules import Definition

FIELDS = {
    "SourceIp": "src_ip",
    "IpAddress": "src_ip",
    "TargetUserName": "account",
    "User": "account",
    "Computer": "host",
    "EventID": "action",
    **{k: k for k in ("src_ip", "account", "host", "action", "outcome")},
}
LEVEL = {
    "informational": "Düşük",
    "low": "Düşük",
    "medium": "Orta",
    "high": "Yüksek",
    "critical": "Kritik",
}


def read(text):
    if len(text.encode("utf-8")) > 32768:
        raise ValueError("32 KiB")
    depth = 0
    for i, event in enumerate(yaml.parse(text, Loader=yaml.SafeLoader)):
        if i > 512 or getattr(event, "anchor", None) or getattr(event, "tag", None):
            raise ValueError("YAML tags, anchors, aliases or size")
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
        if isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
        if depth > 6:
            raise ValueError("YAML depth")

    def convert(node):
        if isinstance(node, ScalarNode):
            if (
                node.tag not in ("tag:yaml.org,2002:str", "tag:yaml.org,2002:int")
                or len(node.value) > 1000
                or "\x00" in node.value
            ):
                raise ValueError("scalar")
            return node.value
        if isinstance(node, SequenceNode):
            return [convert(n) for n in node.value]
        if not isinstance(node, MappingNode):
            raise ValueError("mapping")
        result = {}
        for k, v in node.value:
            key = convert(k)
            if not isinstance(key, str) or key in result:
                raise ValueError("duplicate or complex key")
            result[key] = convert(v)
        return result

    return convert(yaml.compose(text, Loader=yaml.SafeLoader))


def translate(text):
    doc = read(text)
    allowed = {
        "title",
        "description",
        "id",
        "author",
        "license",
        "logsource",
        "detection",
        "level",
        "tags",
        "name",
    }
    if not isinstance(doc, dict) or set(doc) - allowed:
        raise ValueError("metadata")
    if doc.get("logsource") != {"category": "normalized"}:
        raise ValueError("logsource.category = normalized")
    det = doc.get("detection")
    if (
        not isinstance(det, dict)
        or set(det) != {"selection", "condition"}
        or det["condition"] != "selection"
        or not isinstance(det["selection"], dict)
    ):
        raise ValueError("condition = selection")
    conditions = []
    for key, value in det["selection"].items():
        field, _, modifier = key.partition("|")
        if (
            field not in FIELDS
            or modifier not in ("", "contains", "cidr")
            or key.endswith("|")
        ):
            raise ValueError("field or modifier")
        vals = value if isinstance(value, list) else [value]
        if not vals or any(
            not isinstance(x, str)
            or not x
            or x.strip() != x
            or any(t in x for t in ("*", "?", "\\", "%"))
            for x in vals
        ):
            raise ValueError("literal values only")
        if isinstance(value, list) and modifier:
            raise ValueError("list modifier")
        conditions.append(
            dict(
                field=FIELDS[field],
                op=modifier or ("in" if isinstance(value, list) else "eq"),
                value=value,
            )
        )
    tags = doc.get("tags", [])
    if not isinstance(tags, list) or any(
        not isinstance(x, str)
        or not re.fullmatch(r"attack\.t[0-9]{4}(?:\.[0-9]{3})?", x.lower())
        for x in tags
    ):
        raise ValueError("ATT&CK tags")
    if doc.get("level", "medium") not in LEVEL or any(
        not isinstance(doc.get(k, ""), str)
        for k in allowed - {"detection", "logsource", "tags"}
    ):
        raise ValueError("metadata types or level")
    source = " · ".join(
        f"{k}={doc[k]}" for k in ("author", "license", "id") if k in doc
    )
    # Group by a required field, so a missing optional field cannot drop an event.
    grouping = next(
        (x["field"] for x in conditions if x["field"] in ("account", "host", "src_ip")),
        None,
    )
    if not grouping:
        raise ValueError("selection needs account, host or src_ip")
    return Definition(
        key=doc.get("name", ""),
        title=doc.get("title", ""),
        description=" ".join((doc.get("description", ""), source)).strip(),
        conditions=conditions,
        group_by=grouping,
        threshold=1,
        window_seconds=60,
        severity=LEVEL[doc.get("level", "medium")],
        mitre=[t.split(".", 1)[1].upper() for t in tags],
    )
