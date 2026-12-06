# SPDX-License-Identifier: AGPL-3.0-only
"""Compare explicitly scoped DNS records with customer-owned inventory snapshots."""

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote


VERSION = "0.1.0"
RECORD_TYPES = frozenset({"A", "AAAA", "CNAME", "MX", "NS"})
DNS_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.ASCII)
SCOPE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}", re.ASCII)
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
RULE_ID = "DNS001"


@dataclass(frozen=True)
class Record:
    name: str
    record_type: str
    target: str
    scope: str
    external: bool


@dataclass(frozen=True)
class Scope:
    complete: bool
    targets: frozenset


def unique_keys(pairs):
    fields = {}
    for name, value in pairs:
        if name in fields:
            raise ValueError(f"duplicate JSON field {name!r}")
        fields[name] = value
    return fields


def fields(value, required, where, optional=()):
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object")
    missing = set(required) - value.keys()
    unexpected = value.keys() - set(required) - set(optional)
    if missing:
        raise ValueError(f"{where} is missing {', '.join(sorted(missing))}")
    if unexpected:
        raise ValueError(f"{where} contains unsupported fields: {', '.join(sorted(unexpected))}")


def items(value, where):
    if not isinstance(value, list):
        raise ValueError(f"{where} must be an array")
    return value


def boolean(value, where):
    if type(value) is not bool:
        raise ValueError(f"{where} must be a boolean")
    return value


def scope_id(value, where):
    if not isinstance(value, str) or not SCOPE_ID.fullmatch(value):
        raise ValueError(f"{where} must be a nonempty scope identifier")
    return value


def dns_name(value, where, allow_wildcard=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(f"{where} must be an ASCII DNS name")
    name = value.removesuffix(".").lower()
    labels = name.split(".")
    if allow_wildcard and labels[0] == "*":
        labels = labels[1:]
    if len(name) > 253 or not labels or not all(DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError(f"{where} must be a valid DNS name")
    return name


def record_target(data, where):
    record_type = data["type"]
    if not isinstance(record_type, str) or record_type.upper() not in RECORD_TYPES:
        raise ValueError(f"{where}.type must be one of {', '.join(sorted(RECORD_TYPES))}")
    record_type = record_type.upper()
    target = data["target"]
    if record_type in {"A", "AAAA"}:
        address_class = ipaddress.IPv4Address if record_type == "A" else ipaddress.IPv6Address
        if not isinstance(target, str) or "%" in target:
            raise ValueError(f"{where}.target must be an IP address string")
        try:
            target = str(address_class(target))
        except ValueError as error:
            raise ValueError(f"{where}.target is invalid for {record_type}") from error
    elif (record_type, target) != ("MX", "."):
        target = dns_name(target, f"{where}.target")
    return record_type, target


def snapshot(path, required):
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle, object_pairs_hook=unique_keys)
    fields(data, ("schema_version", "observed_at", *required), str(path))
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError(f"{path}: schema_version must be 1")
    value = data["observed_at"]
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError(f"{path}: observed_at must include an ISO 8601 date, time and UTC offset")
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        observed = datetime.fromisoformat(value).astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError(f"{path}: invalid observed_at timestamp") from error
    return data, observed


def read_zone(path):
    data, observed = snapshot(path, ("zone", "records"))
    zone = dns_name(data["zone"], "zone")
    records = []
    seen = set()
    for index, value in enumerate(items(data["records"], "records")):
        where = f"records[{index}]"
        fields(value, ("name", "type", "target"), where, ("inventory_scope", "external"))
        name = zone if value["name"] == "@" else dns_name(value["name"], f"{where}.name", True)
        if name != zone and not name.endswith("." + zone):
            raise ValueError(f"{where}.name is outside the declared zone")
        record_type, target = record_target(value, where)
        key = (name, record_type, target)
        if key in seen:
            raise ValueError(f"{where} repeats a DNS record")
        seen.add(key)
        scope = scope_id(value["inventory_scope"], f"{where}.inventory_scope") if "inventory_scope" in value else ""
        external = boolean(value.get("external", False), f"{where}.external")
        if external and scope:
            raise ValueError(f"{where} cannot declare both external and inventory_scope")
        records.append(Record(name, record_type, target, scope, external))
    return zone, observed, records


def read_inventory(path):
    data, observed = snapshot(path, ("scopes",))
    scopes = {}
    for index, value in enumerate(items(data["scopes"], "scopes")):
        where = f"scopes[{index}]"
        fields(value, ("id", "complete", "targets"), where)
        name = scope_id(value["id"], f"{where}.id")
        if name in scopes:
            raise ValueError(f"{where}.id repeats an inventory scope")
        complete = boolean(value["complete"], f"{where}.complete")
        targets = set()
        for target_index, target in enumerate(items(value["targets"], f"{where}.targets")):
            target_where = f"{where}.targets[{target_index}]"
            fields(target, ("type", "target"), target_where)
            targets.add(record_target(target, target_where))
        scopes[name] = Scope(complete, frozenset(targets))
    return observed, scopes


def record_status(record, inventory, comparable):
    if record.external:
        return "intentional_external", "owner_declared_external"
    if (record.record_type, record.target) == ("MX", "."):
        return "intentional_external", "null_mx"
    if not record.scope:
        return "insufficient_inventory", "scope_unspecified"
    if record.scope not in inventory:
        return "insufficient_inventory", "scope_missing"
    if not comparable:
        return "insufficient_inventory", "snapshot_skew"
    scope = inventory[record.scope]
    if (record.record_type, record.target) in scope.targets:
        return "matched", "target_present"
    if not scope.complete:
        return "insufficient_inventory", "scope_incomplete"
    return "inventory_mismatch", "target_missing_from_complete_scope"


def utc_text(timestamp):
    return timestamp.isoformat().replace("+00:00", "Z")


def reconcile(zone_path, inventory_path, max_skew_hours):
    zone, zone_observed, records = read_zone(zone_path)
    inventory_observed, inventory = read_inventory(inventory_path)
    comparable = abs((zone_observed - inventory_observed).total_seconds()) <= max_skew_hours * 3600
    findings = []
    for record in sorted(records, key=lambda item: (item.name, item.record_type, item.target)):
        status, reason = record_status(record, inventory, comparable)
        findings.append({
            "name": record.name,
            "type": record.record_type,
            "target": record.target,
            "inventory_scope": record.scope or None,
            "status": status,
            "reason": reason,
        })
    return {
        "schema_version": 1,
        "zone": zone,
        "zone_observed_at": utc_text(zone_observed),
        "inventory_observed_at": utc_text(inventory_observed),
        "max_skew_hours": max_skew_hours,
        "records": findings,
    }


def to_sarif(report, mismatches, zone_path):
    rule = {
        "id": RULE_ID,
        "shortDescription": {"text": "DNS target missing from expected inventory"},
        "help": {"text": "Review the intended inventory scope and confirm the DNS record is still needed."},
    }
    artifact_uri = zone_path.as_posix()
    if zone_path.is_absolute() or ".." in zone_path.parts:
        artifact_uri = zone_path.name
    source = {"physicalLocation": {"artifactLocation": {"uri": quote(artifact_uri)}}}
    results = [
        {
            "ruleId": RULE_ID,
            "level": "warning",
            "message": {
                "text": f"{item['name']} {item['type']} target {item['target']} is absent "
                f"from the complete scope {item['inventory_scope']} in the supplied inventory.",
            },
            "locations": [source],
            "properties": item,
        }
        for item in mismatches
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Undangle DNS Guard", "version": VERSION, "rules": [rule]}},
            "properties": {
                "zone": report["zone"],
                "zoneObservedAt": report["zone_observed_at"],
                "inventoryObservedAt": report["inventory_observed_at"],
                "maxSkewHours": report["max_skew_hours"],
            },
            "results": results,
        }],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zone", type=Path, help="path to an authorized zone snapshot")
    parser.add_argument("inventory", type=Path, help="path to an owned-resource inventory snapshot")
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    parser.add_argument("--max-skew-hours", type=int, default=24)
    parser.add_argument("--fail-on-mismatch", action="store_true")
    args = parser.parse_args(argv)
    if args.max_skew_hours < 0:
        parser.error("--max-skew-hours must be nonnegative")
    try:
        report = reconcile(args.zone, args.inventory, args.max_skew_hours)
    except (OSError, ValueError, RecursionError) as error:
        print(f"dns_guard: {error}", file=sys.stderr)
        return 2
    mismatches = [finding for finding in report["records"] if finding["status"] == "inventory_mismatch"]
    if args.format == "sarif":
        report = to_sarif(report, mismatches, args.zone)
    print(json.dumps(report, indent=2))
    return 1 if args.fail_on_mismatch and mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
