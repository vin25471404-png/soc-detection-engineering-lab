"""Normalize Windows EventChannel records and Zeek JSON logs."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import re
from typing import Any, NamedTuple


SECURITY = "security"
SYSMON = "microsoft-windows-sysmon/operational"
INPUT_TYPES = ("wazuh", "zeek-conn", "zeek-dns")


class Flow(NamedTuple):
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: str


@dataclass(frozen=True)
class Event:
    event_uid: str
    timestamp: datetime
    source: str
    host: str | None
    event_id: str
    raw_ref: str
    logon_id: str | None = None
    process_guid: str | None = None
    image: str | None = None
    actor_sid: str | None = None
    member_sid: str | None = None
    group_sid: str | None = None
    flow: Flow | None = None
    client_ip: str | None = None
    query: str | None = None
    answers: tuple[str, ...] = field(default_factory=tuple)


def stable_id(prefix: str, *parts: object) -> str:
    encoded = json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode()
    return f"{prefix}-{sha256(encoded).hexdigest()[:24]}"


def utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("an explicit timestamp offset is required")
    return parsed.astimezone(timezone.utc)


def timestamp_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def event_order(event: Event) -> tuple[datetime, str]:
    return event.timestamp, event.event_uid


def host_name(value: str) -> str:
    return value.strip().rstrip(".").lower()


def account_sid(value: str | None) -> str | None:
    value = (value or "").strip().upper()
    return value if re.fullmatch(r"S-[0-9]+(?:-[0-9]+){2,}", value) and value != "S-1-0-0" else None


def _logon_id(value: str | None) -> str | None:
    if value is None or value.strip() in ("", "-"):
        return None
    value = value.strip().lower()
    number = int(value, 16 if value.startswith("0x") else 10)
    return hex(number) if number else None


def _dns_name(value: str | None) -> str | None:
    return (value or "").strip().rstrip(".").lower() or None


def _flow(source: Any, sport: Any, destination: Any, dport: Any, protocol: str) -> Flow:
    sport, dport = int(sport), int(dport)
    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
        raise ValueError("flow ports must be in 0–65535")
    return Flow(str(ip_address(source)), sport, str(ip_address(destination)), dport, protocol.lower())


def _windows(record: dict, raw_ref: str) -> Event | None:
    win = record.get("win") or (record.get("data") or {}).get("win")
    if not win:
        if (record.get("decoder") or {}).get("name") != "windows_eventchannel":
            return None
        win = json.loads(record["full_log"])["win"]
    system = {key.lower(): value for key, value in win["system"].items()}
    channel = system["channel"].lower()
    event_id = str(system["eventid"])
    if (channel, event_id) not in {
        (SECURITY, "4624"), (SECURITY, "4732"),
        (SYSMON, "1"), (SYSMON, "3"), (SYSMON, "22"),
    }:
        return None
    data = {key.lower(): value for key, value in win.get("eventdata", {}).items()}
    host = host_name(system["computer"])
    if not host:
        raise ValueError("Windows computer is required")
    system_time = utc(system["systemtime"])
    timestamp = system_time
    if channel == SYSMON and data.get("utctime"):
        observed = datetime.fromisoformat(data["utctime"].replace("Z", "+00:00"))
        if observed.utcoffset() is None:
            observed = observed.replace(tzinfo=timezone.utc)
        timestamp = observed.astimezone(timezone.utc)
    record_id = str(int(system["eventrecordid"]))
    event = Event(stable_id("win", host, channel, event_id, record_id,
                            timestamp_text(system_time)), timestamp,
                  "windows-security" if channel == SECURITY else "sysmon",
                  host, event_id, raw_ref)
    if channel == SECURITY:
        if event_id == "4624":
            return replace(event, logon_id=_logon_id(data.get("targetlogonid")),
                           actor_sid=account_sid(data.get("targetusersid")))
        return replace(event, logon_id=_logon_id(data.get("subjectlogonid")),
                       actor_sid=account_sid(data.get("subjectusersid")),
                       member_sid=account_sid(data.get("membersid")),
                       group_sid=account_sid(data.get("targetsid")))

    event = replace(event, process_guid=(data.get("processguid") or "").lower() or None,
                    image=data.get("image") or None)
    if event_id == "3":
        protocol = data.get("protocol", "").lower()
        if str(data.get("initiated")).lower() != "true" or protocol not in {"tcp", "udp"}:
            return None
        return replace(event, flow=_flow(data["sourceip"], data["sourceport"],
                                         data["destinationip"], data["destinationport"],
                                         protocol))
    if event_id == "22":
        return replace(event, query=_dns_name(data.get("queryname")))
    return event


def _zeek(record: dict, source: str, raw_ref: str) -> Event | None:
    timestamp = datetime.fromtimestamp(record["ts"], timezone.utc)
    native_uid = record["uid"]
    if source == "zeek-conn":
        if record["proto"].lower() not in {"tcp", "udp"}:
            return None
        flow = _flow(record["id.orig_h"], record["id.orig_p"], record["id.resp_h"],
                     record["id.resp_p"], record["proto"])
        uid = stable_id("conn", native_uid, timestamp_text(timestamp), flow)
        return Event(uid, timestamp, source, None, "conn", raw_ref, flow=flow)
    client = str(ip_address(record["id.orig_h"]))
    query = _dns_name(record.get("query"))
    answers = set()
    for answer in record.get("answers") or ():
        try:
            answers.add(str(ip_address(answer)))
        except ValueError:
            answers.add(answer)
    answers = tuple(sorted(answers))
    uid = stable_id("dns", native_uid, timestamp_text(timestamp), client, query,
                    record.get("trans_id"), answers)
    return Event(uid, timestamp, source, None, "dns", raw_ref,
                 client_ip=client, query=query, answers=answers)


def _reference_order(raw_ref: str) -> tuple[str, int]:
    path, line = raw_ref.rsplit("#L", 1)
    return path, int(line)


def read_events(inputs: list[tuple[str, Path]], root: Path) -> list[Event]:
    unique: dict[str, Event] = {}
    for source, path in inputs:
        resolved = path.resolve()
        label = (resolved.relative_to(root).as_posix() if resolved.is_relative_to(root)
                 else resolved.as_posix())
        with path.open(encoding="utf-8-sig") as records:
            for line_number, line in enumerate(records, start=1):
                if not line.strip():
                    continue
                raw_ref = f"{label}#L{line_number}"
                try:
                    record = json.loads(line)
                    event = (_windows(record, raw_ref) if source == "wazuh"
                             else _zeek(record, source, raw_ref))
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as error:
                    raise ValueError(f"{raw_ref}: {error}") from error
                if event is None:
                    continue
                previous = unique.get(event.event_uid)
                if previous is not None:
                    if replace(previous, raw_ref=raw_ref) != event:
                        raise ValueError(f"{raw_ref}: conflicts with {previous.raw_ref}")
                    if _reference_order(raw_ref) >= _reference_order(previous.raw_ref):
                        continue
                unique[event.event_uid] = event
    return sorted(unique.values(), key=event_order)
