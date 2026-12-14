"""Case rules over one deduplicated, event-time-ordered batch."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import PureWindowsPath
from typing import Iterable

from .events import Event, Flow, account_sid, event_order, host_name, stable_id, utc


def image_path(value: str | None) -> PureWindowsPath | None:
    return PureWindowsPath(value) if value else None


@dataclass(frozen=True)
class Policy:
    admin_group_sids: frozenset
    logon_window: timedelta
    flow_window: timedelta
    dns_window: timedelta
    client_networks: tuple
    destination_networks: tuple
    destination_ports: frozenset
    protocols: frozenset
    expected_images: frozenset

    @classmethod
    def load(cls, config: dict) -> "Policy":
        net = config["case_b"]
        policy = cls(frozenset(account_sid(sid) for sid in config["admin_group_sids"]),
                     timedelta(seconds=config["logon_window_seconds"]),
                     timedelta(seconds=net["flow_window_seconds"]),
                     timedelta(seconds=net["dns_window_seconds"]),
                     tuple(ip_network(value) for value in net["client_networks"]),
                     tuple(ip_network(value) for value in net["destination_networks"]),
                     frozenset(net["destination_ports"]), frozenset(net["protocols"]),
                     frozenset(image_path(value) for value in net["expected_images"]))
        if None in policy.admin_group_sids or None in policy.expected_images:
            raise ValueError("policy contains an empty SID or image path")
        if min(policy.logon_window, policy.flow_window, policy.dns_window) < timedelta():
            raise ValueError("correlation windows must be nonnegative")
        return policy

    def in_network_scope(self, flow: Flow | None) -> bool:
        return (flow is not None and flow.protocol in self.protocols
                and flow.destination_port in self.destination_ports
                and any(ip_address(flow.source_ip) in net for net in self.client_networks)
                and any(ip_address(flow.destination_ip) in net for net in self.destination_networks))


@dataclass(frozen=True)
class Approval:
    approval_id: str
    host: str
    actor_sid: str
    member_sid: str
    group_sid: str
    start: datetime
    end: datetime

    @classmethod
    def load(cls, record: dict) -> "Approval":
        sids = [account_sid(record[key]) for key in ("actor_sid", "member_sid", "group_sid")]
        start, end = utc(record["start"]), utc(record["end"])
        if None in sids or start > end or not record["approval_id"] or not host_name(record["host"]):
            raise ValueError(f"invalid approval {record['approval_id']!r}")
        return cls(record["approval_id"], host_name(record["host"]), *sids, start, end)

    def matches(self, event: Event) -> bool:
        return (event.host == self.host and event.actor_sid == self.actor_sid
                and event.member_sid == self.member_sid and event.group_sid == self.group_sid
                and self.start <= event.timestamp <= self.end)


@dataclass(frozen=True)
class Case:
    case_type: str
    anchor: Event
    status: str
    reasons: tuple[str, ...]
    evidence: tuple[Event, ...]
    approval_ids: tuple[str, ...] = ()

    @property
    def incident_id(self) -> str:
        return stable_id(self.case_type, self.anchor.event_uid)


def _index(events: Iterable[Event], key) -> dict:
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


def _between(events: list[Event], start: datetime, end: datetime) -> list[Event]:
    by_time = lambda event: event.timestamp
    return events[bisect_left(events, start, key=by_time):bisect_right(events, end, key=by_time)]


def _is_admin_change(event: Event, policy: Policy) -> bool:
    return (event.source == "windows-security" and event.event_id == "4732"
            and event.group_sid in policy.admin_group_sids)


def _case_a(events: list[Event], approvals: list[Approval], policy: Policy) -> Iterable[Case]:
    logons = _index((event for event in events if event.source == "windows-security"
                     and event.event_id == "4624" and event.logon_id),
                    lambda event: (event.host, event.logon_id))
    for change in events:
        if not _is_admin_change(change, policy):
            continue
        nearby = _between(logons.get((change.host, change.logon_id), []),
                          change.timestamp - policy.logon_window, change.timestamp)
        # If both account SIDs are present, a conflict cannot confirm the session.
        logon = next((event for event in reversed(nearby)
                      if not event.actor_sid or not change.actor_sid
                      or event.actor_sid == change.actor_sid), None)
        matched = tuple(sorted({approval.approval_id for approval in approvals
                                if approval.matches(change)}))
        reasons = ("approval_matched" if matched else "approval_not_found",)
        if logon is None:
            yield Case("case-a", change, "incomplete", reasons + ("logon_evidence_missing",),
                       (change,), matched)
        else:
            yield Case("case-a", change, "approved" if matched else "review", reasons,
                       (logon, change), matched)


def _reciprocal_windows(windows: list[Event], target: Event, window: timedelta) -> list[Event]:
    return _between(windows, target.timestamp - window, target.timestamp + window)


def _dns_evidence(connection: Event, sysmon_dns: dict, zeek_dns: dict,
                  window: timedelta) -> list[Event]:
    if not connection.process_guid or connection.flow is None:
        return []
    start, end = connection.timestamp - window, connection.timestamp
    local = _between(sysmon_dns.get((connection.host, connection.process_guid), []), start, end)
    queries = {event.query for event in local}
    remote = _between(zeek_dns.get(connection.flow.source_ip, []), start, end)
    # Only include name resolution that also names the destination as an answer.
    destination = ip_address(connection.flow.destination_ip)
    remote = [event for event in remote if event.query in queries
              and str(destination) in event.answers]
    matched_names = {event.query for event in remote}
    return [event for event in local if event.query in matched_names] + remote


def _case_b(events: list[Event], policy: Policy) -> Iterable[Case]:
    processes = _index((event for event in events if event.source == "sysmon"
                        and event.event_id == "1" and event.process_guid),
                       lambda event: (event.host, event.process_guid))
    local_dns = _index((event for event in events if event.source == "sysmon"
                        and event.event_id == "22" and event.query),
                       lambda event: (event.host, event.process_guid))
    remote_dns = _index((event for event in events if event.source == "zeek-dns" and event.query),
                        lambda event: event.client_ip)
    connections = [event for event in events if policy.in_network_scope(event.flow)]
    local = _index((event for event in connections if event.source == "sysmon"), lambda event: event.flow)
    remote = _index((event for event in connections if event.source == "zeek-conn"), lambda event: event.flow)

    for connection in connections:
        if connection.source == "zeek-conn":
            if not _reciprocal_windows(local.get(connection.flow, []), connection, policy.flow_window):
                yield Case("case-b", connection, "incomplete",
                           ("sysmon_connection_missing",), (connection,))
            continue

        creation = processes.get((connection.host, connection.process_guid), [])
        candidates = creation[:bisect_right(creation, connection.timestamp,
                                            key=lambda event: event.timestamp)]
        process = candidates[-1] if candidates else None
        evidence = [connection]
        reasons = []
        image = image_path(process.image) if process else None
        if process is not None:
            evidence.append(process)
        if image is None:
            reasons.append("process_creation_missing")
        elif connection.image and image != image_path(connection.image):
            reasons.append("process_image_conflict")
        elif image in policy.expected_images:
            continue
        else:
            reasons.append("unexpected_process")

        peers = _reciprocal_windows(remote.get(connection.flow, []), connection, policy.flow_window)
        if not peers:
            reasons.append("zeek_connection_missing")
        elif len(peers) == 1 and len(_reciprocal_windows(
                local[connection.flow], peers[0], policy.flow_window)) == 1:
            evidence.append(peers[0])
        else:
            reasons.append("flow_match_ambiguous")
        evidence.extend(_dns_evidence(connection, local_dns, remote_dns, policy.dns_window))
        status = "review" if reasons == ["unexpected_process"] else "incomplete"
        yield Case("case-b", connection, status, tuple(reasons),
                   tuple(sorted(evidence, key=event_order)))


def correlate(events: list[Event], approvals: list[Approval], policy: Policy) -> list[Case]:
    cases = [*_case_a(events, approvals, policy), *_case_b(events, policy)]
    return sorted(cases, key=lambda case: event_order(case.anchor))


def baseline(events: list[Event], policy: Policy) -> Iterable[tuple[str, Event]]:
    """Alert on one in-scope change or outbound endpoint connection per anchor."""
    for event in events:
        if _is_admin_change(event, policy):
            yield "case-a", event
        elif event.source == "sysmon" and policy.in_network_scope(event.flow):
            yield "case-b", event
