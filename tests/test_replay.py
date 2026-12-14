from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

from soc_lab.__main__ import FIXTURES, ROOT, load_json, load_scenario
from soc_lab.correlation import Approval, Policy, correlate
from soc_lab.events import event_order, read_events, utc
from tests.evaluate import evaluate


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.load(load_json(FIXTURES / "policy.json"))

    def scenario(self, name):
        files, changes = load_scenario(name)
        return read_events(files, ROOT), [Approval.load(entry) for entry in load_json(changes)]

    def test_named_scenarios_match_external_expectations(self):
        for name, expected in load_json(ROOT / "tests" / "expected.json").items():
            with self.subTest(name=name):
                events, approvals = self.scenario(name)
                cases = correlate(events, approvals, self.policy)
                actual = [{"type": case.case_type, "status": case.status,
                           "reasons": list(case.reasons),
                           "evidence": [event.event_id for event in case.evidence]} for case in cases]
                self.assertEqual(actual, expected)

    def test_login_requires_host_session_prior_time_and_consistent_actor(self):
        (login, change), _ = self.scenario("case-a")
        wrong_logons = (
            replace(login, host="another.example.test"),
            replace(login, logon_id="0x999"),
            replace(login, timestamp=change.timestamp + timedelta(microseconds=1)),
            replace(login, actor_sid=change.member_sid),
        )
        for other in wrong_logons:
            with self.subTest(logon=other):
                [case] = correlate(sorted([other, change], key=event_order), [], self.policy)
                self.assertEqual(case.status, "incomplete")
                self.assertEqual(case.evidence, (change,))

    def test_approval_requires_all_dimensions_and_valid_time(self):
        events, [complete] = self.scenario("case-a-approved")
        [approved] = correlate(events, [complete], self.policy)
        self.assertEqual(approved.approval_ids, ("CHG-SYN-001",))
        changes = (
            replace(complete, host="wrong.example.test"),
            replace(complete, actor_sid=complete.member_sid),
            replace(complete, member_sid=complete.actor_sid),
            replace(complete, group_sid="S-1-5-32-545"),
            replace(complete, end=complete.end - timedelta(microseconds=1)),
            replace(complete, start=complete.end + timedelta(microseconds=1),
                    end=complete.end + timedelta(seconds=1)),
        )
        for unmatched in changes:
            with self.subTest(approval=unmatched):
                [case] = correlate(events, [unmatched], self.policy)
                self.assertEqual(case.status, "review")
                self.assertEqual(case.approval_ids, ())

    def test_late_record_updates_same_case_and_replay_deduplicates(self):
        early, _ = self.scenario("case-c-missing")
        later, _ = self.scenario("case-c")
        [incomplete] = correlate(early, [], self.policy)
        [complete] = correlate(later, [], self.policy)
        self.assertEqual(incomplete.incident_id, complete.incident_id)
        self.assertEqual([event.event_id for event in complete.evidence], ["4624", "4732"])

        inputs, _ = load_scenario("case-c")
        repeated = read_events(inputs + inputs + list(reversed(inputs)), ROOT)
        self.assertEqual(repeated, later)
        self.assertEqual(correlate(repeated, [], self.policy), [complete])

    def test_b_returns_same_endpoint_case_when_flow_evidence_arrives(self):
        events, _ = self.scenario("case-b")
        complete = correlate(events, [], self.policy)[0]
        partial = correlate([event for event in events if event.source != "zeek-conn"],
                            [], self.policy)[0]
        self.assertEqual(complete.incident_id, partial.incident_id)
        self.assertEqual(partial.status, "incomplete")
        self.assertIn("zeek_connection_missing", partial.reasons)
        for case in correlate([event for event in events if event.source != "sysmon"],
                              [], self.policy):
            self.assertEqual(case.status, "incomplete")
            self.assertEqual(case.reasons, ("sysmon_connection_missing",))

    def test_b_requires_creation_and_does_not_guess_ambiguous_flows(self):
        events, _ = self.scenario("case-b")
        [original] = correlate(events, [], self.policy)
        process = next(event for event in original.evidence if event.event_id == "1")
        remote = next(event for event in original.evidence if event.source == "zeek-conn")
        missing_process = [case for case in correlate(
            [event for event in events if event != process], [], self.policy)
            if case.incident_id == original.incident_id][0]
        self.assertEqual(missing_process.reasons, ("process_creation_missing",))
        duplicate_tuple = replace(remote, event_uid="other-uid", raw_ref="extra#L1")
        shuffled = sorted([*events, duplicate_tuple], key=event_order)
        [ambiguous] = correlate(shuffled, [], self.policy)
        self.assertEqual(ambiguous.status, "incomplete")
        self.assertIn("flow_match_ambiguous", ambiguous.reasons)
        self.assertFalse(any(event.source == "zeek-conn" for event in ambiguous.evidence))

    def test_flow_compares_direction_protocol_ports_addresses_and_time(self):
        events, _ = self.scenario("case-b")
        [original] = correlate(events, [], self.policy)
        remote = next(event for event in original.evidence if event.source == "zeek-conn")
        flow = remote.flow
        different = (
            replace(remote, flow=flow._replace(source_port=flow.source_port + 1)),
            replace(remote, flow=flow._replace(destination_port=8443)),
            replace(remote, flow=flow._replace(destination_ip="198.51.100.222")),
            replace(remote, flow=flow._replace(source_ip="192.0.2.222")),
            replace(remote, flow=flow._replace(protocol="udp")),
            replace(remote, timestamp=original.anchor.timestamp + timedelta(seconds=3, microseconds=1)),
        )
        for candidate in different:
            with self.subTest(flow=candidate):
                changed = sorted([event for event in events if event != remote] + [candidate],
                                 key=event_order)
                case = next(case for case in correlate(changed, [], self.policy)
                            if case.incident_id == original.incident_id)
                self.assertIn("zeek_connection_missing", case.reasons)
                self.assertEqual(case.status, "incomplete")

    def test_windows_timestamp_uses_event_time_and_handles_raw_payload(self):
        payload = json.loads((FIXTURES / "development" / "case-b-sysmon.jsonl")
                             .read_text(encoding="utf-8").splitlines()[0])["data"]
        payload["win"]["eventdata"]["utcTime"] = "2025-01-15 09:10:00.123"
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sysmon.jsonl"
            path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            [event] = read_events([("wazuh", path)], path.parent)
        self.assertEqual(event.timestamp, utc("2025-01-15T16:10:00.123+07:00"))
        self.assertEqual(event.raw_ref, "sysmon.jsonl#L1")
        self.assertEqual(utc("2025-01-15T09:10:00.1234567Z"),
                         utc("2025-01-15T09:10:00.123456Z"))

    def test_cli_writes_deterministic_reports_with_resolvable_raw_references(self):
        with TemporaryDirectory() as directory:
            args = [sys.executable, "-m", "soc_lab", "replay", "--scenario", "case-a",
                    "--output-dir", directory]
            subprocess.run(args, cwd=ROOT, check=True, capture_output=True)
            json_path = Path(directory) / "incidents.json"
            md_path = Path(directory) / "timeline.md"
            first = json_path.read_bytes(), md_path.read_bytes()
            subprocess.run(args, cwd=ROOT, check=True, capture_output=True)
            self.assertEqual(first, (json_path.read_bytes(), md_path.read_bytes()))
            report = load_json(json_path)
            self.assertEqual(report["dataset"], "synthetic")
            self.assertEqual(report["summary"], {"review": 1, "approved": 0, "incomplete": 0})
            self.assertIn(report["report_id"], md_path.read_text(encoding="utf-8"))
            for event in report["cases"][0]["evidence"]:
                path, line = event["raw_ref"].rsplit("#L", 1)
                records = (ROOT / path).read_text(encoding="utf-8").splitlines()
                actual = json.loads(records[int(line) - 1])["data"]["win"]["system"]["eventID"]
                self.assertEqual(actual, event["event_id"])

    def test_held_out_evaluation_and_source_drop(self):
        result = evaluate()
        self.assertEqual(result["case_units"], 13)
        self.assertEqual([result["baseline"][key] for key in ("TP", "FP", "FN", "TN")], [7, 4, 1, 1])
        self.assertEqual([result["correlation"][key] for key in ("TP", "FP", "FN", "TN")], [4, 0, 4, 5])
        self.assertEqual(result["repeat_replay"]["extra_incidents"], 0)
        self.assertTrue(result["repeat_replay"]["same_case_records"])
        self.assertEqual(result["remove_zeek_conn"], {"eligible_review_cases": 2,
                                                     "correctly_marked_incomplete": 2})

    def test_wazuh_xml_field_contract_against_synthetic_logtest_inputs(self):
        directory = ROOT / "wazuh"
        rule = ET.parse(directory / "local_rules.xml").find("rule")
        expectations = load_json(directory / "logtest" / "expected.json")
        self.assertEqual(rule.attrib["id"], expectations["custom_rule_id"])
        self.assertEqual(rule.findtext("if_sid"), "60154")
        self.assertEqual(rule.findtext("field[@name='win.eventdata.targetSid']"),
                         "^" + "|".join(sorted(self.policy.admin_group_sids)) + "$")
        lines = (directory / "logtest" / "synthetic-eventchannel.jsonl").read_text(
            encoding="utf-8").splitlines()
        for expected in expectations["cases"]:
            payload = json.loads(lines[expected["line"] - 1])["win"]
            actual = all(re.fullmatch(field.text,
                                      str(payload[section].get(key, "")))
                         for field in rule.findall("field")
                         for _, section, key in [field.attrib["name"].split(".")])
            self.assertEqual(actual, expected["matches_custom_rule"])
