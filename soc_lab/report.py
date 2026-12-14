"""Machine-readable cases and a cited, event-time timeline."""

from collections import Counter
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .correlation import Case
from .events import Event, stable_id, timestamp_text


LABELS = {
    "review": "เปิดตรวจสอบ",
    "approved": "งานบำรุงรักษาที่ได้รับอนุมัติ",
    "incomplete": "หลักฐานไม่ครบ",
}
REASONS = {
    "approval_matched": "ใบอนุมัติตรงกับเครื่อง ผู้ดำเนินการ สมาชิก กลุ่ม และเวลา",
    "approval_not_found": "ไม่พบใบอนุมัติที่ตรงครบทุกเงื่อนไข",
    "logon_evidence_missing": "ไม่พบ 4624 ที่ยืนยันเซสชันของการเปลี่ยนสมาชิก",
    "sysmon_connection_missing": "ไม่พบ Sysmon 3 ที่ระบุโปรเซสต้นทางของ Zeek flow",
    "process_creation_missing": "ไม่พบ Sysmon 1 ที่ยืนยันโปรเซสพร้อมพาธจาก ProcessGuid",
    "process_image_conflict": "พาธของโปรเซสใน Sysmon 1 และ 3 ขัดกัน",
    "unexpected_process": "โปรเซสอยู่นอกโปรไฟล์สำหรับการเชื่อมต่อนี้",
    "zeek_connection_missing": "ไม่พบ Zeek conn ที่จับคู่กับการเชื่อมต่อ",
    "flow_match_ambiguous": "พบ flow ที่เป็นไปได้หลายคู่ในหน้าต่างเวลา",
}
QUESTIONS = {
    "approval_not_found": "มีใบอนุมัติหรือบันทึกการเปลี่ยนแปลงจากอีกระบบหรือไม่",
    "logon_evidence_missing": "เหตุการณ์ล็อกอินของเซสชันนี้ถูกเก็บไว้ที่ใด",
    "sysmon_connection_missing": "โปรเซสใดบนเครื่องต้นทางสร้างการเชื่อมต่อ",
    "process_creation_missing": "มีบันทึกการเริ่มโปรเซสของ ProcessGuid นี้หรือไม่",
    "process_image_conflict": "พาธใดตรงกับโปรเซสที่สร้างการเชื่อมต่อ",
    "unexpected_process": "การเชื่อมต่อนี้เป็นกิจกรรมที่เจ้าของระบบคาดไว้หรือไม่",
    "zeek_connection_missing": "เซนเซอร์มีหลักฐานของ flow นี้ในช่วงเวลาดังกล่าวหรือไม่",
    "flow_match_ambiguous": "มีหลักฐานเพิ่มที่ช่วยระบุ Zeek flow ที่ตรงกันหรือไม่",
}


def serialize_event(event: Event) -> dict:
    fields = ("event_uid", "source", "host", "event_id", "logon_id", "raw_ref")
    output = {name: getattr(event, name) for name in fields}
    output["timestamp"] = timestamp_text(event.timestamp)
    for name in ("process_guid", "image", "actor_sid", "member_sid", "group_sid",
                 "client_ip", "query", "answers"):
        value = getattr(event, name)
        if value:
            output[name] = value
    if event.flow:
        output["flow"] = event.flow._asdict()
    return output


def report(cases: list[Case], scenario: str, dataset: str, event_count: int) -> dict:
    statuses = Counter(case.status for case in cases)
    result = {
        "schema_version": 1, "scenario": scenario, "dataset": dataset,
        "unique_normalized_events": event_count,
        "summary": {status: statuses[status] for status in LABELS},
        "cases": [
            {"incident_id": case.incident_id, "case_type": case.case_type,
             "status": case.status, "anchor_uid": case.anchor.event_uid,
             "anchor_raw_ref": case.anchor.raw_ref, "reasons": list(case.reasons),
             "approval_ids": list(case.approval_ids),
             "open_questions": [QUESTIONS[reason] for reason in case.reasons if reason in QUESTIONS],
             "evidence": [serialize_event(event) for event in case.evidence]}
            for case in cases
        ],
    }
    result["report_id"] = stable_id("replay", result)
    return result


def _code(value: str) -> str:
    clean = value.replace("\r", " ").replace("\n", " ").replace("|", "&#124;")
    delimiter = "`"
    while delimiter in clean:
        delimiter += "`"
    return f"{delimiter} {clean} {delimiter}"


def timeline(data: dict) -> str:
    lines = ["# Timeline", "",
             f"- ชุดข้อมูล {_code(data['dataset'])} · การรัน {_code(data['scenario'])}",
             f"- รายงาน {_code(data['report_id'])}",
             f"- เหตุการณ์หลังตัดซ้ำ {data['unique_normalized_events']}",
             "- " + " · ".join(f"{LABELS[status]} {count}"
                               for status, count in data["summary"].items()), ""]
    for case in data["cases"]:
        lines.extend([f"## {case['case_type'].upper()} · {LABELS[case['status']]}", "",
                      f"- รหัสเคส {_code(case['incident_id'])}"])
        for reason in case["reasons"]:
            lines.append(f"- {REASONS[reason]} ({_code(reason)})")
        if case["approval_ids"]:
            lines.append("- ใบอนุมัติ " + ", ".join(map(_code, case["approval_ids"])))
        lines.extend(["", "| เวลา UTC | แหล่งและ Event ID | รายละเอียด | บรรทัดต้นฉบับ |",
                      "| --- | --- | --- | --- |"])
        for event in case["evidence"]:
            details = [f"{name}={event[name]}" for name in (
                "host", "logon_id", "actor_sid", "member_sid", "group_sid",
                "image", "process_guid", "client_ip", "query",
            ) if event.get(name)]
            if event.get("answers"):
                details.append("answers=" + ", ".join(event["answers"]))
            if event.get("flow"):
                flow = event["flow"]
                details.append(f"{flow['protocol']} [{flow['source_ip']}]:{flow['source_port']} → "
                               f"[{flow['destination_ip']}]:{flow['destination_port']}")
            lines.append(f"| {event['timestamp']} | {event['source']} {event['event_id']} | "
                         f"{_code(' · '.join(details)) if details else '—'} | "
                         f"{_code(event['raw_ref'])} |")
        if case["open_questions"]:
            lines.extend(["", "### คำถามที่ยังเปิดอยู่", ""])
            lines.extend(f"- {question}" for question in case["open_questions"])
        lines.append("")
    return "\n".join(lines) + "\n"


def write_reports(output_dir: Path, data: dict) -> None:
    documents = {"incidents.json": json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                 "timeline.md": timeline(data)}
    output_dir.mkdir(parents=True, exist_ok=True)
    staged = {}
    try:
        for name, content in documents.items():
            with NamedTemporaryFile(dir=output_dir, delete=False, mode="w",
                                    encoding="utf-8", newline="\n") as temporary:
                staged[name] = Path(temporary.name)
                temporary.write(content)
        for name, temporary in staged.items():
            os.replace(temporary, output_dir / name)
    finally:
        for temporary in staged.values():
            temporary.unlink(missing_ok=True)
