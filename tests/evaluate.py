"""Compare both methods on the same independently labeled synthetic case units."""

from collections import Counter
import json

from soc_lab.__main__ import FIXTURES, ROOT, load_json, load_scenario
from soc_lab.correlation import Approval, Policy, baseline, correlate
from soc_lab.events import read_events


def _metrics(by_key: dict, alerts: set) -> dict:
    unknown = alerts - by_key.keys()
    if unknown:
        raise ValueError(f"unlabeled case anchor(s): {sorted(unknown)}")
    classes = {"TP": [], "FP": [], "FN": [], "TN": []}
    classification = {(True, True): "TP", (True, False): "FP",
                      (False, True): "FN", (False, False): "TN"}
    for key, truth in by_key.items():
        predicted = key in alerts
        classes[classification[predicted, truth["review"]]].append(truth["id"])
    tp, fp, fn, tn = (len(classes[key]) for key in ("TP", "FP", "FN", "TN"))
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "precision_pct": round(100 * tp / (tp + fp), 2) if tp + fp else None,
            "recall_pct": round(100 * tp / (tp + fn), 2) if tp + fn else None,
            "case_ids": classes}


def evaluate() -> dict:
    policy = Policy.load(load_json(FIXTURES / "policy.json"))
    inputs, changes = load_scenario("evaluation")
    approvals = [Approval.load(item) for item in load_json(changes)]
    events = read_events(inputs, ROOT)
    cases = correlate(events, approvals, policy)
    baseline_alerts = {(kind, event.raw_ref) for kind, event in baseline(events, policy)}
    correlation_alerts = {(case.case_type, case.anchor.raw_ref)
                          for case in cases if case.status == "review"}
    truth = load_json(ROOT / "tests" / "evaluation_truth.json")
    by_key = {(label["case_type"], label["raw_ref"]): label for label in truth}
    if len(by_key) != len(truth) or len({item["id"] for item in truth}) != len(truth):
        raise ValueError("duplicate evaluation labels")
    available = {event.raw_ref for event in events}
    if any(item["raw_ref"] not in available for item in truth):
        raise ValueError("evaluation label points to a missing anchor")

    doubled = correlate(read_events(inputs + inputs, ROOT), approvals, policy)
    duplicate_ids = Counter(case.incident_id for case in doubled)
    original_ids = Counter(case.incident_id for case in cases)
    partial = correlate(read_events([entry for entry in inputs if entry[0] != "zeek-conn"], ROOT),
                        approvals, policy)
    partial_by_id = {case.incident_id: case for case in partial}
    full_network_reviews = [case for case in cases if case.case_type == "case-b"
                            and case.status == "review"]
    source_drop_correct = sum(partial_by_id.get(case.incident_id) is not None
                              and partial_by_id[case.incident_id].status == "incomplete"
                              and "zeek_connection_missing" in partial_by_id[case.incident_id].reasons
                              for case in full_network_reviews)
    return {
        "dataset": "synthetic lab evaluation",
        "case_units": len(truth),
        "baseline": _metrics(by_key, baseline_alerts),
        "correlation": _metrics(by_key, correlation_alerts),
        "repeat_replay": {"initial_case_records": len(cases), "doubled_case_records": len(doubled),
                          "extra_incidents": sum((duplicate_ids - original_ids).values()),
                          "same_case_records": doubled == cases},
        "remove_zeek_conn": {"eligible_review_cases": len(full_network_reviews),
                             "correctly_marked_incomplete": source_drop_correct},
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
