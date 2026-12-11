import csv
import json
import re

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
from statistics import mean, median

ROOT = Path("T08/T08_4_Service_Failure/4e4d1a8e")
OUT = ROOT / "Corrected_Results"

STREAM = "6aee696d1965bac1c24b8cb6"

def load(name):
    return json.loads(
        (ROOT / name).read_text(encoding="utf-8-sig")
    )

def dt(value):
    value = re.sub(
        r"(\.\d{6})\d+", r"\1", value
    )

    d = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    return d if d.tzinfo else d.replace(
        tzinfo=timezone.utc
    )

def contains(text, unit):
    return bool(re.search(
        r"(?<![A-Za-z0-9])" +
        re.escape(unit) +
        r"(?![A-Za-z0-9])",
        str(text),
        re.I
    ))

old_summary = load("T08_4_Summary.json")
old_rows = load("T08_4_Case_Results.json")

source = load("windows_source.json")
raw = load("latest_raw_logs.json")
events = load("latest_raw_events.json")

recovered = load(
    "Windows_RecordID_Raw_Search.json"
)["hits"]["hits"]

diagnosis = load(
    "Windows_RecordID_Diagnosis.json"
)

polls = load("event_visibility_poll.json")

definitions = {
    "L": load("definition_L.json")["id"],
    "W": load("definition_W.json")["id"]
}

last_poll = dt(polls[-1]["checked_utc"])

assert len(old_rows) == 12
assert len(source) == 9
assert len(events) == old_summary["event_count"]
assert old_summary["linux"]["experiment_validity"] == "PASS"

for eid, expected in [("7000", 3), ("7045", 6)]:

    d = diagnosis["summary"][eid]

    assert d["source"] == expected
    assert d["indexed"] == expected
    assert d["missing"] == 0
    assert d["duplicate_matches"] == 0
    assert d["stream_pass"] == expected

# Preserve original raw documents.
# Add the recovered Windows records.

merged = {
    (h["_index"], h["_id"]): h
    for h in raw
}

for h in recovered:
    merged[(h["_index"], h["_id"])] = h

all_logs = list(merged.values())

def own(hit, unit):

    x = hit["_source"]

    return any(
        contains(x.get(k, ""), unit)
        for k in [
            "message",
            "full_message",
            "ServiceName",
            "ImagePath",
            "param1"
        ]
    )

# Associate the original events with their cases.

event_map = {
    r["case"]: [] for r in old_rows
}

unmatched = []

for h in events:

    x = h["_source"]
    text = json.dumps(x)
    context = str(x.get("origin_context") or "")

    candidates = {
        r["case"]
        for r in old_rows
        if contains(text, r["unit"])
    }

    for log in all_logs:

        ids = [
            log.get("_id"),
            log["_source"].get("gl2_message_id")
        ]

        if any(
            i and contains(context, str(i))
            for i in ids
        ):
            candidates.update(
                r["case"]
                for r in old_rows
                if own(log, r["unit"])
            )

    if len(candidates) == 1:
        event_map[next(iter(candidates))].append(x)
    else:
        unmatched.append(h)

assert not unmatched, "Unmatched events"

rows = []

print("===== CORRECTED CASE RESULTS =====")

for original in old_rows:

    r = dict(original)

    own_events = event_map[r["case"]]

    assert len(own_events) == original["event_count"]

    assert all(
        e["event_definition_id"] ==
        definitions[r["os"]]
        for e in own_events
    )

    if r["os"] == "L":

        assert r["input_validity"]
        rows.append(r)
        continue

    unit = r["unit"]

    ss = [
        s for s in source
        if s["unit"] == unit
    ]

    srcf = [
        s for s in ss
        if int(s["event_id"]) == 7000
    ]

    srcn = [
        s for s in ss
        if int(s["event_id"]) == 7045
    ]

    matched = []

    for s in ss:

        eid = int(s["event_id"])
        rid = int(s["record_id"])

        hits = []

        for h in recovered:

            x = h["_source"]

            if str(x.get("RecordNumber")) != str(rid):
                continue

            if str(x.get("EventID")) != str(eid):
                continue

            if x.get("source") != "windows-server":
                continue

            if x.get("Channel") != "System":
                continue

            if STREAM not in x.get("streams", []):
                continue

            if not own(h, unit):
                continue

            difference = abs(
                (
                    dt(x["timestamp"]) -
                    dt(s["created_utc"])
                ).total_seconds()
            )

            if difference > 2:
                continue

            hits.append(h)

        assert len(hits) == 1, (
            unit, rid, len(hits)
        )

        x = hits[0]["_source"]

        if eid == 7045:
            assert x.get("ServiceName", "").lower() == unit.lower()

        assert dt(
            x["gl2_processing_timestamp"]
        ) <= last_poll

        matched.extend(hits)

    indexed_f = [
        h for h in matched
        if int(h["_source"]["EventID"]) == 7000
    ]

    indexed_n = [
        h for h in matched
        if int(h["_source"]["EventID"]) == 7045
    ]

    ids_match = Counter(
        int(s["record_id"]) for s in ss
    ) == Counter(
        int(h["_source"]["RecordNumber"])
        for h in matched
    )

    expected = r["expected_event"]

    valid = (
        len(srcf) == len(indexed_f) == int(expected)
        and len(srcn) == len(indexed_n) == 1
        and ids_match
    )

    detected = bool(own_events)

    if not valid:
        label = "INVALID"
    elif expected:
        label = "TP" if detected else "FN"
    else:
        label = "FP" if detected else "TN"

    latency = None

    if valid and expected and detected:

        first_event = min(
            dt(x["timestamp_processing"])
            for x in own_events
        )

        latency = (
            first_event -
            dt(srcf[0]["created_utc"])
        ).total_seconds()

        if latency < 0:
            label = "INVALID"

    r.update({
        "source_failure": len(srcf),
        "indexed_failure": len(indexed_f),
        "source_control": len(srcn),
        "indexed_control": len(indexed_n),
        "record_id_match": ids_match,
        "input_validity": valid,
        "wrong_definition": False,
        "event_count": len(own_events),
        "detected": detected,
        "classification": label,
        "detection_latency_s": latency
    })

    rows.append(r)

    print(json.dumps(r))

def summarize(rs):

    matrix = {
        k: sum(
            r["classification"] == k
            for r in rs
        )
        for k in ["TP", "TN", "FP", "FN", "INVALID"]
    }

    tp, tn, fp, fn = [
        matrix[k] for k in ["TP", "TN", "FP", "FN"]
    ]

    valid = matrix["INVALID"] == 0

    def ratio(a, b):
        return a / b if valid and b else None

    lat = [
        r["detection_latency_s"]
        for r in rs
        if r["classification"] == "TP"
    ]

    return {
        "experiment_validity":
            "PASS" if valid else "REVIEW_REQUIRED",
        "cases": len(rs),
        "confusion_matrix": matrix,
        "accuracy": ratio(tp + tn, tp + tn + fp + fn),
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1_score": ratio(2*tp, 2*tp + fp + fn),
        "event_count": sum(r["event_count"] for r in rs),
        "latency_mean_s": mean(lat) if valid and lat else None,
        "latency_median_s": median(lat) if valid and lat else None,
        "latency_min_s": min(lat) if valid and lat else None,
        "latency_max_s": max(lat) if valid and lat else None
    }

result = {
    "run_id": "4e4d1a8e",
    **summarize(rows),
    "linux": summarize([
        r for r in rows if r["os"] == "L"
    ]),
    "windows": summarize([
        r for r in rows if r["os"] == "W"
    ]),
    "original_validity":
        old_summary["experiment_validity"],
    "reprocessed": True,
    "new_logs_generated": 0,
    "original_events_preserved": True,
    "unmatched_events": len(unmatched),
    "windows_source_records": len(source),
    "notification_delivery_tested": False,
    "correction_reason":
        "Truncated message field excluded EventID 7045",
    "recovery_method":
        "RecordNumber, EventID, ServiceName and timestamp",
    "recovery_limitation":
        "Retrospective index lookup; processing timestamps "
        "precede final original poll, but original search "
        "visibility of recovered records was not measured.",
    "reprocessed_at_utc":
        datetime.now(timezone.utc).isoformat()
}

OUT.mkdir(parents=True, exist_ok=False)

def save(name, data):
    (OUT / name).write_text(
        json.dumps(data, indent=2),
        encoding="utf-8"
    )

save("T08_4_Corrected_Summary.json", result)
save("T08_4_Corrected_Cases.json", rows)
save("Corrected_Raw_Logs.json", all_logs)

with (OUT / "T08_4_Corrected_Cases.csv").open(
    "w", newline="", encoding="utf-8-sig"
) as f:

    w = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )

    w.writeheader()
    w.writerows(rows)

print("\n===== T08.4 CORRECTED FINAL RESULT =====")
print(json.dumps(result, indent=2))
print("EVIDENCE:", OUT.resolve())
print("REPROCESSING COMPLETED")
