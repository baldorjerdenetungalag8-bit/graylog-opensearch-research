import json
import csv
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path("T08")
OUT = ROOT / "T08_6_Final_Summary"

tests = [
    ("T08.2", "Linux SSH",
     ROOT / "T08_2_Linux_SSH/1ff7e1ae",
     "1ff7e1ae"),

    ("T08.3", "Windows Failed Logon",
     ROOT / "T08_3_Windows_Logon/8aee585f",
     "8aee585f"),

    ("T08.4", "Service Failure",
     ROOT / "T08_4_Service_Failure/4e4d1a8e/Corrected_Results",
     "4e4d1a8e"),

    ("T08.5", "Linux OOM",
     ROOT / "T08_5_Linux_OOM/4fee2c61",
     "4fee2c61")
]


def get_event_count(folder, summary):

    if "event_count" in summary:
        return int(summary["event_count"])

    candidates = []

    for p in folder.glob("*.json"):

        try:
            data = json.loads(
                p.read_text(encoding="utf-8-sig")
            )
        except (ValueError, OSError):
            continue

        if not isinstance(data, list):
            continue

        if len(data) != summary["cases"]:
            continue

        if not all(
            isinstance(r, dict)
            and "case" in r
            and "event_count" in r
            and "classification" in r
            for r in data
        ):
            continue

        if len({r["case"] for r in data}) != len(data):
            continue

        matrix = {
            k: sum(r["classification"] == k for r in data)
            for k in ["TP", "TN", "FP", "FN", "INVALID"]
        }

        if matrix != summary["confusion_matrix"]:
            continue

        counts = [int(r["event_count"]) for r in data]

        assert all(n >= 0 for n in counts)

        candidates.append((p, sum(counts)))

    assert candidates, (
        "Case results not found: " + str(folder)
    )

    totals = {n for p, n in candidates}

    assert len(totals) == 1, candidates

    total = totals.pop()

    print("Event count recovered:", total)
    print("Evidence:", candidates[0][0])

    return total


rows = []

for phase, name, folder, run_id in tests:

    assert folder.is_dir(), str(folder)

    candidates = []

    for p in folder.glob("*.json"):
        try:
            d = json.loads(
                p.read_text(encoding="utf-8-sig")
            )
        except (ValueError, OSError):
            continue

        if not isinstance(d, dict):
            continue

        if (
            d.get("run_id") == run_id
            and d.get("experiment_validity") == "PASS"
            and d.get("cases") == 12
            and "confusion_matrix" in d
            and "accuracy" in d
        ):
            candidates.append((p, d))

    assert len(candidates) == 1, (
        phase, [str(p) for p, d in candidates]
    )

    p, d = candidates[0]
    m = d["confusion_matrix"]

    assert sum(m.values()) == d["cases"]
    assert m["INVALID"] == 0

    row = {
        "phase": phase,
        "test": name,
        "run_id": run_id,
        "cases": d["cases"],
        "TP": m["TP"],
        "TN": m["TN"],
        "FP": m["FP"],
        "FN": m["FN"],
        "INVALID": m["INVALID"],
        "accuracy": d["accuracy"],
        "precision": d["precision"],
        "recall": d["recall"],
        "f1_score": d["f1_score"],
        "event_count": get_event_count(folder, d),
        "latency_mean_s": d["latency_mean_s"],
        "latency_median_s": d["latency_median_s"],
        "latency_min_s": d["latency_min_s"],
        "latency_max_s": d["latency_max_s"],
        "evidence_file": str(p)
    }

    rows.append(row)
    print(phase, name, "PASS")

matrix = {
    k: sum(r[k] for r in rows)
    for k in ["TP", "TN", "FP", "FN", "INVALID"]
}

tp = matrix["TP"]
tn = matrix["TN"]
fp = matrix["FP"]
fn = matrix["FN"]

total = sum(r["cases"] for r in rows)
events = sum(r["event_count"] for r in rows)

assert total == 48
assert matrix == {
    "TP": 24, "TN": 24,
    "FP": 0, "FN": 0, "INVALID": 0
}
assert events == 118

summary = {
    "status": "PASS",
    "tests": len(rows),
    "total_cases": total,
    "confusion_matrix": matrix,
    "accuracy": (tp + tn) / total,
    "precision": tp / (tp + fp),
    "recall": tp / (tp + fn),
    "f1_score": 2 * tp / (2 * tp + fp + fn),
    "total_events": events,
    "additional_repeated_events": events - tp,
    "notification_delivery_tested": False,
    "dashboard_absolute_ui_reconciliation":
        "not_confirmed",
    "limitations": [
        "Controlled test cases only",
        "Linux SSH logs were synthetic",
        "Windows authentication logs were native events",
        "Windows service control records were reprocessed",
        "OOM test was limited to memory cgroups",
        "Latency depends on scheduling phase",
        "External notification delivery was not tested"
    ],
    "created_at_utc":
        datetime.now(timezone.utc).isoformat()
}

OUT.mkdir(parents=True, exist_ok=True)

(OUT / "T08_Final_Summary.json").write_text(
    json.dumps(summary, indent=2),
    encoding="utf-8"
)

(OUT / "T08_All_Tests.json").write_text(
    json.dumps(rows, indent=2),
    encoding="utf-8"
)

with (OUT / "T08_All_Tests.csv").open(
    "w", newline="", encoding="utf-8-sig"
) as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)

print("\n===== T08 FINAL SUMMARY =====")
print(json.dumps(summary, indent=2))
print("SAVED:", OUT.resolve())
print("T08.6 COMPLETED")
