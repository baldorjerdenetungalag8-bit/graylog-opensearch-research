import csv
import json
import getpass
from pathlib import Path
from datetime import datetime, timezone
from statistics import mean, stdev

import run_t07_windows_control as b

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "summary" / "T07_3_Windows_Final"
OUT.mkdir(parents=True, exist_ok=True)

b.SUDO_PASSWORD = getpass.getpass("Graylog Linux sudo password: ")

def ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def load_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

def read_csv(path):
    with path.open(encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def write_csv(name, rows):
    with (OUT / name).open(
        "w", newline="", encoding="utf-8-sig"
    ) as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

rows = []
diagnosis = []

for condition in "GH":
    for repetition in range(1, 4):

        phase = f"T07{condition}0{repetition}"
        folder = ROOT / "results" / phase

        s = load_json(folder / "summary.json")

        if condition == "G":
            assert s["status"] == "PASS"
        else:
            validity = load_json(
                ROOT / "summary" / (phase + "_Validity.json")
            )
            assert validity["experiment_validity"] == "PASS"

        rid = s["config"]["run_id"]
        replay = s["replay"]["W"]
        m = s["monitoring"]
        v = s["validation"]["W"]["measurement"]

        raw = load_json(
            folder / (rid + "W_measurement_v2.json")
        )

        missing = sorted(raw.get("missing_sequences", []))
        assert len(missing) == v["missing"]

        resources = read_csv(
            folder / (rid + "_resources_v2.csv")
        )

        system = read_csv(
            folder / (rid + "_system_v2.csv")
        )

        start = ts(replay["wrapper_start"])
        end = ts(replay["wrapper_end"])

        active = [
            r for r in system
            if start <= ts(r["timestamp"]) <= end
        ]

        assert active, phase

        event = replay.get("outage", {})
        recovery = s["validation"]["W"].get("recovery", {})

        late = b.osget(
            "/*/_count",
            {"query": b.query(rid + "W")}
        )

        row = {
            "phase": phase,
            "condition": condition,
            "run_id": rid,
            "generated": replay["generated"],
            "indexed": v["indexed"],
            "unique": v["unique"],
            "missing": v["missing"],
            "duplicates": v["duplicates"],
            "late_indexed_count": late["count"],
            "late_count_change": late["count"] - v["indexed"],
            "completeness_pct":
                v["unique"] / replay["generated"] * 100,
            "loss_pct":
                v["missing"] / replay["generated"] * 100,
            "actual_rate": replay["actual_rate"],
            "duration_s": replay["duration_s"],
            "outage_s": event.get("outage_seconds", 0),
            "full_run_visible_after_restore_s":
                recovery.get("full_run_visible_after_restore_s"),
            "journal_mean_load": mean(
                float(r["journal_pending"]) for r in active
            ),
            "journal_peak": m["peak_journal"],
            "journal_final": m["final_journal"],
            "index_failure_delta": m["index_failure_delta"],
            "output_failure_delta": m["output_failure_delta"],
            "index_growth_mib": (
                int(system[-1]["index_bytes"]) -
                int(system[0]["index_bytes"])
            ) / 1048576,
            "experiment_validity": "PASS",
            "delivery_reliability": (
                "PASS" if v["missing"] == 0
                and v["duplicates"] == 0 else "FAIL"
            )
        }

        for name in ["graylog", "opensearch", "mongodb"]:

            a = [
                r for r in resources
                if r["container"] == f"graylog-{name}-1"
                and start <= ts(r["timestamp"]) <= end
            ]

            assert a, phase + " " + name

            row[name + "_cpu_mean_pct"] = mean(
                float(r["cpu_pct"]) for r in a
            )

            row[name + "_cpu_peak_pct"] = max(
                float(r["cpu_pct"]) for r in a
            )

            row[name + "_ram_mean_mib"] = mean(
                float(r["memory_bytes"]) for r in a
            ) / 1048576

        diagnosis.append({
            "phase": phase,
            "run_id": rid + "W",
            "missing_sequences": missing,
            "original_indexed": v["indexed"],
            "late_indexed": late["count"],
            "late_check_utc":
                datetime.now(timezone.utc).isoformat()
        })

        rows.append(row)

        print(
            phase,
            "Indexed:", v["indexed"],
            "Missing sequences:", missing,
            "Late count:", late["count"]
        )

groups = []

for condition in "GH":

    g = [r for r in rows if r["condition"] == condition]
    generated = sum(r["generated"] for r in g)
    unique = sum(r["unique"] for r in g)

    groups.append({
        "condition": condition,
        "repetitions": len(g),
        "generated": generated,
        "indexed": sum(r["indexed"] for r in g),
        "missing": sum(r["missing"] for r in g),
        "duplicates": sum(r["duplicates"] for r in g),
        "completeness_pct": unique / generated * 100,
        "loss_pct": (generated - unique) / generated * 100,
        "loss_pct_std": stdev(r["loss_pct"] for r in g),
        "outage_mean_s": mean(r["outage_s"] for r in g),
        "journal_peak_mean": mean(
            r["journal_peak"] for r in g
        ),
        "graylog_cpu_mean_pct": mean(
            r["graylog_cpu_mean_pct"] for r in g
        ),
        "opensearch_cpu_mean_pct": mean(
            r["opensearch_cpu_mean_pct"] for r in g
        ),
        "graylog_ram_mean_mib": mean(
            r["graylog_ram_mean_mib"] for r in g
        ),
        "opensearch_ram_mean_mib": mean(
            r["opensearch_ram_mean_mib"] for r in g
        ),
        "index_growth_mean_mib": mean(
            r["index_growth_mib"] for r in g
        )
    })

write_csv("Windows_All_6_Runs.csv", rows)
write_csv("Windows_Condition_Comparison.csv", groups)

(OUT / "Windows_Missing_Sequences.json").write_text(
    json.dumps(diagnosis, indent=2),
    encoding="utf-8"
)

(OUT / "Windows_Final_Summary.json").write_text(
    json.dumps({
        "runs": rows,
        "groups": groups
    }, indent=2),
    encoding="utf-8"
)

print("\n===== WINDOWS FINAL COMPARISON =====")
print(json.dumps(groups, indent=2))
print("\nWINDOWS SUMMARY SAVED:", OUT)
