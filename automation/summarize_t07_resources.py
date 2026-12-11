import csv
import json
from pathlib import Path
from datetime import datetime
from statistics import mean, stdev

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "summary"
OUT.mkdir(exist_ok=True)

PHASES = [
    "T07A01", "T07A02", "T07A03",
    "T07B01", "T07B02", "T07B03"
]

MIB = 1048576
rows = []

def read_csv(path):
    with path.open(encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def avg(data, key):
    return mean(float(r[key]) for r in data)

def peak(data, key):
    return max(float(r[key]) for r in data)

def delta(data, key):
    return float(data[-1][key]) - float(data[0][key])

def write_csv(name, data):
    with (OUT / name).open(
        "w", newline="", encoding="utf-8-sig"
    ) as f:
        w = csv.DictWriter(f, fieldnames=data[0].keys())
        w.writeheader()
        w.writerows(data)

for phase in PHASES:
    folder = ROOT / "results" / phase
    s = json.loads(
        (folder / "summary.json").read_text(
            encoding="utf-8-sig"
        )
    )

    assert s["status"] == "PASS", phase

    c = s["config"]
    rid = c["run_id"]

    resources = read_csv(
        folder / (rid + "_resources_v2.csv")
    )

    system = read_csv(
        folder / (rid + "_system_v2.csv")
    )

    start = max(
        ts(x["wrapper_start"])
        for x in s["replay"].values()
    )

    end = min(
        ts(x["wrapper_end"])
        for x in s["replay"].values()
    )

    load = [
        r for r in system
        if start <= ts(r["timestamp"]) <= end
    ]

    assert load, phase + ": No load samples"

    row = {
        "phase": phase,
        "run_id": rid,
        "target_rate": c["rate_each"] * 2,
        "load_samples": len(load)
    }

    for name in ["graylog", "opensearch", "mongodb"]:
        full = [
            r for r in resources
            if r["container"] == f"graylog-{name}-1"
        ]

        active = [
            r for r in full
            if start <= ts(r["timestamp"]) <= end
        ]

        assert full and active, phase + " " + name

        row[name + "_cpu_mean_pct"] = avg(active, "cpu_pct")
        row[name + "_cpu_peak_pct"] = peak(active, "cpu_pct")

        row[name + "_ram_mean_mib"] = (
            avg(active, "memory_bytes") / MIB
        )

        row[name + "_ram_peak_mib"] = (
            peak(active, "memory_bytes") / MIB
        )

        for key in [
            "disk_read_bytes",
            "disk_write_bytes",
            "network_rx_bytes",
            "network_tx_bytes"
        ]:
            value = delta(full, key)
            assert value >= 0, f"Counter reset: {phase} {name} {key}"

            row[name + "_" + key + "_delta_mib"] = value / MIB

    for key in [
        "input_buffer_pct",
        "process_buffer_pct",
        "output_buffer_pct"
    ]:
        row[key + "_mean"] = avg(load, key)
        row[key + "_peak"] = peak(load, key)

    row["input_eps_mean"] = avg(load, "input_eps")
    row["output_eps_mean"] = avg(load, "output_eps")

    row["journal_mean_load"] = avg(load, "journal_pending")
    row["journal_peak"] = peak(system, "journal_pending")
    row["journal_final"] = float(system[-1]["journal_pending"])

    row["index_growth_mib"] = delta(system, "index_bytes") / MIB
    row["indexed_docs_delta"] = delta(system, "indexed_docs")
    row["index_operations_delta"] = delta(system, "index_operations")
    row["index_time_delta_ms"] = delta(system, "index_time_ms")
    row["index_failed_delta"] = delta(system, "index_failed")
    row["output_failures_delta"] = delta(system, "output_failures")

    rows.append(row)

    print(
        phase,
        "samples:", len(load),
        "Graylog CPU:", round(row["graylog_cpu_mean_pct"], 3),
        "OpenSearch CPU:", round(row["opensearch_cpu_mean_pct"], 3),
        "Index growth MiB:", round(row["index_growth_mib"], 3)
    )

metrics = [
    k for k in rows[0]
    if k not in ("phase", "run_id", "target_rate")
]

comparison = []

for metric in metrics:
    a = [r[metric] for r in rows if r["target_rate"] == 200]
    b = [r[metric] for r in rows if r["target_rate"] == 2000]

    ma, mb = mean(a), mean(b)

    comparison.append({
        "metric": metric,
        "M200_mean": round(ma, 4),
        "M200_std": round(stdev(a), 4),
        "M200_min": round(min(a), 4),
        "M200_max": round(max(a), 4),
        "M2000_mean": round(mb, 4),
        "M2000_std": round(stdev(b), 4),
        "M2000_min": round(min(b), 4),
        "M2000_max": round(max(b), 4),
        "change_pct": (
            round((mb - ma) / ma * 100, 4)
            if ma != 0 else None
        )
    })

write_csv("T07_1_Resource_All_Runs.csv", rows)
write_csv("T07_1_Resource_Comparison.csv", comparison)

(OUT / "T07_1_Resource_Summary.json").write_text(
    json.dumps({
        "runs": rows,
        "comparison": comparison,
        "method": {
            "cpu_ram_buffers": "Concurrent replay window",
            "disk_network_index_delta": "Full monitoring window",
            "standard_deviation": "Sample standard deviation n-1",
            "repetitions_per_load": 3
        }
    }, indent=2),
    encoding="utf-8"
)

print("\n===== LOAD COMPARISON =====")

for r in comparison:
    print(
        r["metric"],
        "| M200:", r["M200_mean"],
        "| M2000:", r["M2000_mean"],
        "| Change %:", r["change_pct"]
    )

print("\nRESOURCE SUMMARY SAVED")
