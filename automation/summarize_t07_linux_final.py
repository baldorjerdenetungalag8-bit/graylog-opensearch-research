import csv
import json
import getpass
import shlex
from pathlib import Path
from datetime import datetime, timedelta
from statistics import mean, stdev
from itertools import groupby

import run_t07_linux_resend as d
import run_t07_linux_control as b

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "summary" / "T07_2_Linux_Final"
OUT.mkdir(parents=True, exist_ok=True)

b.SUDO_PASSWORD = getpass.getpass(
    "Graylog Linux sudo password: "
)

d.LINUX_PASSWORD = getpass.getpass(
    "Linux source sudo password: "
)

def ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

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

for condition in "CDEF":
    for repetition in range(1, 4):

        phase = f"T07{condition}0{repetition}"
        folder = ROOT / "results" / phase

        s = json.loads(
            (folder / "summary.json").read_text(
                encoding="utf-8-sig"
            )
        )

        rid = s["config"]["run_id"]
        replay = s["replay"]["L"]
        m = s["monitoring"]
        v = s["validation"]["L"]["measurement"]

        if condition != "C":
            d.validate_experiment(phase)
        else:
            assert s["status"] == "PASS"

        raw = json.loads(
            (folder / (rid + "L_measurement_v2.json"))
            .read_text(encoding="utf-8-sig")
        )

        missing = sorted(raw.get("missing_sequences", []))
        assert len(missing) == v["missing"]

        ranges = []

        for _, group in groupby(
            enumerate(missing),
            lambda x: x[1] - x[0]
        ):
            a = [x[1] for x in group]

            ranges.append({
                "start": a[0],
                "end": a[-1],
                "count": len(a)
            })

        start = ts(replay["wrapper_start"])
        end = ts(replay["wrapper_end"])

        resources = read_csv(
            folder / (rid + "_resources_v2.csv")
        )

        system = read_csv(
            folder / (rid + "_system_v2.csv")
        )

        active = [
            r for r in system
            if start <= ts(r["timestamp"]) <= end
        ]

        assert active, phase

        event = replay.get("outage", {})
        recovery = s["validation"]["L"].get("recovery", {})

        late = b.osget(
            "/*/_count",
            {"query": b.query(rid + "L")}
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
            "completeness_pct": v["unique"] / replay["generated"] * 100,
            "loss_pct": v["missing"] / replay["generated"] * 100,
            "actual_rate": replay["actual_rate"],
            "duration_s": replay["duration_s"],
            "outage_s": event.get("outage_seconds", 0),
            "retry_delay_s": None,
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

        since = (start - timedelta(seconds=10)).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

        until = (end + timedelta(seconds=200)).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

        cmd = (
            "journalctl -u rsyslog --since " +
            shlex.quote(since) +
            " --until " + shlex.quote(until) +
            " --no-pager -o short-iso-precise"
        )

        p = d.linux_root(cmd, timeout=60)

        b.record(p, OUT / (phase + "_rsyslog_journal.txt"))

        if event:
            restored = ts(event["restored_utc"])

            resumed = []

            for line in p.stdout.splitlines():
                if "omfwd" in line and "resumed" in line:
                    try:
                        t = ts(line.split()[0])
                    except (ValueError, IndexError):
                        continue

                    if t >= restored:
                        resumed.append(t)

            if resumed:
                row["retry_delay_s"] = (
                    min(resumed) - restored
                ).total_seconds()

        diagnosis.append({
            "phase": phase,
            "run_id": rid + "L",
            "missing_ranges": ranges,
            "original_indexed": v["indexed"],
            "late_indexed": late["count"]
        })

        rows.append(row)

        print(
            phase,
            "Indexed:", row["indexed"],
            "Missing:", row["missing"],
            "Retry delay:", row["retry_delay_s"],
            "Late count:", late["count"]
        )

groups = []

for condition in "CDEF":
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
        "journal_peak_mean": mean(r["journal_peak"] for r in g),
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

write_csv("Linux_All_12_Runs.csv", rows)
write_csv("Linux_Condition_Comparison.csv", groups)

(OUT / "Linux_Missing_Sequences.json").write_text(
    json.dumps(diagnosis, indent=2),
    encoding="utf-8"
)

(OUT / "Linux_Final_Summary.json").write_text(
    json.dumps({
        "runs": rows,
        "groups": groups
    }, indent=2),
    encoding="utf-8"
)

print("\n===== FINAL COMPARISON =====")
print(json.dumps(groups, indent=2))
print("\nLINUX SUMMARY SAVED:", OUT)
