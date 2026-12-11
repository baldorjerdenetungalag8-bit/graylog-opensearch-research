import argparse
import csv
import json
import getpass
import re
import shlex
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import run_t07_linux_control as b

ROOT = Path(__file__).resolve().parent

HELPER = ROOT / "t07_linux_outage_e_helper.py"
REMOTE_HELPER = (
    "/home/linux-server/BKK_Experiments/scripts/"
    "t07_linux_outage_e_helper.py"
)

original_preflight = b.preflight
original_parse = b.parse_replay
original_measure = b.measure

def linux_root(command, payload="", timeout=300):
    cmd = (
        'IFS= read -r PASS64 || exit 1; '
        'PASS=$(printf "%s" "$PASS64" | base64 -d); '
        '{ printf "%s\\n" "$PASS"; cat; } | '
        'sudo -k -S -p "" ' + command
    )

    return b.remote(
        "l", cmd,
        b.enc(LINUX_PASSWORD) + "\n" + payload,
        timeout=timeout
    )

def preflight(out):
    global CURRENT_OUT
    CURRENT_OUT = out

    original_preflight(out)

    p = linux_root(
        "cat /etc/rsyslog.d/90-graylog.conf",
        timeout=30
    )

    b.record(p, out / "rsyslog_optimized_config.txt")

    expected = (
        ROOT / "summary" / "T07_Rsyslog_Optimization" /
        "rsyslog_optimized.conf"
    ).read_text(encoding="utf-8-sig")

    b.require(
        p.stdout.strip() == expected.strip(),
        "Optimized rsyslog configuration mismatch"
    )

    shutil.copy2(__file__, out / Path(__file__).name)
    shutil.copy2(HELPER, out / HELPER.name)

    p = linux_root(
        "iptables -w 5 -S OUTPUT",
        timeout=30
    )

    b.record(p, out / "firewall_before.txt")

    b.require(
        "BKK_T07_OUTAGE_" not in p.stdout,
        "Existing outage rule found"
    )

    b.record(
        b.remote(
            "l",
            "umask 077; cat > " + shlex.quote(REMOTE_HELPER),
            HELPER.read_text(encoding="utf-8-sig")
        ),
        out / "helper_upload.txt"
    )

    b.record(
        b.remote(
            "l",
            "python3 -m py_compile " + REMOTE_HELPER +
            " && sha256sum " + REMOTE_HELPER
        ),
        out / "helper_validation.txt"
    )

def utc():
    return datetime.now(timezone.utc).isoformat()

def replay(host, rid):
    assert host == "l"

    path = CURRENT_OUT / "index_visibility.csv"

    with ThreadPoolExecutor(max_workers=1) as ex:
        job = ex.submit(
            linux_root,
            "python3 -u " + REMOTE_HELPER,
            rid + "\n",
            300
        )

        deadline = time.monotonic() + 350

        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "query_start_utc",
                "query_end_utc",
                "indexed_count",
                "error"
            ])

            while time.monotonic() < deadline:
                if job.done() and job.result().returncode != 0:
                    break

                started = utc()
                count = None
                error = ""

                try:
                    response = b.osget(
                        "/" + b.LI + "/_count",
                        {"query": b.query(rid)}
                    )
                    count = response["count"]

                except Exception as e:
                    error = str(e)

                writer.writerow([
                    started, utc(), count, error
                ])
                f.flush()

                print(
                    rid,
                    "Indexed:", count,
                    error,
                    flush=True
                )

                if job.done() and count == b.COUNT:
                    break

                time.sleep(5)

        result = job.result()

    b.record(
        linux_root("iptables -w 5 -S OUTPUT", timeout=30),
        CURRENT_OUT / "firewall_after.txt"
    )

    return result

def parse_replay(text):
    result = original_parse(text)

    match = re.search(
        r"^OutageJSON:\s*(.+)$",
        text,
        re.M
    )

    b.require(match is not None, "Missing outage evidence")

    event = json.loads(match.group(1))

    b.save_json(
        CURRENT_OUT / "outage_events.json",
        event
    )

    result["outage"] = event
    return result

def measure(out, cwd, rid, index):
    result = original_measure(out, cwd, rid, index)

    event = json.loads(
        (out / "outage_events.json").read_text(
            encoding="utf-8"
        )
    )

    restored = b.timestamp(event["restored_utc"])

    with (out / "index_visibility.csv").open(
        encoding="utf-8"
    ) as f:
        samples = list(csv.DictReader(f))

    complete = [
        b.timestamp(r["query_end_utc"])
        for r in samples
        if not r["error"]
        and r["indexed_count"] == str(b.COUNT)
        and b.timestamp(r["query_start_utc"]) >= restored
    ]

    recovery = {
        "outage_seconds": event["outage_seconds"],
        "rejected_packets": event["rejected_packets"],
        "rule_removed": event["rule_removed"],
        "visibility_poll_samples": len(samples),
        "full_run_visible_after_restore_s": (
            (min(complete) - restored).total_seconds()
            if complete else None
        ),
        "missing": result["measurement"]["missing"],
        "duplicates": result["measurement"]["duplicates"]
    }

    b.save_json(out / "recovery_summary.json", recovery)

    result["recovery"] = recovery
    return result


def validate_experiment(phase):
    folder = ROOT / "results" / phase
    s = json.loads(
        (folder / "summary.json").read_text(encoding="utf-8-sig")
    )

    r = s["replay"]["L"]
    e = r["outage"]
    m = s["monitoring"]
    v = s["validation"]["L"]["measurement"]

    checks = {
        "summary_available": s["status"] in ("PASS", "REVIEW_REQUIRED"),
        "no_execution_errors": not s["errors"],
        "generated_count": r["generated"] == 18000,
        "replay_exit": r["exit_code"] == 0,
        "rate": 95 <= r["actual_rate"] <= 105,
        "duration": 171 <= r["duration_s"] <= 189,
        "outage_start": 58 <= e["block_offset_s"] <= 62,
        "outage_duration": 58 <= e["outage_seconds"] <= 62,
        "traffic_rejected": e["rejected_packets"] > 0,
        "firewall_restored": e["rule_removed"] is True,
        "firewall_evidence": (
            "BKK_T07_OUTAGE_" not in
            (folder / "firewall_after.txt").read_text(
                encoding="utf-8-sig"
            )
        ),
        "monitoring_samples": m["samples"] >= 75,
        "post_monitoring": m["post_replay_s"] >= 30,
        "expected_count": v["expected"] == 18000,
        "retrieval_complete": v["indexed"] == v["retrieved"],
        "sequence_accounted": v["unique"] + v["missing"] == 18000,
        "no_invalid": v["invalid"] == 0,
        "no_unexpected": v["unexpected"] == 0
    }

    valid = all(checks.values())

    delivery_ok = (
        v["missing"] == 0 and
        v["duplicates"] == 0 and
        v["unique"] == 18000
    )

    report = {
        "phase": phase,
        "experiment_validity": "PASS" if valid else "FAIL",
        "delivery_reliability": "PASS" if delivery_ok else "FAIL",
        "generated": r["generated"],
        "indexed": v["indexed"],
        "missing": v["missing"],
        "duplicates": v["duplicates"],
        "completeness_pct": v["completeness_pct"],
        "loss_pct": round(v["missing"] / 18000 * 100, 4),
        "checks": checks
    }

    out = ROOT / "summary"
    out.mkdir(exist_ok=True)

    (out / (phase + "_Validity.json")).write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(report, indent=2))

    if not valid:
        raise RuntimeError("Invalid experiment: " + phase)

    return report


def main():
    global LINUX_PASSWORD

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--phase",
        nargs="+",
        required=True,
        choices=["T07E01", "T07E02", "T07E03"]
    )
    args = parser.parse_args()

    for phase in ["T07C01", "T07C02", "T07C03"]:
        path = ROOT / "results" / phase / "summary.json"
        assert json.loads(
            path.read_text(encoding="utf-8")
        )["status"] == "PASS", phase

    b.SUDO_PASSWORD = getpass.getpass(
        "Graylog Linux sudo password: "
    )

    b.API_PASSWORD = getpass.getpass(
        "Graylog admin password: "
    )

    LINUX_PASSWORD = getpass.getpass(
        "Linux source sudo password: "
    )

    b.preflight = preflight
    b.replay = replay
    b.parse_replay = parse_replay
    b.measure = measure

    for phase in args.phase:
        if phase != "T07E01":
            previous = "T07E0" + str(int(phase[-1])-1)
            path = ROOT / "results" / previous / "summary.json"

            validate_experiment(previous)

        try:
            b.run_phase(phase)
        except RuntimeError as exc:
            if str(exc) != "Review required; next phase not started":
                raise
            print("Delivery failure recorded; validating experiment")

        validate_experiment(phase)

if __name__ == "__main__":
    main()
