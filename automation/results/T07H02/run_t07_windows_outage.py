import argparse
import csv
import json
import getpass
import re
import time
import shutil
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

import run_t07_windows_control as b

ROOT = Path(__file__).resolve().parent
HELPER = ROOT / "t07_windows_outage_helper.ps1"

REMOTE = r"C:\BKK_Experiments\T07\scripts\t07_windows_outage_helper.ps1"

original_preflight = b.preflight
original_parse = b.parse_replay
original_measure = b.measure

def utc():
    return datetime.now(timezone.utc).isoformat()

def preflight(out):
    global CURRENT_OUT
    CURRENT_OUT = out

    original_preflight(out)

    shutil.copy2(__file__, out / Path(__file__).name)
    shutil.copy2(HELPER, out / HELPER.name)

    code = r"""
$ErrorActionPreference='Stop'

$p = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)

if (!$p.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) { throw 'Administrator privileges required' }

if (Get-NetFirewallRule -Name 'BKK_T07_H_*' -ErrorAction SilentlyContinue) {
    throw 'Existing experiment rule'
}

Get-NetFirewallProfile |
    Select-Object Name,Enabled |
    Format-Table

Get-Service nxlog,Schedule

Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Program Files\nxlog\conf\nxlog.conf'
"""

    b.record(
        b.remote("w", b.ps(code)),
        out / "windows_firewall_before.txt"
    )

    import base64
    import hashlib

    data = HELPER.read_bytes()
    payload = base64.b64encode(data).decode("ascii")
    expected_hash = hashlib.sha256(data).hexdigest().upper()

    temp = REMOTE + ".b64"

    init = (
        "$ErrorActionPreference='Stop'; "
        "[IO.File]::WriteAllText('" + temp + "',''); "
        "Write-Output 'UPLOAD INITIALIZED'"
    )

    b.record(
        b.remote("w", b.ps(init), timeout=30),
        out / "helper_upload_init.txt"
    )

    chunks = [
        payload[i:i+768]
        for i in range(0, len(payload), 768)
    ]

    for i, chunk in enumerate(chunks, 1):
        cmd = (
            "$ErrorActionPreference='Stop'; "
            "[IO.File]::AppendAllText('" +
            temp + "','" + chunk + "'); "
            "Write-Output 'CHUNK OK'"
        )

        b.record(
            b.remote("w", b.ps(cmd), timeout=30),
            out / f"helper_chunk_{i:03d}.txt"
        )

        print(
            f"Helper upload: {i}/{len(chunks)}",
            flush=True
        )

    finish = (
        "$ErrorActionPreference='Stop'; "
        "$data=[IO.File]::ReadAllText('" + temp + "'); "
        "[IO.File]::WriteAllBytes('" + REMOTE +
        "',[Convert]::FromBase64String($data)); "
        "$hash=(Get-FileHash -Algorithm SHA256 -LiteralPath '" +
        REMOTE + "').Hash; "
        "if ($hash -ne '" + expected_hash +
        "') { throw 'SHA256 mismatch' }; "
        "Remove-Item -LiteralPath '" + temp + "'; "
        "Write-Output $hash; "
        "Write-Output 'HELPER SHA256 PASS'"
    )

    result = b.remote(
        "w", b.ps(finish), timeout=30
    )

    b.record(result, out / "helper_upload.txt")

    b.require(
        "HELPER SHA256 PASS" in result.stdout,
        "Helper upload verification failed"
    )

    check = (
        "$t=$null; $e=$null; "
        "[System.Management.Automation.Language.Parser]::ParseFile("
        "'" + REMOTE + "',[ref]$t,[ref]$e) | Out-Null; "
        "if ($e.Count -gt 0) { $e; exit 1 }; "
        "Write-Output 'POWERSHELL SYNTAX PASS'"
    )

    b.record(
        b.remote("w", b.ps(check)),
        out / "helper_validation.txt"
    )

def replay(host, rid):
    assert host == "w"

    cmd = b.ps(
        "$ErrorActionPreference='Stop'; "
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        f"& '{REMOTE}' -RunId '{rid}'"
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(b.remote, "w", cmd, None, 320)

        deadline = time.monotonic() + 350
        path = CURRENT_OUT / "index_visibility.csv"

        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([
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
                        "/" + b.WI + "/_count",
                        {"query": b.query(rid)}
                    )
                    count = response["count"]
                except Exception as exc:
                    error = str(exc)

                w.writerow([started, utc(), count, error])
                f.flush()

                print(rid, "Indexed:", count, error, flush=True)

                if job.done() and count == b.COUNT:
                    break

                time.sleep(5)

        result = job.result()

    check = r"""
$ErrorActionPreference='Stop'

if (Get-NetFirewallRule -Name 'BKK_T07_H_*' -ErrorAction SilentlyContinue) {
    throw 'Experiment rule still exists'
}

Write-Output 'RULE CLEANUP PASS'
Get-Service nxlog
"""

    b.record(
        b.remote("w", b.ps(check)),
        CURRENT_OUT / "windows_firewall_after.txt"
    )

    return result

def parse_replay(text):
    r = original_parse(text)

    match = re.search(r"^OutageJSON:\s*(.+)$", text, re.M)
    b.require(match is not None, "Missing outage evidence")

    event = json.loads(match.group(1))

    b.save_json(CURRENT_OUT / "outage_events.json", event)

    r["outage"] = event

    return r

def measure(out, cwd, rid, index):
    result = original_measure(out, cwd, rid, index)

    event = json.loads(
        (out / "outage_events.json").read_text(encoding="utf-8")
    )

    restored = b.timestamp(event["restored_utc"])

    with (out / "index_visibility.csv").open(encoding="utf-8") as f:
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

    r = s["replay"]["W"]
    e = r["outage"]
    m = s["monitoring"]
    v = s["validation"]["W"]["measurement"]

    blocked = b.timestamp(e["blocked_utc"])
    restored = b.timestamp(e["restored_utc"])

    with (folder / "index_visibility.csv").open(encoding="utf-8") as f:
        samples = list(csv.DictReader(f))

    during = [
        int(x["indexed_count"]) for x in samples
        if not x["error"] and x["indexed_count"]
        and (b.timestamp(x["query_start_utc"]) - blocked).total_seconds() >= 15
        and (restored - b.timestamp(x["query_end_utc"])).total_seconds() >= 5
    ]

    checks = {
        "no_execution_errors": not s["errors"],
        "generated": r["generated"] == 18000,
        "replay_exit": r["exit_code"] == 0,
        "rate_pass": r["rate_pass"],
        "outage_start": 58 <= e["block_offset_s"] <= 62,
        "outage_duration": 58 <= e["outage_seconds"] <= 62,
        "probe_before": e["probe_before"] is True,
        "probe_during": e["probe_during"] is False,
        "probe_after": e["probe_after"] is True,
        "rule_removed": e["rule_removed"] is True,
        "firewall_evidence": "RULE CLEANUP PASS" in (
            folder / "windows_firewall_after.txt"
        ).read_text(encoding="utf-8"),
        "nxlog_continuous": (
            e["nxlog_pid_before"] == e["nxlog_pid_after"]
            and e["nxlog_state_after"] == "Running"
        ),
        "index_plateau": (
            len(during) >= 2
            and min(during) == max(during)
            and max(during) < 18000
        ),
        "monitoring": m["samples"] >= 75,
        "post_monitoring": m["post_replay_s"] >= 30,
        "expected": v["expected"] == 18000,
        "retrieval_complete": v["indexed"] == v["retrieved"],
        "sequence_accounted": v["unique"] + v["missing"] == 18000,
        "no_invalid": v["invalid"] == 0,
        "no_unexpected": v["unexpected"] == 0
    }

    valid = all(checks.values())

    delivery = (
        v["unique"] == 18000
        and v["missing"] == 0
        and v["duplicates"] == 0
    )

    report = {
        "phase": phase,
        "experiment_validity": "PASS" if valid else "FAIL",
        "delivery_reliability": "PASS" if delivery else "FAIL",
        "generated": r["generated"],
        "indexed": v["indexed"],
        "missing": v["missing"],
        "duplicates": v["duplicates"],
        "completeness_pct": v["completeness_pct"],
        "outage_plateau_samples": during,
        "checks": checks
    }

    out = ROOT / "summary"
    out.mkdir(exist_ok=True)

    b.save_json(out / (phase + "_Validity.json"), report)

    print(json.dumps(report, indent=2))

    b.require(valid, "Invalid experiment: " + phase)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--phase", nargs="+", required=True,
        choices=["T07H01", "T07H02", "T07H03"]
    )
    args = parser.parse_args()

    for phase in ["T07G01", "T07G02", "T07G03"]:
        s = json.loads(
            (ROOT / "results" / phase / "summary.json")
            .read_text(encoding="utf-8-sig")
        )
        assert s["status"] == "PASS", phase

    b.SUDO_PASSWORD = getpass.getpass(
        "Graylog Linux sudo password: "
    )

    b.API_PASSWORD = getpass.getpass(
        "Graylog admin password: "
    )

    b.preflight = preflight
    b.replay = replay
    b.parse_replay = parse_replay
    b.measure = measure

    for phase in args.phase:
        if phase != "T07H01":
            validate_experiment(
                "T07H0" + str(int(phase[-1]) - 1)
            )

        try:
            b.run_phase(phase)
        except RuntimeError as exc:
            if str(exc) != "Review required; next phase not started":
                raise

        validate_experiment(phase)

if __name__ == "__main__":
    main()
