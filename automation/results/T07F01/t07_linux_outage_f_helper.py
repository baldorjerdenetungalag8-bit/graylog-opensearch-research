import json
import re
import sys
import time
import uuid
import shutil
import subprocess as sp
from datetime import datetime, timezone

rid = sys.stdin.readline().strip()
assert re.fullmatch(r"T07F0[123]L100[A-F0-9]{8}L", rid)

def utc():
    return datetime.now(timezone.utc).isoformat()

def run(cmd):
    return sp.check_output(cmd, text=True, timeout=20)

ipt = [shutil.which("iptables"), "-w", "5"]
assert ipt[0], "iptables not found"

tag = "BKK_T07_OUTAGE_" + uuid.uuid4().hex[:8]
unit = "bkk-t07-cleanup-" + uuid.uuid4().hex[:8]

rule = [
    "-p", "tcp",
    "-d", "10.20.20.10",
    "--dport", "5140",
    "-m", "comment", "--comment", tag,
    "-j", "REJECT", "--reject-with", "tcp-reset"
]

def present():
    p = sp.run(
        ipt + ["-C", "OUTPUT"] + rule,
        capture_output=True
    )
    assert p.returncode in (0, 1)
    return p.returncode == 0

assert "BKK_T07_OUTAGE_" not in run(ipt + ["-S", "OUTPUT"])

event = {
    "target": "10.20.20.10:5140",
    "method": "REJECT tcp-reset",
    "tag": tag
}

timer_started = False
child = None

try:
    start = time.monotonic()
    event["replay_start_utc"] = utc()
    print("WrapperStartUTC:", utc(), flush=True)

    child = sp.Popen([
        "runuser", "-u", "linux-server", "--",
        "python3", "-u",
        "replay_linux_v2.py",
        "--file", "../datasets/raw/SSH.log",
        "--count", "18000",
        "--rate", "100",
        "--run-id", rid
    ], cwd="/home/linux-server/BKK_Experiments/scripts")

    def until(deadline):
        while time.monotonic() < deadline:
            assert child.poll() is None, "Replay ended early"
            time.sleep(min(0.2, max(0, deadline-time.monotonic())))

    until(start + 60)

    run([
        "systemd-run",
        "--unit=" + unit,
        "--on-active=90s",
        "--timer-property=AccuracySec=1s"
    ] + ipt + ["-D", "OUTPUT"] + rule)

    timer_started = True

    run(ipt + ["-I", "OUTPUT", "1"] + rule)
    assert present()

    blocked = time.monotonic()
    event["blocked_utc"] = utc()
    event["block_offset_s"] = blocked - start

    print("OUTAGE START:", event["blocked_utc"], flush=True)

    until(blocked + 60)

    counters = run(ipt + ["-L", "OUTPUT", "-n", "-v", "-x"])
    matches = [x for x in counters.splitlines() if tag in x]
    assert len(matches) == 1

    event["rejected_packets"] = int(matches[0].split()[0])
    event["rejected_bytes"] = int(matches[0].split()[1])

    run(ipt + ["-D", "OUTPUT"] + rule)
    assert not present()

    event["restored_utc"] = utc()
    event["outage_seconds"] = time.monotonic() - blocked

    print("OUTAGE END:", event["restored_utc"], flush=True)

    rc = child.wait(timeout=180)
    print("WrapperEndUTC:", utc(), flush=True)

    assert rc == 0
    assert event["rejected_packets"] > 0
    assert 58 <= event["outage_seconds"] <= 62
    assert 58 <= event["block_offset_s"] <= 62

finally:
    if present():
        run(ipt + ["-D", "OUTPUT"] + rule)

    event["rule_removed"] = not present()

    if timer_started and event["rule_removed"]:
        sp.run(
            ["systemctl", "stop", unit + ".timer"],
            capture_output=True
        )

    if child is not None and child.poll() is None:
        child.terminate()
        child.wait(timeout=15)

    print("OutageJSON:", json.dumps(event), flush=True)

assert event["rule_removed"]
