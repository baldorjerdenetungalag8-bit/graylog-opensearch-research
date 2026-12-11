import json
import time
import uuid
import shlex
import getpass
from pathlib import Path

import run_t07_windows_control as b

RUN = uuid.uuid4().hex[:8]

OUT = Path("T08/T08_2_Linux_SSH/Grok_Pilot") / RUN
OUT.mkdir(parents=True, exist_ok=False)

b.SUDO_PASSWORD = getpass.getpass(
    "Graylog Linux sudo password: "
)

health = b.osget("/_cluster/health")
assert health["status"] == "green"

STREAM = "6aee68091965bac1c24b8673"

cases = [
    ("P1", False, False),
    ("P2", True, False),
    ("P3", False, True),
    ("P4", True, True)
]

plan = []

for case, pid, invalid in cases:

    user = "t08probe" + RUN + case.lower()

    message = (
        "Failed password for "
        + ("invalid user " if invalid else "")
        + user
        + " from 192.0.2.80 port 54321 ssh2 t08seq=1"
    )

    cmd = ["logger", "-p", "authpriv.warning"]

    if pid:
        cmd.append("-i")

    cmd += ["-t", "sshd", "--", message]

    plan.append({
        "case": case,
        "pid": pid,
        "invalid_user": invalid,
        "username": user,
        "command": shlex.join(cmd)
    })

b.save_json(OUT / "pilot_plan.json", plan)

for item in plan:

    p = b.remote(
        "l",
        item["command"],
        timeout=30
    )

    b.record(p, OUT / (item["case"] + "_generation.txt"))

    assert p.returncode == 0, p.stderr

    print(item["case"], "GENERATED")

users = [x["username"] for x in plan]

query = {
    "size": 100,
    "track_total_hits": True,
    "query": {
        "bool": {
            "should": [
                {"match_phrase": {"message": u}}
                for u in users
            ],
            "minimum_should_match": 1
        }
    }
}

deadline = time.monotonic() + 30

while True:

    data = b.osget("/" + b.LI + "/_search", query)

    hits = data["hits"]["hits"]

    b.save_json(OUT / "raw_search.json", data)

    if len(hits) >= 4 or time.monotonic() >= deadline:
        break

    time.sleep(2)

rows = []

print("\n===== GROK PILOT RESULTS =====")

for item in plan:

    matches = [
        h["_source"]
        for h in hits
        if item["username"] in
        h["_source"].get("message", "")
    ]

    x = matches[0] if len(matches) == 1 else {}

    row = {
        "case": item["case"],
        "pid_requested": item["pid"],
        "invalid_user": item["invalid_user"],
        "indexed": len(matches),
        "expected_username": item["username"],
        "actual_username": x.get("ssh_username"),
        "ssh_src_ip": x.get("ssh_src_ip"),
        "ssh_src_port": x.get("ssh_src_port"),
        "stream_pass": STREAM in x.get("streams", []),
        "message": x.get("message"),
        "grok_pass": (
            len(matches) == 1
            and x.get("ssh_username") == item["username"]
            and x.get("ssh_src_ip") == "192.0.2.80"
            and str(x.get("ssh_src_port")) == "54321"
        )
    }

    rows.append(row)

    print(json.dumps(row, indent=2))

b.save_json(OUT / "Grok_Pilot_Results.json", rows)

print("\n===== SUMMARY =====")

for r in rows:
    print(
        r["case"],
        "| PID:", r["pid_requested"],
        "| Invalid user:", r["invalid_user"],
        "| Indexed:", r["indexed"],
        "| Grok:", "PASS" if r["grok_pass"] else "FAIL"
    )

print("EVIDENCE:", OUT.resolve())
print("GROK PILOT COMPLETED")
