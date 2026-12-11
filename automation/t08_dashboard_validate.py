import json
import getpass
import shlex
from pathlib import Path
from datetime import datetime, timezone

import run_t07_windows_control as b

OUT = Path("T08/T08_1_Dashboard")
OUT.mkdir(parents=True, exist_ok=True)

b.SUDO_PASSWORD = getpass.getpass(
    "Graylog Linux sudo password: "
)

START = "2026-12-08 14:00:00.000"
END = "2026-12-09 14:00:00.000"

INDEX = "linux-server-index-set_*,windows-server-index-set_*"

def request(path, body=None):

    cmd = [
        "/usr/bin/docker", "exec",
        "graylog-opensearch-1",
        "curl", "-sS",
        "--max-time", "120",
        "http://localhost:9200" + path
    ]

    if body is not None:
        cmd += [
            "-H", "Content-Type: application/json",
            "-X", "POST",
            "-d", json.dumps(body)
        ]

    p = b.gray(
        shlex.join(cmd),
        b.BASE,
        timeout=150
    )

    if p.returncode != 0:
        raise RuntimeError(p.stderr)

    return json.loads(p.stdout)

def valid(data):

    return (
        isinstance(data, dict)
        and not data.get("error")
        and not data.get("timed_out")
        and data.get("_shards", {}).get("failed", 0) == 0
        and "count" in data
    )

def body(query):

    return {
        "query": {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": START,
                                "lte": END
                            }
                        }
                    },
                    {
                        "query_string": {
                            "query": query
                        }
                    }
                ]
            }
        }
    }

print("\n===== OPENSEARCH HEALTH =====")

health = request("/_cluster/health")
b.save_json(OUT / "opensearch_health.json", health)

print("Cluster status:", health["status"])

print("\n===== SERVER INDEX INVENTORY =====")

indices = request(
    "/_cat/indices/" + INDEX +
    "?format=json&h=index,health,status,docs.count"
)

b.save_json(OUT / "server_indices.json", indices)

print(json.dumps(indices, indent=2))

queries = {
    "Total Messages":
        '(source:"linux-server" OR source:"windows-server")',

    "Linux Messages":
        'source:"linux-server"',

    "Windows Messages":
        'source:"windows-server"',

    "Linux SSH Failed Login":
        'source:"linux-server" AND message:"Failed password"',

    "Linux SSH With Username":
        'source:"linux-server" AND message:"Failed password" AND _exists_:ssh_username',

    "Linux SSH With IP":
        'source:"linux-server" AND message:"Failed password" AND _exists_:ssh_src_ip',

    "Linux Service Failure Candidates":
        'source:"linux-server" AND (message:"Failed to start" OR message:"Failed with result" OR message:"Main process exited")',

    "Linux OOM Candidates":
        'source:"linux-server" AND (message:"Out of memory" OR message:"oom-kill" OR message:"Killed process")',

    "Windows Successful Logon":
        'source:"windows-server" AND Channel:Security AND EventID:4624',

    "Windows Failed Logon":
        'source:"windows-server" AND Channel:Security AND EventID:4625',

    "Windows Failed Logon With Account":
        'source:"windows-server" AND Channel:Security AND EventID:4625 AND _exists_:TargetUserName',

    "Windows Failed Logon With IP":
        'source:"windows-server" AND Channel:Security AND EventID:4625 AND _exists_:IpAddress AND NOT IpAddress:"-"',

    "Windows Security":
        'source:"windows-server" AND Channel:Security',

    "Windows System":
        'source:"windows-server" AND Channel:System',

    "Windows Application":
        'source:"windows-server" AND Channel:Application',

    "Windows Service Failure Candidates":
        'source:"windows-server" AND Channel:System AND EventID:(7000 OR 7001 OR 7031 OR 7034)'
}

print("\n===== ORIGINAL REQUEST DIAGNOSIS =====")

original = request(
    "/*/_count",
    body(queries["Total Messages"])
)

b.save_json(
    OUT / "original_count_diagnostic.json",
    original
)

print(json.dumps(original, indent=2))

print("\n===== DASHBOARD COUNTS =====")

results = {}
responses = {}

for name, query in queries.items():

    response = request(
        "/" + INDEX + "/_count",
        body(query)
    )

    responses[name] = response

    b.save_json(
        OUT / "dashboard_count_raw_responses.json",
        responses
    )

    if not valid(response):
        print(name + ": FAIL")
        print(json.dumps(response, indent=2))
        raise RuntimeError("Invalid count response: " + name)

    results[name] = response["count"]

    print(name + ":", response["count"], flush=True)

total = results["Total Messages"]
linux = results["Linux Messages"]
windows = results["Windows Messages"]

check = total == linux + windows

report = {
    "checked_at_utc":
        datetime.now(timezone.utc).isoformat(),

    "from_utc": START,
    "until_utc": END,
    "index_scope": INDEX,
    "queries": queries,
    "counts": results,
    "source_count_consistency":
        "PASS" if check else "FAIL"
}

b.save_json(
    OUT / "T08_Dashboard_Count_Validation.json",
    report
)

print("\n===== VALIDATION =====")
print("Total:", total)
print("Linux:", linux)
print("Windows:", windows)
print("Linux + Windows:", linux + windows)
print("Source count consistency:",
      report["source_count_consistency"])

print("Saved:", OUT.resolve())
print("T08 DASHBOARD COUNT CHECK COMPLETED")
