import json
import getpass
import shlex
from pathlib import Path
from datetime import datetime

import run_t07_windows_control as b

ROOT = Path(__file__).resolve().parent

OUT = ROOT / "T08" / "T08_0_Preflight" / datetime.now().strftime(
    "%Y%m%d_%H%M%S"
)

OUT.mkdir(parents=True, exist_ok=False)

b.SUDO_PASSWORD = getpass.getpass(
    "Graylog Linux sudo password: "
)

b.API_PASSWORD = getpass.getpass(
    "Graylog admin password: "
)

for host in ["g", "l", "w"]:
    b.record(
        b.remote(host, "hostname", timeout=30),
        OUT / f"ssh_{host}.txt"
    )

remote_code = r"""
import os
import json
import base64
import urllib.request
import urllib.error

password = os.environ["BKK_GRAYLOG_PASSWORD"]

auth = base64.b64encode(
    ("admin:" + password).encode()
).decode()

base = "http://127.0.0.1:9000/api"

endpoints = {
    "system": "/system",
    "inputs": "/system/inputs",
    "streams": "/streams",
    "index_sets": "/system/indices/index_sets",
    "event_definitions":
        "/events/definitions?page=1&per_page=100",
    "dashboards":
        "/views/dashboards?page=1&per_page=100",
    "notifications":
        "/events/notifications?page=1&per_page=100"
}

results = {}

for name, path in endpoints.items():

    try:
        req = urllib.request.Request(
            base + path,
            headers={
                "Authorization": "Basic " + auth,
                "Accept": "application/json"
            },
            method="GET"
        )

        with urllib.request.urlopen(
            req, timeout=30
        ) as response:

            data = json.load(response)

        if name == "notifications":
            if isinstance(data, dict):
                items = data.get("notifications", [])
            else:
                items = data

            data = {
                "notifications": [
                    {
                        "id": x.get("id"),
                        "title": x.get("title"),
                        "description": x.get("description")
                    }
                    for x in items
                    if isinstance(x, dict)
                ]
            }

        results[name] = {
            "status": "PASS",
            "endpoint": path,
            "data": data
        }

    except urllib.error.HTTPError as exc:
        results[name] = {
            "status": "REVIEW",
            "endpoint": path,
            "http_code": exc.code
        }

    except Exception as exc:
        results[name] = {
            "status": "REVIEW",
            "endpoint": path,
            "error_type": type(exc).__name__
        }

print(json.dumps(results))
"""

p = b.gray(
    "python3 -u -c " + shlex.quote(remote_code),
    b.BASE,
    api=True,
    timeout=300
)

b.require(
    p.returncode == 0,
    "Graylog API inventory failed: " + p.stderr
)

data = json.loads(p.stdout)

for name, result in data.items():

    b.save_json(
        OUT / (name + ".json"),
        result
    )

    print(name, ":", result["status"])

    if result["status"] != "PASS":
        print(json.dumps(result, indent=2))

health = b.osget("/_cluster/health")

b.save_json(
    OUT / "opensearch_health.json",
    health
)

print("OpenSearch status:", health["status"])

print("\n===== EVENT DEFINITIONS =====")

events = data["event_definitions"].get("data", {})

if isinstance(events, dict):
    events = events.get("event_definitions", [])

for item in events:

    if not isinstance(item, dict):
        continue

    config = item.get("config", {})

    print(json.dumps({
        "id": item.get("id"),
        "title": item.get("title"),
        "config": config,
        "state": item.get("state"),
        "notification_settings":
            item.get("notification_settings"),
        "notification_count":
            len(item.get("notifications") or [])
    }, indent=2))

print("\n===== STREAMS =====")

streams = data["streams"].get("data", {})

if isinstance(streams, dict):
    streams = streams.get("streams", [])

for item in streams:
    print(
        item.get("id"),
        item.get("title"),
        "disabled:", item.get("disabled")
    )

print("\n===== DASHBOARDS =====")

dashboards = data["dashboards"].get("data", {})

if isinstance(dashboards, dict):
    dashboards = dashboards.get(
        "views",
        dashboards.get("dashboards", [])
    )

for item in dashboards:
    print(item.get("id"), item.get("title"))

print("\n===== NOTIFICATIONS =====")

print(json.dumps(
    data["notifications"].get("data", {}),
    indent=2
))

b.save_json(
    OUT / "preflight_summary.json",
    {
        "api_checks": {
            name: result["status"]
            for name, result in data.items()
        },
        "opensearch_status": health["status"],
        "configuration_modified": False
    }
)

print("\nEVIDENCE DIRECTORY:", OUT)
print("T08.0 INVENTORY COMPLETED")
