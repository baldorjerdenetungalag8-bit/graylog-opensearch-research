import subprocess
import json
import csv
import time
import argparse
import re
import base64
import getpass
import urllib.request
from datetime import datetime
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--run-id", required=True)
parser.add_argument("--index", required=True)
parser.add_argument("--duration", type=int, default=90)
parser.add_argument("--interval", type=int, default=5)
args = parser.parse_args()

if args.duration <= 0 or args.interval <= 0:
    parser.error("Duration and interval must be positive")

if not re.fullmatch(r"[A-Za-z0-9_-]+", args.run_id):
    parser.error("Invalid run ID")

if not re.fullmatch(r"[A-Za-z0-9_-]+", args.index):
    parser.error("Invalid index")

containers = [
    "graylog-graylog-1",
    "graylog-opensearch-1",
    "graylog-mongodb-1"
]

metrics = {
    "input_eps":
        "org.graylog2.throughput.input.1-sec-rate",
    "output_eps":
        "org.graylog2.throughput.output.1-sec-rate",
    "input_buffer_used":
        "org.graylog2.buffers.input.usage",
    "input_buffer_size":
        "org.graylog2.buffers.input.size",
    "process_buffer_used":
        "org.graylog2.buffers.process.usage",
    "process_buffer_size":
        "org.graylog2.buffers.process.size",
    "output_buffer_used":
        "org.graylog2.buffers.output.usage",
    "output_buffer_size":
        "org.graylog2.buffers.output.size",
    "journal_pending":
        "org.graylog2.journal.entries-uncommitted",
    "journal_bytes":
        "org.graylog2.journal.size",
    "journal_limit_bytes":
        "org.graylog2.journal.size-limit",
    "journal_append_eps":
        "org.graylog2.journal.append.1-sec-rate",
    "journal_read_eps":
        "org.graylog2.journal.read.1-sec-rate",
    "output_failures":
        "org.graylog2.outputs.ElasticSearchOutput.failures"
}

resource_file = Path(
    f"{args.run_id}_resources_v2.csv"
)
system_file = Path(
    f"{args.run_id}_system_v2.csv"
)

if resource_file.exists() or system_file.exists():
    parser.error("Result files already exist")

password = getpass.getpass("Graylog admin password: ")

auth = base64.b64encode(
    f"admin:{password}".encode()
).decode()

del password

def graylog_metrics():
    body = json.dumps({
        "metrics": list(metrics.values())
    }).encode()

    req = urllib.request.Request(
        "http://127.0.0.1:9000/api/system/metrics/multiple",
        data=body,
        headers={
            "Authorization": "Basic " + auth,
            "Content-Type": "application/json",
            "X-Requested-By": "BKK"
        },
        method="POST"
    )

    with urllib.request.urlopen(req, timeout=10) as r:
        response = json.load(r)

    found = {
        item["full_name"]: item["metric"]
        for item in response["metrics"]
    }

    result = {}

    for key, name in metrics.items():
        item = found[name]

        if "value" in item:
            result[key] = item["value"]
        elif "rate" in item:
            result[key] = item["rate"]["total"]
        else:
            raise RuntimeError(
                f"Unsupported metric: {name}"
            )

    return result

def index_stats():
    raw = subprocess.check_output([
        "sudo", "-n", "docker", "exec",
        "graylog-opensearch-1",
        "curl", "-fsS", "--max-time", "10",
        f"http://localhost:9200/{args.index}"
        "/_stats/docs,store,indexing"
    ], text=True, timeout=15)

    data = json.loads(raw)

    if data["_shards"]["failed"]:
        raise RuntimeError("OpenSearch shard failure")

    s = data["_all"]["primaries"]

    return {
        "indexed_docs": s["docs"]["count"],
        "deleted_docs": s["docs"]["deleted"],
        "index_bytes": s["store"]["size_in_bytes"],
        "index_operations": s["indexing"]["index_total"],
        "index_time_ms": s["indexing"]["index_time_in_millis"],
        "index_failed": s["indexing"]["index_failed"],
        "index_current": s["indexing"]["index_current"],
        "throttle_time_ms":
            s["indexing"]["throttle_time_in_millis"]
    }

units = {
    "B": 1,
    "kB": 1000,
    "KB": 1000,
    "MB": 1000**2,
    "GB": 1000**3,
    "TB": 1000**4,
    "KiB": 1024,
    "MiB": 1024**2,
    "GiB": 1024**3,
    "TiB": 1024**4
}

def to_bytes(value):
    match = re.fullmatch(
        r"\s*([\d.]+)\s*([A-Za-z]+)\s*",
        value
    )

    if not match:
        raise ValueError(f"Invalid byte value: {value}")

    return round(
        float(match.group(1)) * units[match.group(2)]
    )

def pair(value):
    return [to_bytes(x) for x in value.split("/")]

def docker_stats():
    raw = subprocess.check_output([
        "sudo", "-n", "docker", "stats",
        "--no-stream", "--format", "{{json .}}",
        *containers
    ], text=True, timeout=15)

    rows = []

    for line in raw.splitlines():
        item = json.loads(line)

        mem, limit = pair(item["MemUsage"])
        rx, tx = pair(item["NetIO"])
        read, write = pair(item["BlockIO"])

        rows.append({
            "container": item["Name"],
            "cpu_pct": float(item["CPUPerc"].rstrip("%")),
            "memory_bytes": mem,
            "memory_limit_bytes": limit,
            "memory_pct": float(item["MemPerc"].rstrip("%")),
            "network_rx_bytes": rx,
            "network_tx_bytes": tx,
            "disk_read_bytes": read,
            "disk_write_bytes": write
        })

    if {r["container"] for r in rows} != set(containers):
        raise RuntimeError("Missing container statistics")

    return rows

def rate(current, previous, elapsed):
    if previous is None or elapsed <= 0:
        return ""

    if current < previous:
        return ""

    return round((current - previous) / elapsed, 3)

print("Validating API and Docker access...")

graylog_metrics()
index_stats()
docker_stats()

print("Validation successful.")
print("Monitoring started:", args.run_id)

previous_resources = {}
previous_system = None
previous_system_time = None

start = time.monotonic()
next_sample = start

with resource_file.open("x", newline="") as rf, \
     system_file.open("x", newline="") as sf:

    rw = None
    sw = None

    while True:
        sample_start = time.monotonic()

        resources = docker_stats()
        resource_time = time.monotonic()

        system = graylog_metrics()
        system.update(index_stats())
        system_time = time.monotonic()

        timestamp = datetime.now().astimezone().isoformat()

        for item in resources:
            name = item["container"]
            old = previous_resources.get(name)

            row = {
                "timestamp": timestamp,
                "run_id": args.run_id,
                "elapsed_s": round(resource_time - start, 3),
                **item
            }

            for key in [
                "network_rx_bytes",
                "network_tx_bytes",
                "disk_read_bytes",
                "disk_write_bytes"
            ]:
                row[key + "_per_sec"] = rate(
                    item[key],
                    old[0][key] if old else None,
                    resource_time - old[1] if old else 0
                )

            previous_resources[name] = (
                item.copy(), resource_time
            )

            if rw is None:
                rw = csv.DictWriter(
                    rf, fieldnames=row.keys()
                )
                rw.writeheader()

            rw.writerow(row)

        dt = (
            system_time - previous_system_time
            if previous_system_time is not None else 0
        )

        system_row = {
            "timestamp": timestamp,
            "run_id": args.run_id,
            "index": args.index,
            "elapsed_s": round(system_time - start, 3),
            **system
        }

        for key in [
            "indexed_docs",
            "index_operations",
            "index_failed",
            "output_failures"
        ]:
            system_row[key + "_per_sec"] = rate(
                system[key],
                previous_system[key]
                if previous_system else None,
                dt
            )

        for name in ["input", "process", "output"]:
            used = system[name + "_buffer_used"]
            size = system[name + "_buffer_size"]

            system_row[name + "_buffer_pct"] = (
                round(used / size * 100, 4)
                if size > 0 else ""
            )

        system_row["sample_duration_s"] = round(
            time.monotonic() - sample_start, 3
        )

        if sw is None:
            sw = csv.DictWriter(
                sf, fieldnames=system_row.keys()
            )
            sw.writeheader()

        sw.writerow(system_row)

        previous_system = system.copy()
        previous_system_time = system_time

        rf.flush()
        sf.flush()

        print(
            f"{system_row['elapsed_s']}s | "
            f"IN={system['input_eps']} | "
            f"OUT={system['output_eps']} | "
            f"Journal={system['journal_pending']} | "
            f"Docs={system['indexed_docs']} | "
            f"Failures={system['index_failed']}",
            flush=True
        )

        if time.monotonic() - start >= args.duration:
            break

        next_sample += args.interval

        while next_sample < time.monotonic():
            next_sample += args.interval

        time.sleep(
            max(0, next_sample - time.monotonic())
        )

print("Saved:", resource_file)
print("Saved:", system_file)
print("Monitoring completed.")
