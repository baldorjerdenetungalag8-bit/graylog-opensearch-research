import argparse
import csv
import json
import re
import time
import urllib.request
from datetime import datetime

p = argparse.ArgumentParser()
p.add_argument("--run-id", required=True)
p.add_argument("--expected", type=int, required=True)
p.add_argument("--index", required=True)
p.add_argument("--timeout", type=int, default=60)
p.add_argument("--interval", type=float, default=0.2)
args = p.parse_args()

if not 1 <= args.expected <= 10000:
    p.error("Expected count must be 1-10000")

if args.interval <= 0 or args.timeout <= 0:
    p.error("Interval and timeout must be positive")

if not re.fullmatch(r"[A-Za-z0-9_-]+", args.index):
    p.error("Invalid index")

pattern = re.compile(
    r"\brun_id=" + re.escape(args.run_id)
    + r"\s+seq=(\d+)\b.*?\bsent_ns=(\d+)\b"
)

query = {
    "size": args.expected,
    "track_total_hits": True,
    "_source": ["message"],
    "query": {
        "match_phrase": {"message": args.run_id}
    }
}

url = (
    "http://127.0.0.1:9200/"
    + args.index + "/_search"
)

seen = set()
filename = args.run_id + "_visibility.csv"
start = time.monotonic()

with open(filename, "x", newline="") as f:
    writer = csv.writer(f)

    writer.writerow([
        "run_id", "seq", "sent_ns",
        "query_start_ns", "observed_ns",
        "visibility_ms", "query_ms"
    ])

    print("READY:", args.run_id, flush=True)

    while time.monotonic() - start < args.timeout:

        req = urllib.request.Request(
            url,
            data=json.dumps(query).encode(),
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        query_start = time.time_ns()

        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r)

        observed = time.time_ns()

        if data.get("timed_out") or data["_shards"]["failed"]:
            raise RuntimeError("Incomplete search response")

        for hit in data["hits"]["hits"]:
            match = pattern.search(
                hit["_source"].get("message", "")
            )

            if not match:
                continue

            seq, sent = map(int, match.groups())

            if seq in seen or not 1 <= seq <= args.expected:
                continue

            seen.add(seq)

            latency = (observed - sent) / 1e6
            query_ms = (observed - query_start) / 1e6

            writer.writerow([
                args.run_id, seq, sent,
                query_start, observed,
                round(latency, 3),
                round(query_ms, 3)
            ])

            print(
                f"seq={seq} | visibility={latency:.3f} ms",
                flush=True
            )

        f.flush()

        if len(seen) == args.expected:
            break

        time.sleep(args.interval)

print("Observed:", len(seen))
print("Expected:", args.expected)
print("Saved:", filename)

raise SystemExit(
    0 if len(seen) == args.expected else 1
)
