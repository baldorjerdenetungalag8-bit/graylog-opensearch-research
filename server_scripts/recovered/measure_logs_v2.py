import subprocess
import json
import re
import time
import argparse
import csv
from collections import Counter
from datetime import datetime
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--run-id", required=True)
parser.add_argument("--expected", type=int, required=True)
parser.add_argument("--index", default="graylog_*")
args = parser.parse_args()

if args.expected < 1:
    parser.error("Expected count must be positive")

if not re.fullmatch(r"[A-Za-z0-9_-]+", args.run_id):
    parser.error("Invalid run ID")

if not re.fullmatch(r"[A-Za-z0-9_*-]+", args.index):
    parser.error("Invalid index")

output = Path(f"{args.run_id}_measurement_v2.json")

if output.exists():
    parser.error(f"Result already exists: {output}")

def request(method, path, body):
    result = subprocess.check_output([
        "sudo", "-n", "docker", "exec",
        "graylog-opensearch-1",
        "curl", "-fsS",
        "--max-time", "120",
        "-H", "Content-Type: application/json",
        "-X", method,
        "http://localhost:9200" + path,
        "-d", json.dumps(body)
    ], timeout=130)

    response = json.loads(result)

    if response.get("timed_out"):
        raise RuntimeError("OpenSearch timeout")

    if response.get("_shards", {}).get("failed", 0):
        raise RuntimeError("Shard failure")

    return response

query = {
    "size": 5000,
    "sort": ["_doc"],
    "track_total_hits": True,
    "_source": ["message"],
    "query": {
        "match_phrase": {
            "message": args.run_id
        }
    }
}

pattern = re.compile(
    r"\b(?:run_id=)?" +
    re.escape(args.run_id) +
    r"\s+seq=(\d+)\b"
)

counts = Counter()
page_times = []
invalid = 0
retrieved = 0
scroll_id = None

start = time.monotonic()

try:
    data = request(
        "POST",
        f"/{args.index}/_search?scroll=2m",
        query
    )

    total = data["hits"]["total"]["value"]

    if data["hits"]["total"]["relation"] != "eq":
        raise RuntimeError("Total hit count is not exact")

    first_took = data["took"]

    while True:
        scroll_id = data.get("_scroll_id", scroll_id)
        page_times.append(data["took"])
        batch = data["hits"]["hits"]

        if not batch:
            break

        retrieved += len(batch)

        for hit in batch:
            message = hit["_source"].get("message", "")
            match = pattern.search(message)

            if match:
                counts[int(match.group(1))] += 1
            else:
                invalid += 1

        if retrieved >= total:
            break

        if not scroll_id:
            raise RuntimeError("Missing scroll ID")

        data = request(
            "POST", "/_search/scroll",
            {
                "scroll": "2m",
                "scroll_id": scroll_id
            }
        )

    elapsed = (time.monotonic() - start) * 1000

finally:
    if scroll_id:
        request(
            "DELETE", "/_search/scroll",
            {"scroll_id": [scroll_id]}
        )

if retrieved != total:
    raise RuntimeError(
        f"Incomplete results: {retrieved}/{total}"
    )

expected = set(range(1, args.expected + 1))
received = set(counts)

missing = sorted(expected - received)
unexpected = sorted(received - expected)

duplicate_sequences = {
    seq: count
    for seq, count in counts.items()
    if count > 1
}

duplicates = sum(
    count - 1
    for count in duplicate_sequences.values()
)

unique = len(expected & received)

passed = (
    unique == args.expected
    and not missing
    and not unexpected
    and duplicates == 0
    and invalid == 0
    and total == args.expected
)

row = {
    "timestamp": datetime.now().astimezone().isoformat(),
    "run_id": args.run_id,
    "index": args.index,
    "expected": args.expected,
    "indexed": total,
    "retrieved": retrieved,
    "unique": unique,
    "missing": len(missing),
    "duplicates": duplicates,
    "unexpected": len(unexpected),
    "invalid": invalid,
    "completeness_pct": round(
        unique / args.expected * 100, 4
    ),
    "search_pages": len(page_times),
    "first_page_took_ms": first_took,
    "total_pages_took_ms": sum(page_times),
    "client_retrieval_ms": round(elapsed, 2),
    "status": "PASS" if passed else "FAIL"
}

details = {
    "summary": row,
    "missing_sequences": missing,
    "unexpected_sequences": unexpected,
    "duplicate_sequences": duplicate_sequences,
    "page_took_ms": page_times
}

with output.open("x") as f:
    json.dump(details, f, indent=2)

filename = "log_measurements_v2.csv"

with open(filename, "a", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=row.keys())

    if f.tell() == 0:
        writer.writeheader()

    writer.writerow(row)

for key, value in row.items():
    print(f"{key}: {value}")

print("Saved:", filename)
print("Details:", output)

raise SystemExit(0 if passed else 1)
