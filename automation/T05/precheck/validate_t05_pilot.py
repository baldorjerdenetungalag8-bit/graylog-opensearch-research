import json
import subprocess
import re
from collections import Counter

def request(index, body):
    result = subprocess.check_output([
        "sudo", "docker", "exec",
        "graylog-opensearch-1",
        "curl", "-fsS",
        "-H", "Content-Type: application/json",
        "-X", "POST",
        "http://localhost:9200/" + index + "/_search",
        "-d", json.dumps(body)
    ])

    data = json.loads(result)

    if data.get("timed_out") or data["_shards"]["failed"]:
        raise RuntimeError("Incomplete search response")

    return data


cases = [
    ("BASELINE", "t05-win-base_0", "T05PILOTBASE02"),
    ("OPTIMIZED", "t05-win-opt_1", "T05PILOTOPT02")
]

expected = set(range(1, 101))
results = {}
checks = []

for label, index, run_id in cases:

    data = request(index, {
        "size": 200,
        "track_total_hits": True,
        "_source": ["message", "win_event_id"],
        "query": {
            "match_phrase": {"message": run_id}
        }
    })

    total = data["hits"]["total"]["value"]
    sequences = []
    event_ids = {}
    invalid = 0
    missing_field = 0

    for hit in data["hits"]["hits"]:
        src = hit["_source"]

        match = re.search(
            r"run_id=" + re.escape(run_id) +
            r"\s+seq=(\d+)\b",
            src.get("message", "")
        )

        if not match:
            invalid += 1
            continue

        seq = int(match.group(1))
        sequences.append(seq)

        if src.get("win_event_id") is None:
            missing_field += 1
        else:
            event_ids[seq] = str(src["win_event_id"])

    counts = Counter(sequences)
    received = set(sequences)

    missing = len(expected - received)
    unexpected = len(received - expected)
    duplicates = sum(v - 1 for v in counts.values())
    unique = len(expected & received)

    distribution = request(
        "graylog_*,windows-server-index-set_*,t05-win-*,linux-server-index-set_*",
        {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "match_phrase": {"message": run_id}
            },
            "aggs": {
                "indices": {
                    "terms": {
                        "field": "_index",
                        "size": 100
                    }
                }
            }
        }
    )

    buckets = distribution["aggregations"]["indices"]["buckets"]
    all_hits = distribution["hits"]["total"]["value"]

    passed = (
        total == 100
        and unique == 100
        and missing == 0
        and duplicates == 0
        and unexpected == 0
        and invalid == 0
        and missing_field == 0
        and all_hits == 100
        and len(buckets) == 1
        and buckets[0]["key"] == index
    )

    print("\n" + "=" * 50)
    print("CONDITION:", label)
    print("INDEX:", index)
    print("RUN ID:", run_id)
    print("=" * 50)

    print("Expected:", 100)
    print("Indexed:", total)
    print("Unique expected:", unique)
    print("Missing:", missing)
    print("Duplicates:", duplicates)
    print("Unexpected:", unexpected)
    print("Invalid:", invalid)
    print("Missing Event ID:", missing_field)
    print("Completeness:", unique, "%")

    print("\nEvent ID distribution:")
    for event_id, count in sorted(
        Counter(event_ids.values()).items()
    ):
        print(event_id, count)

    print("\nIndex distribution:")
    for bucket in buckets:
        print(bucket["key"], bucket["doc_count"])

    print("Result:", "PASS" if passed else "FAIL")

    results[label] = event_ids
    checks.append(passed)

a = results["BASELINE"]
b = results["OPTIMIZED"]

matched = sum(
    1 for seq in expected
    if seq in a and seq in b and a[seq] == b[seq]
)

print("\n" + "=" * 50)
print("BASELINE VS OPTIMIZED")
print("=" * 50)
print("Expected:", 100)
print("Matched Event ID values:", matched)
print("Unmatched:", 100 - matched)
print("Value agreement:", matched, "%")
print("FINAL RESULT:",
      "PASS" if all(checks) and matched == 100 else "FAIL")
