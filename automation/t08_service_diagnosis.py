import json
import getpass
from pathlib import Path
from datetime import datetime, timezone

import run_t07_windows_control as b

OUT = Path("T08/T08_4_Service_Failure/4e4d1a8e")
STREAM = "6aee696d1965bac1c24b8cb6"
INDEX = "windows-server-index-set_*"

def load(name):
    return json.loads(
        (OUT / name).read_text(encoding="utf-8-sig")
    )

def dt(value):
    d = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )
    return d if d.tzinfo else d.replace(
        tzinfo=timezone.utc
    )

source = load("windows_source.json")
original = load("latest_raw_logs.json")

ids = sorted({
    int(r["record_id"]) for r in source
})

assert len(ids) == 9, ids

print("Source records:", len(source))
print("Record IDs:", ids)

b.SUDO_PASSWORD = getpass.getpass(
    "Graylog Linux sudo password: "
)

response = b.osget(
    "/" + INDEX + "/_search",
    {
        "size": 1000,
        "track_total_hits": True,
        "query": {
            "terms": {
                "RecordNumber": ids
            }
        }
    }
)

assert response["_shards"]["failed"] == 0
assert not response.get("timed_out")

hits = response["hits"]["hits"]
total = response["hits"]["total"]

if isinstance(total, dict):
    assert total["relation"] == "eq"
    total = total["value"]

assert total == len(hits)

b.save_json(
    OUT / "Windows_RecordID_Raw_Search.json",
    response
)

original_ids = {
    (h["_index"], h["_id"])
    for h in original
}

rows = []

print("\n===== RECORD ID VALIDATION =====")

for r in source:

    rid = int(r["record_id"])
    eid = int(r["event_id"])

    candidates = [
        h for h in hits
        if str(h["_source"].get("RecordNumber"))
        == str(rid)
    ]

    matches = []

    for h in candidates:

        x = h["_source"]

        if (
            x.get("source") == "windows-server"
            and x.get("Channel") == "System"
            and str(x.get("EventID")) == str(eid)
            and abs(
                (
                    dt(x["timestamp"])
                    - dt(r["created_utc"])
                ).total_seconds()
            ) <= 2
        ):
            matches.append(h)

    x = matches[0]["_source"] if len(matches) == 1 else {}

    field_locations = [
        k for k, v in x.items()
        if r["unit"].lower() in str(v).lower()
    ]

    row = {
        "unit": r["unit"],
        "event_id": eid,
        "record_id": rid,
        "indexed_matches": len(matches),
        "stream_pass": STREAM in x.get("streams", []),
        "in_original_search": any(
            (h["_index"], h["_id"]) in original_ids
            for h in matches
        ),
        "service_name_fields": field_locations,
        "message": x.get("message"),
        "processing_timestamp":
            x.get("gl2_processing_timestamp"),
        "timestamp": x.get("timestamp")
    }

    rows.append(row)

    print(json.dumps(row, indent=2))

summary = {}

for eid in [7000, 7045]:

    subset = [
        r for r in rows
        if r["event_id"] == eid
    ]

    summary[str(eid)] = {
        "source": len(subset),
        "indexed": sum(
            r["indexed_matches"] == 1
            for r in subset
        ),
        "missing": sum(
            r["indexed_matches"] == 0
            for r in subset
        ),
        "duplicate_matches": sum(
            r["indexed_matches"] > 1
            for r in subset
        ),
        "stream_pass": sum(
            r["stream_pass"]
            for r in subset
        ),
        "found_in_original_search": sum(
            r["in_original_search"]
            for r in subset
        )
    }

report = {
    "checked_at_utc":
        datetime.now(timezone.utc).isoformat(),
    "summary": summary,
    "records": rows
}

b.save_json(
    OUT / "Windows_RecordID_Diagnosis.json",
    report
)

print("\n===== DIAGNOSIS SUMMARY =====")
print(json.dumps(summary, indent=2))
print("EVIDENCE:", OUT.resolve())
print("DIAGNOSIS COMPLETED")
