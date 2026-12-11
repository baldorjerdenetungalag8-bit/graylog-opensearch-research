import csv
import json
import hashlib
import zipfile
from pathlib import Path
from datetime import datetime
from statistics import mean, stdev
from html import escape

ROOT = Path(__file__).resolve().parent
STAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
OUT = ROOT / ("T07_Final_" + STAMP)
OUT.mkdir()

names = {
    "A": "M200",
    "B": "M2000",
    "C": "Linux control",
    "D": "Linux original",
    "E": "Linux queue + retry",
    "F": "Linux resend",
    "G": "Windows control",
    "H": "Windows outage"
}

def read_json(p):
    return json.loads(p.read_text(encoding="utf-8-sig"))

def read_csv(p):
    with p.open(encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def write_csv(p, rows):
    with p.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

def sha256(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()

rows = []
files = set()

for condition in "ABCDEFGH":
    for repetition in range(1, 4):
        phase = f"T07{condition}0{repetition}"
        folder = ROOT / "results" / phase
        s = read_json(folder / "summary.json")

        if condition in "DEFH":
            validity = read_json(
                ROOT / "summary" / (phase + "_Validity.json")
            )
            assert validity["experiment_validity"] == "PASS", phase
        else:
            assert s["status"] == "PASS", phase

        v = [x["measurement"] for x in s["validation"].values()]
        generated = sum(x["generated"] for x in s["replay"].values())
        indexed = sum(x["indexed"] for x in v)
        unique = sum(x["unique"] for x in v)
        missing = sum(x["missing"] for x in v)
        duplicates = sum(x["duplicates"] for x in v)

        assert unique + missing == generated, phase

        rows.append({
            "phase": phase,
            "condition": condition,
            "description": names[condition],
            "run_id": s["config"]["run_id"],
            "generated": generated,
            "indexed": indexed,
            "unique": unique,
            "missing": missing,
            "duplicates": duplicates,
            "completeness_pct": unique / generated * 100,
            "loss_pct": missing / generated * 100,
            "journal_peak": s["monitoring"]["peak_journal"],
            "journal_final": s["monitoring"]["final_journal"],
            "index_failure_delta":
                s["monitoring"]["index_failure_delta"],
            "output_failure_delta":
                s["monitoring"]["output_failure_delta"],
            "experiment_validity": "PASS"
        })

        files.update(p for p in folder.rglob("*") if p.is_file())

groups = []

for condition in "ABCDEFGH":
    g = [r for r in rows if r["condition"] == condition]

    total = sum(r["generated"] for r in g)
    unique = sum(r["unique"] for r in g)

    groups.append({
        "condition": condition,
        "description": names[condition],
        "repetitions": len(g),
        "generated": total,
        "indexed": sum(r["indexed"] for r in g),
        "missing": sum(r["missing"] for r in g),
        "duplicates": sum(r["duplicates"] for r in g),
        "completeness_pct": unique / total * 100,
        "loss_pct": (total - unique) / total * 100,
        "loss_std_pct": stdev(r["loss_pct"] for r in g),
        "journal_peak_mean": mean(r["journal_peak"] for r in g)
    })

total = {
    "valid_runs": len(rows),
    "generated": sum(r["generated"] for r in rows),
    "indexed": sum(r["indexed"] for r in rows),
    "missing": sum(r["missing"] for r in rows),
    "duplicates": sum(r["duplicates"] for r in rows)
}

assert total["valid_runs"] == 24
assert total["generated"] == 2304000

write_csv(OUT / "T07_All_24_Runs.csv", rows)
write_csv(OUT / "T07_All_Conditions.csv", groups)

(OUT / "T07_Final_Summary.json").write_text(
    json.dumps({"totals": total, "groups": groups}, indent=2),
    encoding="utf-8"
)

# Generate vector charts directly from measured values.
def chart(filename, title, labels, values, unit, ymax):
    w, h = 1100, 650
    left, top, bottom = 95, 80, 540
    width = 930
    step = width / len(values)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<g font-family="Arial" fill="#222">',
        f'<text x="550" y="36" text-anchor="middle" '
        f'font-size="24">{escape(title)}</text>',
        f'<text x="95" y="65" font-size="15">{escape(unit)}</text>'
    ]

    for i in range(6):
        value = ymax * i / 5
        y = bottom - (bottom-top) * i / 5
        parts.append(
            f'<line x1="{left}" y1="{y}" x2="1025" '
            f'y2="{y}" stroke="#dddddd"/>'
        )
        parts.append(
            f'<text x="85" y="{y+5}" text-anchor="end" '
            f'font-size="14">{value:,.2f}</text>'
        )

    for i, (label, value) in enumerate(zip(labels, values)):
        x = left + step*i + step*0.2
        bw = step*0.6
        bh = value/ymax*(bottom-top)
        y = bottom-bh

        parts.append(
            f'<rect x="{x}" y="{y}" width="{bw}" '
            f'height="{bh}" fill="#486b8a"/>'
        )
        parts.append(
            f'<text x="{x+bw/2}" y="{y-10}" '
            f'text-anchor="middle" font-size="14">'
            f'{value:,.4f}'.rstrip("0").rstrip(".") + '</text>'
        )
        parts.append(
            f'<text x="{x+bw/2}" y="{bottom+30}" '
            f'text-anchor="middle" font-size="16">'
            f'{escape(label)}</text>'
        )

    parts.append("</g></svg>")
    (OUT / filename).write_text(
        "\n".join(parts), encoding="utf-8"
    )

chart(
    "T07_Fig01_Completeness.svg",
    "Log delivery completeness",
    [g["condition"] for g in groups],
    [g["completeness_pct"] for g in groups],
    "Percent", 100
)

chart(
    "T07_Fig02_Linux_Loss.svg",
    "Linux missing messages by condition",
    ["C", "D", "E", "F"],
    [g["missing"] for g in groups if g["condition"] in "CDEF"],
    "Messages", 30000
)

chart(
    "T07_Fig03_Optimized_Loss.svg",
    "Missing messages after optimization and Windows outage",
    ["E", "F", "H"],
    [g["missing"] for g in groups if g["condition"] in "EFH"],
    "Messages", 5
)

chart(
    "T07_Fig04_Journal_Peak.svg",
    "Observed peak journal pending messages",
    [g["condition"] for g in groups],
    [g["journal_peak_mean"] for g in groups],
    "Messages", 2200
)

resource = read_csv(
    ROOT / "summary/T07_1_Resource_Comparison.csv"
)

cpu = {r["metric"]: r for r in resource}

chart(
    "T07_Fig05_CPU_Load.svg",
    "Mean container CPU under concurrent load",
    ["GL 200", "GL 2000", "OS 200", "OS 2000"],
    [
        float(cpu["graylog_cpu_mean_pct"]["M200_mean"]),
        float(cpu["graylog_cpu_mean_pct"]["M2000_mean"]),
        float(cpu["opensearch_cpu_mean_pct"]["M200_mean"]),
        float(cpu["opensearch_cpu_mean_pct"]["M2000_mean"])
    ],
    "CPU percent", 300
)

# Include T07 summaries, scripts and experiment evidence.
summary = ROOT / "summary"

files.update(
    p for p in summary.rglob("*")
    if p.is_file() and p.relative_to(summary).parts[0].startswith("T07")
)

for pattern in [
    "run_t07*.py",
    "summarize_t07*.py",
    "setup_t07*.py",
    "t07_*helper.py",
    "t07_*helper.ps1"
]:
    files.update(ROOT.glob(pattern))

files.add(Path(__file__).resolve())

# Preserve excluded attempts separately from valid runs.
for folder in (ROOT / "results").glob("T07*"):
    if folder.is_dir() and (
        "Excluded" in folder.name
        or "PreflightFailed" in folder.name
        or "PILOT" in folder.name
    ):
        files.update(p for p in folder.rglob("*") if p.is_file())

files.update(p for p in OUT.rglob("*") if p.is_file())

manifest = OUT / "SHA256SUMS.txt"

manifest.write_text(
    "\n".join(
        sha256(p) + "  " + p.relative_to(ROOT).as_posix()
        for p in sorted(files)
    ) + "\n",
    encoding="utf-8"
)

files.add(manifest)

archive = ROOT / (OUT.name + ".zip")

with zipfile.ZipFile(
    archive, "w", zipfile.ZIP_DEFLATED
) as z:
    for p in sorted(files):
        z.write(p, p.relative_to(ROOT).as_posix())

with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    print("Archived files:", len(z.namelist()))

digest = sha256(archive)

archive.with_suffix(".zip.sha256").write_text(
    digest + "  " + archive.name + "\n",
    encoding="utf-8"
)

print(json.dumps(total, indent=2))
print("Archive:", archive)
print("Archive SHA256:", digest)
print("ZIP INTEGRITY: PASS")
print("T07 FINAL ARCHIVE COMPLETED")
