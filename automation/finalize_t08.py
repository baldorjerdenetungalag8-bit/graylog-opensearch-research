import json
import hashlib
import zipfile
from pathlib import Path
from datetime import datetime

ROOT = Path.cwd()
T08 = ROOT / "T08"

summary_path = (
    T08 / "T08_6_Final_Summary/T08_Final_Summary.json"
)

summary = json.loads(
    summary_path.read_text(encoding="utf-8-sig")
)

assert summary["status"] == "PASS"
assert summary["total_cases"] == 48
assert summary["total_events"] == 118

assert summary["confusion_matrix"] == {
    "TP": 24,
    "TN": 24,
    "FP": 0,
    "FN": 0,
    "INVALID": 0
}

required = [
    "T08_0_Preflight",
    "T08_1_Dashboard",
    "T08_2_Linux_SSH/1ff7e1ae",
    "T08_3_Windows_Logon/8aee585f",
    "T08_4_Service_Failure/4e4d1a8e/Corrected_Results",
    "T08_5_Linux_OOM/4fee2c61",
    "T08_6_Final_Summary"
]

for name in required:
    assert (T08 / name).is_dir(), name

stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

archive = ROOT / f"T08_Final_{stamp}.zip"

files = {
    p for p in T08.rglob("*")
    if p.is_file()
    and not p.is_symlink()
    and "__pycache__" not in p.parts
    and p.suffix != ".pyc"
}

for p in ROOT.glob("*.py"):
    if "t08" in p.name.lower():
        files.add(p)

for name in [
    "run_t07_windows_control.py",
    "run_t07_linux_control.py",
    "run_t07_linux_outage.py",
    "run_t07_linux_optimized.py",
    "run_t07_linux_resend.py"
]:
    p = ROOT / name
    if p.is_file():
        files.add(p)

def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            h.update(chunk)
    return h.hexdigest()

manifest = []

with zipfile.ZipFile(
    archive,
    "x",
    compression=zipfile.ZIP_DEFLATED,
    compresslevel=6
) as z:

    for p in sorted(files):

        name = p.relative_to(ROOT).as_posix()

        manifest.append({
            "file": name,
            "size_bytes": p.stat().st_size,
            "sha256": sha256_file(p)
        })

        z.write(p, name)

    z.writestr(
        "T08_ARCHIVE_MANIFEST.json",
        json.dumps(manifest, indent=2)
    )

with zipfile.ZipFile(archive, "r") as z:

    assert z.testzip() is None

    for item in manifest:

        h = hashlib.sha256()

        with z.open(item["file"]) as f:
            for chunk in iter(
                lambda: f.read(1024 * 1024), b""
            ):
                h.update(chunk)

        assert h.hexdigest() == item["sha256"], item["file"]

digest = sha256_file(archive)

archive.with_suffix(".zip.sha256").write_text(
    digest + "  " + archive.name + "\n",
    encoding="utf-8"
)

print("\n===== T08 FINAL ARCHIVE =====")
print("Archived files:", len(manifest))
print("Archive:", archive.resolve())
print("Size MiB:", round(archive.stat().st_size / 1048576, 2))
print("SHA256:", digest)
print("ZIP INTEGRITY: PASS")
print("FILE HASH VALIDATION: PASS")
print("T08.7 COMPLETED")
