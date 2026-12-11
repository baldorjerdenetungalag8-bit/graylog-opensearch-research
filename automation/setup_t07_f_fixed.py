import json
import getpass
import shlex
from pathlib import Path

import run_t07_linux_optimized as d
import run_t07_linux_control as b

root = Path.cwd()
out = root / "summary" / "T07_Rsyslog_Optimization"

# Preserve E results
diagnosis = []

for phase in ["T07E01", "T07E02", "T07E03"]:
    d.validate_experiment(phase)

    folder = root / "results" / phase

    s = json.loads(
        (folder / "summary.json").read_text(
            encoding="utf-8-sig"
        )
    )

    rid = s["config"]["run_id"] + "L"

    raw = json.loads(
        (folder / (rid + "_measurement_v2.json")).read_text(
            encoding="utf-8-sig"
        )
    )

    report = {
        "phase": phase,
        "run_id": rid,
        "missing_sequences": raw["missing_sequences"],
        "missing_count": len(raw["missing_sequences"])
    }

    diagnosis.append(report)
    print(json.dumps(report, indent=2))

(out / "E_Missing_Sequences.json").write_text(
    json.dumps(diagnosis, indent=2),
    encoding="utf-8"
)

# Add exactly one parameter
old_config = (out / "rsyslog_optimized.conf").read_text(
    encoding="utf-8-sig"
)

old = '    action.resumeInterval="30"'

assert old_config.count(old) == 1
assert "ResendLastMSGOnReconnect" not in old_config

new_config = old_config.replace(
    old,
    old + '\n    ResendLastMSGOnReconnect="on"',
    1
)

(out / "rsyslog_resend.conf").write_text(
    new_config, encoding="utf-8"
)

# Create F runner
helper = (
    root / "t07_linux_outage_e_helper.py"
).read_text(encoding="utf-8-sig")

runner = (
    root / "run_t07_linux_optimized.py"
).read_text(encoding="utf-8-sig")

assert "T07E0" in helper
assert "T07E0" in runner

helper = helper.replace("T07E0", "T07F0")

runner = runner.replace("T07E0", "T07F0")
runner = runner.replace(
    "t07_linux_outage_e_helper.py",
    "t07_linux_outage_f_helper.py"
)
runner = runner.replace(
    "rsyslog_optimized.conf",
    "rsyslog_resend.conf"
)

files = {
    "t07_linux_outage_f_helper.py": helper,
    "run_t07_linux_resend.py": runner
}

for name, code in files.items():
    compile(code, name, "exec")

    p = root / name

    if p.exists():
        assert p.read_text(encoding="utf-8-sig") == code
    else:
        p.write_text(code, encoding="utf-8")

    print("READY:", name)

# Apply configuration
d.LINUX_PASSWORD = getpass.getpass(
    "Linux source sudo password: "
)

remote_code = (
    "OLD = " + repr(old_config) + "\n" +
    "NEW = " + repr(new_config) + "\n"
) + '''
import os
import shutil
import subprocess
from pathlib import Path

p = Path("/etc/rsyslog.d/90-graylog.conf")

backup = Path(
    "/root/bkk-t07/90-graylog.conf.before_resend"
)

temp = p.with_name("90-graylog.conf.bkk-temp")

def run(args):
    subprocess.run(args, check=True, timeout=60)

assert p.read_text().strip() == OLD.strip(), (
    "Unexpected current configuration"
)

assert not backup.exists(), "Backup already exists"

shutil.copy2(p, backup)
print("BACKUP:", backup)

try:
    shutil.copy2(p, temp)
    temp.write_text(NEW)
    os.replace(temp, p)

    run(["rsyslogd", "-N1"])
    print("CONFIG VALIDATION: PASS")

    run(["systemctl", "restart", "rsyslog"])
    run(["systemctl", "is-active", "rsyslog"])

    assert p.read_text().strip() == NEW.strip()

    print(p.read_text())

except BaseException:
    shutil.copy2(backup, p)

    run(["rsyslogd", "-N1"])
    run(["systemctl", "restart", "rsyslog"])

    print("ROLLBACK COMPLETED")
    raise

print("RESEND CONFIGURATION: PASS")
'''

p = d.linux_root(
    "python3 -u -c " + shlex.quote(remote_code),
    timeout=180
)

b.record(p, out / "resend_apply.txt")
print(p.stdout)

print("F SETUP COMPLETED")
