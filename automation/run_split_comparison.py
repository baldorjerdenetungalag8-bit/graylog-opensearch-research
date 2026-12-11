
import argparse
import subprocess
import time
import uuid
import getpass
import shlex
import concurrent.futures
import pathlib
import re
import base64

p = argparse.ArgumentParser()
p.add_argument("--index", required=True)
p.add_argument("--windows-index", required=True)
p.add_argument("--phase", default="T01")
p.add_argument("--repeat", type=int, default=3)
p.add_argument("--pilot", action="store_true")
p.add_argument(
    "--scenarios",
    nargs="+",
    choices=["L10", "L100", "L1000", "W10", "W100", "W1000", "M200", "M2000"],
    default=["L100", "L1000"]
)
a = p.parse_args()

if (
    not re.fullmatch("[A-Za-z0-9_-]+", a.index)
    or not re.fullmatch("[A-Za-z0-9_-]+", a.windows_index)
    or not re.fullmatch("[A-Za-z0-9]+", a.phase)
    or a.repeat < 1
):
    p.error("Invalid arguments")

jump = "root@10.3.130.196"

hosts = {
    "g": "graylog-server@10.20.20.10",
    "l": "linux-server@10.20.20.20",
    "w": "administrator@10.20.20.30"
}

base = [
    "ssh",
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=10",
    "-J", jump
]

script_dir = "/home/graylog-server/BKK_Experiments/scripts"

folder = (
    pathlib.Path(__file__).resolve().parent
    / "results"
    / a.phase
)

folder.mkdir(parents=True, exist_ok=True)

sudo_password = getpass.getpass(
    "Graylog Linux sudo password: "
)

api_password = getpass.getpass(
    "Graylog admin password: "
)


def encode(value):
    return base64.b64encode(
        value.encode("utf-8")
    ).decode("ascii")


def remote(h, cmd, stdin=None):
    result = subprocess.run(
        base + [hosts[h], cmd],
        input=(
            None if stdin is None
            else stdin.encode("utf-8")
        ),
        capture_output=True,
        timeout=600
    )

    return subprocess.CompletedProcess(
        result.args,
        result.returncode,
        result.stdout.decode("utf-8", "replace"),
        result.stderr.decode("utf-8", "replace")
    )


def gray(cmd, api_needed=False):

    wrapper = (
        "umask 022; "
        "cd " + shlex.quote(script_dir) +
        " || exit 1; "
    )

    if api_needed:
        wrapper += (
            'IFS= read -r API64 || exit 1; '
            'BKK_GRAYLOG_PASSWORD=$(printf "%s" '
            '"$API64" | base64 -d); '
            'export BKK_GRAYLOG_PASSWORD; '
            'unset API64; '
        )

    wrapper += cmd

    command = (
        'IFS= read -r SUDO64 || exit 1; '
        'SUDO_PASS=$(printf "%s" '
        '"$SUDO64" | base64 -d); '
    )

    if api_needed:
        command += (
            'IFS= read -r API64 || exit 1; '
        )

    command += (
        '{ printf "%s\\n" "$SUDO_PASS"; '
    )

    if api_needed:
        command += (
            'printf "%s\\n" "$API64"; '
        )

    command += (
        '} | sudo -k -S -p "" '
        'bash -c ' + shlex.quote(wrapper)
    )

    payload = encode(sudo_password) + "\n"

    if api_needed:
        payload += encode(api_password) + "\n"

    return remote("g", command, payload)


def save(result, path):

    path.write_text(
        result.stdout + "\n" + result.stderr,
        encoding="utf-8"
    )

    print(
        path.name,
        "exit",
        result.returncode,
        flush=True
    )

    if result.returncode:
        print(result.stdout, flush=True)
        print(result.stderr, flush=True)
        raise RuntimeError(str(path))


def copy(name):

    subprocess.run(
        [
            "scp",
            "-o", "BatchMode=yes",
            "-J", jump,
            hosts["g"] + ":" + script_dir + "/" + name,
            str(folder / name)
        ],
        check=True,
        timeout=120
    )


print("\nChecking SSH connections...", flush=True)

for h in hosts:

    result = remote(h, "hostname")

    result.check_returncode()

    print(
        h,
        result.stdout.strip(),
        flush=True
    )


print("\nChecking Docker and Graylog API...", flush=True)

preflight = (
    "test -f monitor_resources_split.py && "
    "test -f measure_logs_v2.py && "
    "/usr/bin/docker ps && "
    "python3 -c " +
    shlex.quote(
        "import os, base64, urllib.request; "
        "p=os.environ['BKK_GRAYLOG_PASSWORD']; "
        "auth=base64.b64encode("
        "('admin:'+p).encode()).decode(); "
        "r=urllib.request.Request("
        "'http://127.0.0.1:9000/api/system/metrics/"
        "org.graylog2.throughput.input.1-sec-rate',"
        "headers={'Authorization':'Basic '+auth,"
        "'Accept':'application/json'}); "
        "print('Graylog API:',"
        "urllib.request.urlopen(r,timeout=10)"
        ".read().decode())"
    )
)

result = gray(preflight, True)

save(
    result,
    folder / (
        "preflight_" +
        uuid.uuid4().hex[:8] +
        ".txt"
    )
)

print(result.stdout, flush=True)


if a.pilot:

    work = [
        ("PILOT", 10, 10, 10)
    ]

else:

    work = [("IDLE", 0, 0, 60)]

    scenarios = [
        ("L10", 10, 0),
        ("L100", 100, 0),
        ("L1000", 1000, 0),
        ("W10", 0, 10),
        ("W100", 0, 100),
        ("W1000", 0, 1000),
        ("M200", 100, 100),
        ("M2000", 1000, 1000)
    ]

    scenarios = [
        item for item in scenarios
        if item[0] in a.scenarios
    ]

    for name, linux_rate, windows_rate in scenarios:

        for _ in range(a.repeat):

            work.append(
                (
                    name,
                    linux_rate,
                    windows_rate,
                    60
                )
            )


for number, (name, l, w, duration) in enumerate(work, 1):

    rid = (
        a.phase +
        name +
        uuid.uuid4().hex[:8].upper()
    )

    print(
        "\nSTART",
        number,
        "/",
        len(work),
        rid,
        flush=True
    )

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=3
    ) as executor:

        monitor = executor.submit(
            gray,
            "python3 -u monitor_resources_split.py "
            f"--run-id {rid} "
            f"--index {a.index},{a.windows_index} "
            f"--duration {duration + 30} "
            "--interval 5",
            True
        )

        ready = False

        for _ in range(30):

            if monitor.done():

                save(
                    monitor.result(),
                    folder / (rid + "_monitor.txt")
                )

                raise RuntimeError(
                    "Monitor stopped early"
                )

            check = remote(
                "g",
                f"cd {script_dir} && "
                f"test -f {rid}_system_v2.csv && "
                f'test "$(wc -l < '
                f'{rid}_system_v2.csv)" -ge 2'
            )

            if check.returncode == 0:

                ready = True
                break

            time.sleep(1)

        if not ready:

            raise RuntimeError(
                "Monitor readiness timeout"
            )

        print("Monitor READY", flush=True)

        jobs = []

        if l:

            linux_command = (
                "cd ~/BKK_Experiments/scripts && "
                "python3 replay_linux_v2.py "
                "--file "
                "~/BKK_Experiments/datasets/raw/SSH.log "
                f"--count {l * duration} "
                f"--rate {l} "
                f"--run-id {rid}L"
            )

            jobs.append(
                (
                    "L",
                    l,
                    executor.submit(
                        remote,
                        "l",
                        linux_command
                    )
                )
            )

        if w:

            windows_command = (
                "powershell.exe -NoProfile "
                "-File C:\\replay.ps1 "
                f"-RunId {rid}W "
                f"-Count {w * duration} "
                f"-Rate {w}"
            )

            jobs.append(
                (
                    "W",
                    w,
                    executor.submit(
                        remote,
                        "w",
                        windows_command
                    )
                )
            )

        for source, rate, future in jobs:

            result = future.result()

            save(
                result,
                folder / (
                    rid + source + "_replay.txt"
                )
            )

            print(result.stdout, flush=True)

        save(
            monitor.result(),
            folder / (rid + "_monitor.txt")
        )

    for suffix in [
        "_resources_v2.csv",
        "_system_v2.csv"
    ]:

        copy(rid + suffix)

    for source, rate, _ in jobs:

        source_id = rid + source

        result = gray(
            "python3 measure_logs_v2.py "
            f"--run-id {source_id} "
            f"--expected {rate * duration} "
            f"--index {a.index if source == 'L' else a.windows_index}"
        )

        save(
            result,
            folder / (
                source_id + "_measurement.txt"
            )
        )

        copy(
            source_id +
            "_measurement_v2.json"
        )

        print(result.stdout, flush=True)

        if not re.search(
            r"^status:\s*PASS\s*$",
            result.stdout,
            re.M
        ):

            raise RuntimeError(
                "Measurement did not PASS: " +
                source_id
            )

    print(
        "SCENARIO COMPLETED:",
        rid,
        flush=True
    )

print("\nALL EXPERIMENTS COMPLETED")
print("Results:", folder)
