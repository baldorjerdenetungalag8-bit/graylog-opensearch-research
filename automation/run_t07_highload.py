"""T07.1B high-load reliability, controlled from the existing BKK notebook.
Uses the T03/T05 SSH transport and existing server-side replay/measurement scripts.
No stream changes, rotations, service restarts, or log deletion.
"""
import argparse
import base64
import concurrent.futures as cf
import csv
from datetime import datetime
import getpass
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parent
JUMP = 'root@10.3.130.196'
HOSTS = {'g': 'graylog-server@10.20.20.10', 'l': 'linux-server@10.20.20.20',
         'w': 'administrator@10.20.20.30'}
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-J', JUMP]
BASE = '/home/graylog-server/BKK_Experiments/T07'
LI = 'linux-server-index-set_0'
WI = 'windows-server-index-set_0'
RATE, COUNT, DURATION, MONITOR = 1000, 300000, 300, 390
WIN_SCRIPT = r'C:\BKK_Experiments\T07\scripts\replay_windows.ps1'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def enc(s):
    return base64.b64encode(s.encode('utf-8')).decode('ascii')


def remote(h, cmd, stdin=None, timeout=600):
    p = subprocess.run(SSH + [HOSTS[h], cmd],
                       input=stdin.encode('utf-8') if stdin is not None else b'',
                       capture_output=True, timeout=timeout)
    return subprocess.CompletedProcess(p.args, p.returncode,
        p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace'))


def ps(code):
    # EncodedCommand avoids quoting differences between Windows SSH shells.
    return 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + base64.b64encode(code.encode('utf-16le')).decode('ascii')


def gray(cmd, cwd, api=False, timeout=600):
    # Same stdin password mechanism as the existing run_split_comparison.py.
    wrapper = 'umask 022; cd ' + shlex.quote(cwd) + ' || exit 1; '
    if api:
        wrapper += ('IFS= read -r API64 || exit 1; '
                    'BKK_GRAYLOG_PASSWORD=$(printf "%s" "$API64" | base64 -d); '
                    'export BKK_GRAYLOG_PASSWORD; unset API64; ')
    wrapper += cmd
    command = ('IFS= read -r SUDO64 || exit 1; '
               'SUDO_PASS=$(printf "%s" "$SUDO64" | base64 -d); ')
    if api:
        command += 'IFS= read -r API64 || exit 1; '
    command += '{ printf "%s\\n" "$SUDO_PASS"; '
    if api:
        command += 'printf "%s\\n" "$API64"; '
    command += '} | sudo -k -S -p "" bash -c ' + shlex.quote(wrapper)
    payload = enc(SUDO_PASSWORD) + '\n' + (enc(API_PASSWORD) + '\n' if api else '')
    return remote('g', command, payload, timeout)


def save_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def record(p, path, check=True):
    path.write_text(p.stdout + '\n' + p.stderr, encoding='utf-8')
    print(path.name, 'exit', p.returncode, flush=True)
    if check:
        require(p.returncode == 0, str(path) + ': ' + p.stderr.strip())
    return p


def copy_from_gray(cwd, name, out):
    subprocess.run(['scp', '-o', 'BatchMode=yes', '-J', JUMP,
                    HOSTS['g'] + ':' + cwd + '/' + name, str(out / name)],
                   check=True, timeout=120)


def osget(path, body=None):
    cmd = ['/usr/bin/docker', 'exec', 'graylog-opensearch-1', 'curl', '-fsS',
           '--max-time', '120', 'http://localhost:9200' + path]
    if body is not None:
        cmd += ['-H', 'Content-Type: application/json', '-X', 'POST', '-d', json.dumps(body)]
    p = gray(shlex.join(cmd), BASE, timeout=150)
    require(p.returncode == 0, 'OpenSearch API failed: ' + p.stderr)
    data = json.loads(p.stdout)
    if path.startswith('/_cat/aliases?'):
        require(isinstance(data, list) and all(isinstance(x, dict) and
                isinstance(x.get('alias'), str) and isinstance(x.get('index'), str)
                for x in data), 'Invalid CAT aliases response: ' + path)
    else:
        require(isinstance(data, dict), 'Unexpected OpenSearch response type: ' + path)
        require(not data.get('error') and not data.get('timed_out') and
                data.get('_shards', {}).get('failed', 0) == 0,
                'Incomplete OpenSearch response: ' + path)
    return data


def preflight(out):
    for h in HOSTS:
        record(remote(h, 'hostname', timeout=30), out / ('ssh_' + h + '.txt'))
    p = remote('g', 'test -f ' + BASE + '/scripts/monitor_resources_split.py && '
               'test -f ' + BASE + '/scripts/measure_logs_v2.py && sha256sum ' + BASE + '/scripts/*.py')
    record(p, out / 'graylog_scripts_sha256.txt')
    record(remote('l', 'test -s ~/BKK_Experiments/datasets/raw/SSH.log && '
                  'sha256sum ~/BKK_Experiments/scripts/replay_linux_v2.py && systemctl is-active rsyslog'),
           out / 'linux_preflight.txt')
    win = ("$ErrorActionPreference='Stop'; "
           f"if (!(Test-Path -LiteralPath '{WIN_SCRIPT}')) {{ throw 'Missing replay script' }}; "
           r"if (!(Test-Path -LiteralPath 'C:\BKK_Experiments\datasets\windows_server.jsonl')) { throw 'Missing dataset' }; "
           "if ((Get-Service nxlog).Status -ne 'Running') { throw 'NXLog not running' }; "
           f"Get-FileHash -Algorithm SHA256 -LiteralPath '{WIN_SCRIPT}' | Format-List; Get-Service nxlog")
    record(remote('w', ps(win)), out / 'windows_preflight.txt')
    # Reuse the existing runner's Graylog API authentication mechanism.
    api_code = ("import os,base64,urllib.request; "
                "p=os.environ['BKK_GRAYLOG_PASSWORD']; "
                "a=base64.b64encode(('admin:'+p).encode()).decode(); "
                "r=urllib.request.Request('http://127.0.0.1:9000/api/system/metrics/org.graylog2.throughput.input.1-sec-rate',headers={'Authorization':'Basic '+a,'Accept':'application/json'}); "
                "print(urllib.request.urlopen(r,timeout=10).read().decode())")
    record(gray('/usr/bin/docker ps && python3 -c ' + shlex.quote(api_code), BASE, True), out / 'graylog_preflight.txt')
    health = osget('/_cluster/health')
    save_json(out / 'cluster_before.json', health)
    require(health['status'] == 'green', 'OpenSearch not green')
    check_aliases(out, 'before')


def check_aliases(out, tag):
    aliases = osget('/_cat/aliases?format=json')
    save_json(out / ('aliases_' + tag + '.json'), aliases)
    for prefix, expected in [('linux-server-index-set', LI), ('windows-server-index-set', WI)]:
        actual = [x['index'] for x in aliases if x['alias'] == prefix + '_deflector']
        require(actual == [expected], 'Write index changed: ' + repr(actual))


def query(rid):
    return {'match_phrase': {'message': rid}}


def replay(h, rid):
    if h == 'l':
        cmd = ("date -u '+WrapperStartUTC: %Y-%m-%dT%H:%M:%S.%NZ'; "
               'cd ~/BKK_Experiments/scripts && python3 -u replay_linux_v2.py '
               '--file ../datasets/raw/SSH.log '
               f'--count {COUNT} --rate {RATE} --run-id {rid}; '
               "rc=$?; date -u '+WrapperEndUTC: %Y-%m-%dT%H:%M:%S.%NZ'; exit $rc")
    else:
        cmd = ps("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                 "Write-Output ('WrapperStartUTC: '+[DateTime]::UtcNow.ToString('o')); "
                 f"& '{WIN_SCRIPT}' -RunId {rid} -Count {COUNT} -Rate {RATE} 6>&1 | ForEach-Object {{ [string]$_ }}; "
                 "if (!$?) { exit 1 }; Write-Output ('WrapperEndUTC: '+[DateTime]::UtcNow.ToString('o'))")
    return remote(h, cmd)


def timestamp(s):
    # datetime.fromisoformat is limited to microseconds on older Python versions.
    s = re.sub(r'(\.\d{6})\d+', r'\1', s.strip()).replace('Z', '+00:00')
    return datetime.fromisoformat(s)


def parse_replay(text):
    def grab(pattern):
        m = re.search(pattern, text, re.M)
        require(m is not None, 'Missing replay metric: ' + pattern)
        return m.group(1)
    n = int(grab(r'^Generated:\s*(\d+)'))
    r = float(grab(r'^Actual rate:\s*([\d.,]+)').replace(',', '.'))
    d = float(grab(r'^Duration:\s*([\d.,]+)').replace(',', '.'))
    start = timestamp(grab(r'^WrapperStartUTC:\s*(\S+)'))
    end = timestamp(grab(r'^WrapperEndUTC:\s*(\S+)'))
    return {'generated': n, 'actual_rate': r, 'duration_s': d,
            'wrapper_start': start.isoformat(), 'wrapper_end': end.isoformat(),
            'rate_pass': n == COUNT and abs(r - RATE) <= RATE * 0.05 and abs(d - DURATION) <= DURATION * 0.05}


def measure(out, cwd, rid, index):
    p = gray(f'python3 {BASE}/scripts/measure_logs_v2.py --run-id {rid} --expected {COUNT} --index '+shlex.quote('*'), cwd)
    record(p, out / (rid + '_measurement.txt'), check=False)
    # Preserve JSON even on FAIL before evaluating results.
    name = rid + '_measurement_v2.json'
    copy_from_gray(cwd, name, out)
    data = json.loads((out / name).read_text(encoding='utf-8'))
    row = data['summary']
    dist = osget('/*/_search', {'size': 0, 'track_total_hits': True, 'query': query(rid),
                               'aggs': {'indices': {'terms': {'field': '_index', 'size': 100}}}})
    save_json(out / (rid + '_distribution.json'), dist)
    buckets = dist['aggregations']['indices']['buckets']
    wanted = dict(status='PASS', run_id=rid, expected=COUNT, indexed=COUNT, retrieved=COUNT,
                  unique=COUNT, missing=0, duplicates=0, unexpected=0, invalid=0)
    ok = (p.returncode == 0 and all(row.get(k) == v for k, v in wanted.items()) and
          dist['hits']['total']['relation'] == 'eq' and dist['hits']['total']['value'] == COUNT and
          buckets == [{'key': index, 'doc_count': COUNT}] and
          dist['aggregations']['indices']['sum_other_doc_count'] == 0)
    return {'measurement': row, 'distribution': buckets, 'pass': ok}


def run_phase(phase):
    phase_dir = ROOT / 'results' / phase
    require(not phase_dir.exists(), 'Existing local phase: ' + str(phase_dir) + '; review before any rerun')
    phase_dir.mkdir(parents=True)
    out = phase_dir
    rid = phase + 'M2000' + uuid.uuid4().hex[:8].upper()
    cwd = BASE + '/results/' + rid
    config = dict(phase=phase, run_id=rid, rate_each=RATE, count_each=COUNT,
                  load_seconds=DURATION, monitor_seconds=MONITOR, interval_seconds=5,
                  index=[LI, WI], rate_tolerance_pct=5, max_wrapper_start_skew_s=5,
                  min_post_replay_monitor_s=30, remote_dir=cwd)
    save_json(out / 'experiment_config.json', config)
    shutil.copy2(__file__, out / Path(__file__).name)
    try:
        preflight(out)
        record(remote('l', "awk 'END {print NR; exit (NR < 300000)}' ~/BKK_Experiments/datasets/raw/SSH.log"),
               out / 'linux_dataset_count.txt')
        win_check = r"$r=[IO.File]::OpenText('C:\BKK_Experiments\datasets\windows_server.jsonl'); $n=0; try { while ($n -lt 300000 -and $null -ne $r.ReadLine()) { $n++ } } finally { $r.Close() }; Write-Output $n; if ($n -lt 300000) { exit 1 }"
        record(remote('w', ps(win_check)), out / 'windows_dataset_count.txt')
        for marker in [phase+'L', phase+'W', rid+'L', rid+'W']:
            c = osget('/*/_count', {'query': query(marker)})
            save_json(out / ('precheck_' + marker + '.json'), c)
            require(c['count'] == 0, 'Run marker already indexed: ' + marker)
        record(remote('g', 'mkdir ' + shlex.quote(cwd)), out / 'remote_directory.txt')
        print('START', rid, flush=True)
        with cf.ThreadPoolExecutor(max_workers=3) as ex:
            monitor = ex.submit(gray, f'python3 -u {BASE}/scripts/monitor_resources_split.py '
                                f'--run-id {rid} --index {LI},{WI} --duration {MONITOR} --interval 5', cwd, True)
            # Previous runner waits for the first CSV sample before replay.
            deadline = time.monotonic() + 60
            ready = False
            while time.monotonic() < deadline and not monitor.done():
                p = remote('g', f'test -f {cwd}/{rid}_system_v2.csv && test "$(wc -l < {cwd}/{rid}_system_v2.csv)" -ge 2', timeout=15)
                if p.returncode == 0:
                    ready = True
                    break
                time.sleep(1)
            jobs = {}
            if ready:
                print('Monitor READY; starting concurrent replay after baseline samples', flush=True)
                time.sleep(10)
                jobs = {s: ex.submit(replay, h, rid+s) for s,h in [('L','l'),('W','w')]}
            replay_results = {}
            errors = []
            for s, job in jobs.items():
                try:
                    p = record(job.result(), out / (rid+s+'_replay.txt'), check=False)
                    print(p.stdout, flush=True)
                    replay_results[s] = parse_replay(p.stdout)
                    replay_results[s]['exit_code'] = p.returncode
                except Exception as e:
                    errors.append(s + ': ' + str(e))
            mp = record(monitor.result(), out / (rid+'_monitor.txt'), check=False)
        for suffix in ['_resources_v2.csv', '_system_v2.csv']:
            try:
                copy_from_gray(cwd, rid+suffix, out)
            except Exception as e:
                errors.append(suffix + ': ' + str(e))
        save_json(out / 'replay_summary.json', replay_results)
        require(ready, 'Monitor readiness failed; no replay started')
        require(not errors, '; '.join(errors))
        require(mp.returncode == 0 and 'Monitoring completed.' in mp.stdout, 'Monitoring failed')
        with (out / (rid+'_system_v2.csv')).open(newline='', encoding='utf-8-sig') as f:
            rows = list(csv.DictReader(f))
        require(len(rows) >= 2 and all(x['run_id'] == rid for x in rows), 'Invalid monitoring CSV')
        with (out / (rid+'_resources_v2.csv')).open(newline='', encoding='utf-8-sig') as f:
            require(bool(list(csv.DictReader(f))), 'Empty resources CSV')
        starts = [timestamp(v['wrapper_start']) for v in replay_results.values()]
        ends = [timestamp(v['wrapper_end']) for v in replay_results.values()]
        skew = (max(starts)-min(starts)).total_seconds()
        post = (timestamp(rows[-1]['timestamp'])-max(ends)).total_seconds()
        pre = (min(starts)-timestamp(rows[0]['timestamp'])).total_seconds()
        monitoring = dict(samples=len(rows), wrapper_start_skew_s=skew, pre_replay_s=pre, post_replay_s=post,
                          peak_journal=max(int(x['journal_pending']) for x in rows),
                          final_journal=int(rows[-1]['journal_pending']),
                          index_failure_delta=int(rows[-1]['index_failed'])-int(rows[0]['index_failed']),
                          output_failure_delta=int(rows[-1]['output_failures'])-int(rows[0]['output_failures']))
        save_json(out / 'monitor_summary.json', monitoring)
        # Always collect both final sequence measurements, even on a rate mismatch.
        validations = {}
        for s, index in [('L', LI), ('W', WI)]:
            try:
                validations[s] = measure(out, cwd, rid+s, index)
            except Exception as e:
                errors.append(s + ' measurement: ' + str(e))
        try:
            copy_from_gray(cwd, 'log_measurements_v2.csv', out)
        except Exception as e:
            errors.append('measurement CSV: ' + str(e))
        check_aliases(out, 'after')
        health = osget('/_cluster/health')
        save_json(out / 'cluster_after.json', health)
        ok = (not errors and len(replay_results)==2 and all(v['rate_pass'] and v['exit_code']==0 for v in replay_results.values()) and
              len(validations)==2 and all(v['pass'] for v in validations.values()) and
              skew <= 5 and pre >= 0 and post >= 30 and monitoring['final_journal']==0 and
              monitoring['index_failure_delta']==0 and monitoring['output_failure_delta']==0 and health['status']=='green')
        summary = dict(status='PASS' if ok else 'REVIEW_REQUIRED', config=config, replay=replay_results,
                       monitoring=monitoring, validation=validations, errors=errors)
        save_json(out / 'summary.json', summary)
        print(json.dumps(summary, indent=2), flush=True)
        require(ok, 'Review required; next phase not started')
    except BaseException as e:
        (out / 'failure.txt').write_text(str(e)+'\n', encoding='utf-8')
        (out / 'traceback.txt').write_text(traceback.format_exc(), encoding='utf-8')
        raise
    finally:
        with (out / 'SHA256SUMS.txt').open('w', encoding='utf-8') as f:
            for path in sorted(out.iterdir()):
                if path.is_file() and path.name != 'SHA256SUMS.txt':
                    f.write(hashlib.sha256(path.read_bytes()).hexdigest()+'  '+path.name+'\n')
    print(phase, 'PASS; files:', out, flush=True)


def main():
    global SUDO_PASSWORD, API_PASSWORD
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--phase', nargs='+', choices=['T07B01','T07B02','T07B03'], required=True)
    a = p.parse_args()
    require(len(set(a.phase)) == len(a.phase), 'Duplicate phases')
    SUDO_PASSWORD = getpass.getpass('Graylog Linux sudo password: ')
    API_PASSWORD = getpass.getpass('Graylog admin password: ')
    for phase in a.phase:
        # Require previous validated local phase before the next repetition.
        if True:
            prev = 'T07A03' if phase == 'T07B01' else 'T07B0'+str(int(phase[-1])-1)
            path = ROOT/'results'/prev/'summary.json'
            require(path.is_file() and json.loads(path.read_text(encoding='utf-8'))['status']=='PASS', prev+' has not passed')
        run_phase(phase)


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print('STOP:', e, file=sys.stderr, flush=True)
        sys.exit(1)
