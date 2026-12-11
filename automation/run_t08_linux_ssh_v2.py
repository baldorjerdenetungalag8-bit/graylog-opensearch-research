import csv
import getpass
import json
import re
import shlex
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median

import run_t07_windows_control as b

EVENT_ID = '6b19729d28551a1fcc926a4c'
STREAM = '6aee68091965bac1c24b8673'
LINUX = 'linux-server-index-set_*'
EVENTS = 'gl-events_*'
RUN = uuid.uuid4().hex[:8]
OUT = Path('T08/T08_2_Linux_SSH') / RUN
OUT.mkdir(parents=True, exist_ok=False)

def save(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2), encoding='utf-8')

def now():
    return datetime.now(timezone.utc)

def dt(value):
    d = datetime.fromisoformat(value.replace('Z', '+00:00'))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def search(index, query):
    data = b.osget('/' + index + '/_search', {
        'size': 1000, 'track_total_hits': True, 'query': query
    })
    require(not data.get('error') and not data.get('timed_out')
            and data['_shards']['failed'] == 0, str(data))
    hits = data['hits']['hits']
    total = data['hits']['total']
    require((total['value'] == len(hits) and total['relation'] == 'eq')
            if isinstance(total, dict) else total == len(hits), 'Truncated search')
    return hits

print('RUN:', RUN, '\nEVIDENCE:', OUT.resolve(), flush=True)
b.SUDO_PASSWORD = getpass.getpass('Graylog Linux sudo password: ')
b.API_PASSWORD = getpass.getpass('Graylog admin password: ')
health = b.osget('/_cluster/health')
save('cluster_health.json', health)
require(health['status'] == 'green', 'Cluster not green')
code = '''import os,json,base64,urllib.request
key=base64.b64encode(('admin:'+os.environ['BKK_GRAYLOG_PASSWORD']).encode()).decode()
req=urllib.request.Request('http://127.0.0.1:9000/api/events/definitions/'''+EVENT_ID+'''',headers={'Authorization':'Basic '+key,'Accept':'application/json'})
with urllib.request.urlopen(req,timeout=30) as r: print(json.dumps(json.load(r)))
'''
p = b.gray('python3 -u -c ' + shlex.quote(code), b.BASE, api=True, timeout=60)
require(p.returncode == 0, p.stderr)
d = json.loads(p.stdout)
save('event_definition.json', d)
c = d['config']
e = c['conditions']['expression']
require(d['state'] == 'ENABLED' and c['type'] == 'aggregation-v1'
        and c['group_by'] == ['ssh_username'] and c['streams'] == [STREAM]
        and c['search_within_ms'] == 300000 and c['execute_every_ms'] == 60000
        and not c.get('use_cron_scheduling') and not d.get('notifications')
        and c['query'].strip() == 'message:"Failed password" AND ssh_username:t08bkk*'
        and not c.get('filters') and e['expr'] == '>' and e['right']['value'] == 2
        and any(s['type'] == 'count' and s['id'] == e['left']['ref'] for s in c['series']),
        'Event definition differs from test plan; no logs generated')
save('event_index_mapping.json', b.osget('/' + EVENTS + '/_mapping'))
cases = [dict(case=f'{label}{i}', username=f't08bkk{RUN}{label.lower()}{i}',
              expected_failed=n, expected_normal=3 if n == 0 else 0,
              expected_event=n >= 3)
         for label,n in [('A',0),('B',2),('C',3),('D',4)] for i in range(1,4)]
save('test_plan.json', cases)
users = [c['username'] for c in cases]
user_re = re.compile(r'(?<![A-Za-z0-9])(' + '|'.join(map(re.escape, users)) + r')(?![A-Za-z0-9])')

def log_hits():
    return search(LINUX, {'bool': {'should': [{'match_phrase': {'message':u}} for u in users], 'minimum_should_match':1}})

def event_hits(since):
    return search(EVENTS, {'bool': {'filter': [
        {'term': {'event_definition_id': EVENT_ID}},
        {'range': {'timestamp_processing': {'gte': int(since.timestamp()*1000), 'format':'epoch_millis'}}}
    ]}})

def event_user(hit):
    matches = set(user_re.findall(json.dumps(hit['_source'])))
    return next(iter(matches)) if len(matches) == 1 else None

require(not log_hits(), 'Run ID collision')
# Verify the actual event query before generating any logs.
from datetime import timedelta
save('event_query_preflight.json', event_hits(now()-timedelta(minutes=1)))
print('PREFLIGHT: PASS', flush=True)
remote = '''import json,subprocess,time
from datetime import datetime,timezone
cases=CASES
rows=[]
for c in cases:
    for kind,n in [('failed',c['expected_failed']),('normal',c['expected_normal'])]:
        for seq in range(1,n+1):
            prefix='Failed password for invalid user ' if kind=='failed' else 'Accepted password for '
            msg=prefix+c['username']+' from 192.0.2.80 port 54321 ssh2 t08seq='+str(seq)
            t=datetime.now(timezone.utc).isoformat()
            subprocess.run(['logger','-i','-p','authpriv.warning','-t','sshd','--',msg],check=True)
            rows.append(dict(username=c['username'],kind=kind,sequence=seq,generated_utc=t))
            time.sleep(0.25)
print(json.dumps(rows))
'''.replace('CASES', repr(cases), 1)
p = b.remote('l', 'python3 -u -c '+shlex.quote(remote), timeout=120)
b.record(p, OUT/'linux_generation.txt')
require(p.returncode == 0, p.stderr)
generated = json.loads(p.stdout)
save('generated_logs.json', generated)
require(len(generated) == 36, 'Unexpected generation count')
since = min(dt(g['generated_utc']) for g in generated)-timedelta(seconds=10)
print('GENERATED: 36 (27 failed, 9 normal)', flush=True)
# Retain raw evidence at every polling step, even if a later check fails.
polls=[]
deadline=time.monotonic()+390
while True:
    logs=log_hits()
    events=event_hits(since)
    save('latest_raw_logs.json', logs)
    save('latest_raw_events.json', events)
    ids={event_user(h) for h in events}-{None}
    polls.append(dict(checked_utc=now().isoformat(),indexed=len(logs),events=len(events),detected_users=sorted(ids)))
    save('event_visibility_poll.json', polls)
    print(f'Indexed: {len(logs)}/36 | Events: {len(events)} | Detected cases: {len(ids)}',flush=True)
    remaining=deadline-time.monotonic()
    if remaining<=0: break
    time.sleep(min(10,remaining))
rows=[]
# Ignore unrelated earlier test cases, but retain unidentified events for review.
unmatched=[h for h in events if event_user(h) is None]
save('unmatched_events.json',unmatched)
for c in cases:
    u=c['username']
    own=[h['_source'] for h in logs if u in user_re.findall(h['_source'].get('message',''))]
    failed=[x for x in own if 'Failed password' in x.get('message','')]
    normal=[x for x in own if 'Accepted password' in x.get('message','')]
    def seqs(items):
        return sorted(int(m.group(1)) for x in items if (m:=re.search(r'\bt08seq=(\d+)\b',x.get('message',''))))
    field_ok=all(
        x.get('ssh_username')==u
        and x.get('ssh_src_ip')=='192.0.2.80'
        and str(x.get('ssh_src_port'))=='54321'
        for x in failed
    ) and all(STREAM in x.get('streams',[]) for x in own)
    input_ok=(len(own)==c['expected_failed']+c['expected_normal'] and
              len(failed)==c['expected_failed'] and len(normal)==c['expected_normal'] and
              seqs(failed)==list(range(1,c['expected_failed']+1)) and
              seqs(normal)==list(range(1,c['expected_normal']+1)) and field_ok)
    own_events=[h['_source'] for h in events if event_user(h)==u]
    observed=bool(own_events)
    label='INVALID' if not input_ok else ('TP' if observed else 'FN') if c['expected_event'] else ('FP' if observed else 'TN')
    latency=None
    if observed and c['expected_event']:
        trigger=next(g for g in generated if g['username']==u and g['kind']=='failed' and g['sequence']==3)
        latency=(min(dt(e['timestamp_processing']) for e in own_events)-dt(trigger['generated_utc'])).total_seconds()
        if latency<0: label='INVALID'
    row=dict(c,indexed_failed=len(failed),indexed_normal=len(normal),field_validation=field_ok,input_validity=input_ok,event_count=len(own_events),detected=observed,classification=label,detection_latency_s=latency)
    rows.append(row)
    print(json.dumps(row))
M={k:sum(r['classification']==k for r in rows) for k in ['TP','TN','FP','FN','INVALID']}
tp,tn,fp,fn=(M[k] for k in ['TP','TN','FP','FN'])
lat=[r['detection_latency_s'] for r in rows if r['classification']=='TP']
valid=(M['INVALID']==0 and len(logs)==36 and not unmatched and any(r['detected'] for r in rows))
ratio=lambda a,d:a/d if d and valid else None
summary=dict(run_id=RUN,experiment_validity='PASS' if valid else 'REVIEW_REQUIRED',generated=len(generated),indexed=len(logs),cases=len(rows),confusion_matrix=M,accuracy=ratio(tp+tn,tp+tn+fp+fn),precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1_score=ratio(2*tp,2*tp+fp+fn),latency_mean_s=mean(lat) if lat else None,latency_median_s=median(lat) if lat else None,latency_min_s=min(lat) if lat else None,latency_max_s=max(lat) if lat else None,notification_delivery_tested=False)
with (OUT/'T08_2_Case_Results.csv').open('w',newline='',encoding='utf-8-sig') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
save('T08_2_Case_Results.json',rows)
save('T08_2_Summary.json',summary)
print('\n===== T08.2 FINAL RESULT =====\n'+json.dumps(summary,indent=2))
print('EVIDENCE:',OUT.resolve())
