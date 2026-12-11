"""T08.5: bounded cgroup OOM detection experiment, BKK Linux lab only."""
import csv, getpass, json, re, shlex, time, uuid, shutil
from datetime import datetime, timezone, timedelta
from pathlib import Path
from statistics import mean, median
import run_t07_windows_control as b

RUN=uuid.uuid4().hex[:8]
OUT=Path('T08/T08_5_Linux_OOM')/RUN
OUT.mkdir(parents=True,exist_ok=False)
shutil.copy2(__file__,OUT/Path(__file__).name)
STREAM='6aee68091965bac1c24b8673'
INDEX='linux-server-index-set_*'
EVENTS='gl-events_*'
TITLE='T08 - Linux OOM Detection'
QUERY='message:"bkk-t08-oom-test" AND message:"Failed with result" AND message:"oom-kill"'

def save(name,x): (OUT/name).write_text(json.dumps(x,indent=2,ensure_ascii=True),encoding='utf-8')
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def now(): return datetime.now(timezone.utc)
def dt(s):
    d=datetime.fromisoformat(re.sub(r'(\.\d{6})\d+',r'\1',s).replace('Z','+00:00'))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
def search(index,q):
    x=b.osget('/'+index+'/_search',{'size':1000,'track_total_hits':True,'query':q}); h=x['hits']; t=h['total']
    require(x['_shards']['failed']==0 and not x.get('timed_out'),'Incomplete search')
    require((t['relation']=='eq' and t['value']==len(h['hits'])) if isinstance(t,dict) else t==len(h['hits']),'Truncated search')
    return h['hits']
def api(path):
    code='''import os,json,base64,urllib.request
key=base64.b64encode(('admin:'+os.environ['BKK_GRAYLOG_PASSWORD']).encode()).decode()
r=urllib.request.Request('http://127.0.0.1:9000/api'+PATH,headers={'Authorization':'Basic '+key,'Accept':'application/json'})
with urllib.request.urlopen(r,timeout=30) as f: print(json.dumps(json.load(f)))
'''.replace('PATH',repr(path))
    p=b.gray('python3 -u -c '+shlex.quote(code),b.BASE,api=True,timeout=60)
    require(p.returncode==0,p.stderr);return json.loads(p.stdout)
def linux_generate(cases,password):
    code=r'''
import json,subprocess,time,socket,re
from pathlib import Path
from datetime import datetime,timezone
assert socket.gethostname()=='linux-server'
assert subprocess.check_output(['stat','-fc','%T','/sys/fs/cgroup'],text=True).strip()=='cgroup2fs'
assert 'memory' in Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()
def health():
    mem={x.split(':')[0]:x.split(':')[1].strip() for x in Path('/proc/meminfo').read_text().splitlines() if ':' in x}
    assert int(mem['MemAvailable'].split()[0])>=524288,'Insufficient available RAM'
    assert subprocess.run(['systemctl','is-active','--quiet','rsyslog']).returncode==0
    return {k:mem[k] for k in ['MemTotal','MemAvailable','SwapTotal','SwapFree']}
before=health();rows=[]
for c in CASES:
    health()
    u=c['unit']+'.service'
    assert re.fullmatch(r'bkk-t08-oom-test-[a-f0-9]{8}-[abcd][1-3]\.service',u)
    assert c['requested_mib'] in (16,32,128,256)
    state=subprocess.run(['systemctl','show',u,'-p','LoadState','--value'],capture_output=True,text=True)
    assert state.stdout.strip()=='not-found',state.stdout
    # Finite workload, touches each allocated page, no host-wide stress.
    workload='import time\na=[]\nfor i in range(%d):\n b=bytearray(4*1024*1024)\n for j in range(0,len(b),4096): b[j]=1\n a.append(b)\n time.sleep(0.1)\ntime.sleep(0.5)'%(c['requested_mib']//4)
    t0=time.time(); p=None
    try:
        p=subprocess.run(['systemd-run','--unit='+u,'--property=User=linux-server','--property=MemoryAccounting=yes','--property=MemoryMax=64M','--property=MemorySwapMax=0','--property=RuntimeMaxSec=30s','--property=OOMPolicy=stop','--wait','/usr/bin/python3','-c',workload],capture_output=True,text=True,timeout=40)
        show=subprocess.run(['systemctl','show',u,'-p','Result','-p','ExecMainCode','-p','ExecMainStatus','-p','MemoryMax','-p','MemorySwapMax'],capture_output=True,text=True)
        time.sleep(0.7)
        j=subprocess.check_output(['journalctl','-u',u,'--no-pager','-o','json','--since','@'+str(int(t0)-1)],text=True)
        k=subprocess.check_output(['journalctl','-k','--no-pager','-o','json','--since','@'+str(int(t0)-1)],text=True)
        logs=[json.loads(x) for x in j.splitlines() if x.strip()]
        kernel=[json.loads(x) for x in k.splitlines() if x.strip()]
        kernel=[x for x in kernel if u in str(x.get('MESSAGE',''))]
        rows.append(dict(case=c['case'],unit=c['unit'],exit_code=p.returncode,stdout=p.stdout,stderr=p.stderr,properties=dict(x.split('=',1) for x in show.stdout.splitlines() if '=' in x),journal=logs,kernel=kernel,health_after=health()))
    finally:
        # Only the exact, newly created test unit may be stopped/reset.
        if p is None: subprocess.run(['systemctl','stop',u],capture_output=True,timeout=15)
        subprocess.run(['systemctl','reset-failed',u],capture_output=True,timeout=15)
    time.sleep(0.3)
print(json.dumps(dict(health_before=before,health_after=health(),cases=rows)))
'''.replace('CASES',repr(cases),1)
    cmd=('IFS= read -r PASS64 || exit 1; PASS=$(printf "%s" "$PASS64" | base64 -d); '
         '{ printf "%s\\n" "$PASS"; cat; } | sudo -k -S -p "" python3 -u -c '+shlex.quote(code))
    p=b.remote('l',cmd,b.enc(password)+'\n',timeout=240)
    b.record(p,OUT/'linux_generation.txt');require(p.returncode==0,'Linux generation failed');return json.loads(p.stdout)
def contains(text,unit): return bool(re.search(r'(?<![A-Za-z0-9])'+re.escape(unit)+r'(?![A-Za-z0-9])',str(text),re.I))
def own(h,c): return contains(h['_source'].get('message',''),c['unit'])
def marker(h,c): return bool(re.search(r'systemd\[1\]:\s+'+re.escape(c['unit'])+r"\.service: Failed with result 'oom-kill'",h['_source'].get('message','')))
def control(h,c): return bool(re.search(r'systemd\[1\]:\s+'+re.escape(c['unit'])+r'\.service: Deactivated successfully',h['_source'].get('message','')))
def kernel_marker(h,c): return own(h,c) and 'CONSTRAINT_MEMCG' in h['_source'].get('message','') and 'kernel:' in h['_source'].get('message','')
def source_ok(h):
    x=h['_source'];return x.get('source')=='linux-server' and STREAM in x.get('streams',[])
def event_case(h,cases,raw):
    x=h['_source'];text=json.dumps(x,ensure_ascii=True);context=str(x.get('origin_context') or '')
    candidates={c['case'] for c in cases if contains(text,c['unit'])}
    for r in raw:
        ids=[r.get('_id'),r['_source'].get('gl2_message_id')]
        if any(i and contains(context,str(i)) for i in ids):
            candidates.update(c['case'] for c in cases if own(r,c))
    return next(iter(candidates)) if len(candidates)==1 else None

def main():
    print('RUN:',RUN,'\nEVIDENCE:',OUT.resolve(),flush=True)
    b.SUDO_PASSWORD=getpass.getpass('Graylog Linux sudo password: ');b.API_PASSWORD=getpass.getpass('Graylog admin password: ');password=getpass.getpass('Linux source sudo password: ')
    health=b.osget('/_cluster/health');save('cluster_health.json',health);require(health['status']=='green','Cluster not green')
    listing=api('/events/definitions?page=1&per_page=100');save('event_definitions.json',listing)
    entries=listing if isinstance(listing,list) else listing.get('event_definitions',listing.get('definitions',listing.get('elements',[])))
    matches=[x for x in entries if x.get('title')==TITLE];require(len(matches)==1,'Expected one rule: '+TITLE)
    d=api('/events/definitions/'+matches[0]['id']);save('event_definition.json',d);cfg=d['config'];eid=d['id']
    require(d['state']=='ENABLED' and cfg['type']=='aggregation-v1' and cfg['streams']==[STREAM] and cfg['search_within_ms']==300000 and cfg['execute_every_ms']==60000 and not cfg.get('use_cron_scheduling') and not cfg.get('filters') and not d.get('notifications') and not cfg.get('group_by') and not cfg.get('series') and not (cfg.get('conditions') or {}).get('expression'),'Rule must be enabled Filter has results')
    require(re.sub(r'\s+',' ',cfg['query'].strip())==QUERY,'Query differs: '+cfg['query'])
    cases=[dict(case=label+str(i),unit='bkk-t08-oom-test-'+RUN+'-'+label.lower()+str(i),requested_mib=n,memory_max_mib=64,expected_event=n>64) for label,n in [('A',16),('B',32),('C',128),('D',256)] for i in range(1,4)]
    save('test_plan.json',cases)
    def logs():return search(INDEX,{'bool':{'should':[{'match_phrase':{'message':c['unit']}} for c in cases],'minimum_should_match':1}})
    since=now()-timedelta(seconds=10)
    def events():return search(EVENTS,{'bool':{'filter':[{'term':{'event_definition_id':eid}},{'range':{'timestamp_processing':{'gte':int(since.timestamp()*1000),'format':'epoch_millis'}}}]}})
    require(not logs(),'Run collision');save('event_query_preflight.json',events());print('PREFLIGHT: PASS',flush=True)
    src=linux_generate(cases,password);save('linux_source.json',src);require(len(src['cases'])==12,'Missing source cases');print('LINUX CASES:',len(src['cases']),flush=True)
    deadline=time.monotonic()+390;polls=[]
    while True:
        raw=logs();ev=events();save('latest_raw_logs.json',raw);save('latest_raw_events.json',ev)
        identified={event_case(h,cases,raw) for h in ev}-{None}
        polls.append(dict(checked_utc=now().isoformat(),related_logs=len(raw),events=len(ev),detected_cases=sorted(identified)));save('event_visibility_poll.json',polls)
        print('Related logs:',len(raw),'| Events:',len(ev),'| Detected cases:',len(identified),flush=True)
        left=deadline-time.monotonic()
        if left<=0:break
        time.sleep(min(10,left))
    unmatched=[h for h in ev if event_case(h,cases,raw) is None];save('unmatched_events.json',unmatched)
    rows=[]
    for c in cases:
        expect=c['expected_event'];rr=next(r for r in src['cases'] if r['case']==c['case']);j=rr['journal'];unit=c['unit']+'.service'
        sf=[x for x in j if str(x.get('MESSAGE','')).startswith(unit+": Failed with result 'oom-kill'")]
        sn=[x for x in j if str(x.get('MESSAGE','')).startswith(unit+': Deactivated successfully')]
        sk=[x for x in rr['kernel'] if 'CONSTRAINT_MEMCG' in str(x.get('MESSAGE',''))]
        f=[h for h in raw if marker(h,c)];n=[h for h in raw if control(h,c)];k=[h for h in raw if kernel_marker(h,c)]
        props=rr['properties'];result_ok=(props.get('Result')=='oom-kill' and props.get('ExecMainStatus')=='9' and props.get('MemoryMax')=='67108864' and props.get('MemorySwapMax')=='0') if expect else rr['exit_code']==0
        # A successful transient unit may already be unloaded; its journal and exit code establish success.
        inp=(rr['exit_code']==int(expect) and result_ok and len(sf)==len(f)==int(expect) and len(sn)==len(n)==int(not expect) and len(sk)==int(expect) and all(source_ok(h) for h in f+n))
        own_ev=[h['_source'] for h in ev if event_case(h,cases,raw)==c['case']];detected=bool(own_ev)
        wrong=any(x.get('event_definition_id')!=eid for x in own_ev)
        label='INVALID' if not inp or wrong else ('TP' if detected else 'FN') if expect else ('FP' if detected else 'TN')
        latency=None
        if inp and expect and detected:
            stamp=datetime.fromtimestamp(int(sf[0]['__REALTIME_TIMESTAMP'])/1e6,timezone.utc)
            latency=(min(dt(x['timestamp_processing']) for x in own_ev)-stamp).total_seconds()
            if latency<0:label='INVALID'
        r=dict(c,exit_code=rr['exit_code'],service_result=props.get('Result'),source_oom=len(sf),indexed_oom=len(f),source_control=len(sn),indexed_control=len(n),source_kernel_memcg=len(sk),indexed_kernel_memcg=len(k),kernel_index_match=len(k)==len(sk) and all(source_ok(h) for h in k),input_validity=inp,event_count=len(own_ev),detected=detected,classification=label,detection_latency_s=latency)
        rows.append(r);print(json.dumps(r),flush=True)
    matrix={k:sum(r['classification']==k for r in rows) for k in ('TP','TN','FP','FN','INVALID')};tp,tn,fp,fn=(matrix[k] for k in ('TP','TN','FP','FN'));valid=matrix['INVALID']==0 and not unmatched and any(r['detected'] for r in rows)
    ratio=lambda a,d:a/d if valid and d else None
    lat=[r['detection_latency_s'] for r in rows if r['classification']=='TP']
    result=dict(run_id=RUN,event_definition_id=eid,experiment_validity='PASS' if valid else 'REVIEW_REQUIRED',cases=len(rows),confusion_matrix=matrix,accuracy=ratio(tp+tn,tp+tn+fp+fn),precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1_score=ratio(2*tp,2*tp+fp+fn),event_count=sum(r['event_count'] for r in rows),source_oom=sum(r['source_oom'] for r in rows),indexed_oom=sum(r['indexed_oom'] for r in rows),source_kernel_memcg=sum(r['source_kernel_memcg'] for r in rows),indexed_kernel_memcg=sum(r['indexed_kernel_memcg'] for r in rows),kernel_index_validation=all(r['kernel_index_match'] for r in rows),latency_mean_s=mean(lat) if valid and lat else None,latency_median_s=median(lat) if valid and lat else None,latency_min_s=min(lat) if valid and lat else None,latency_max_s=max(lat) if valid and lat else None,unmatched_events=len(unmatched),notification_delivery_tested=False,latency_reference='source systemd journal Failed with result oom-kill realtime timestamp to first event timestamp_processing',scope='bounded memory cgroup only; not host OOM',health_before=src['health_before'],health_after=src['health_after'])
    with (OUT/'T08_5_Case_Results.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    save('T08_5_Case_Results.json',rows);save('T08_5_Summary.json',result);print('\n===== T08.5 FINAL RESULT =====\n'+json.dumps(result,indent=2));print('EVIDENCE:',OUT.resolve())
if __name__=='__main__':
    try:main()
    except Exception as exc:save('run_error.json',{'error':str(exc),'at_utc':now().isoformat()});raise
