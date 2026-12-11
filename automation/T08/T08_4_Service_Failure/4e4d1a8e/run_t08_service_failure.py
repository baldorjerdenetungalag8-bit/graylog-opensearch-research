"""T08.4: controlled transient service tests in the BKK lab only."""
import csv, getpass, json, re, shlex, time, uuid, shutil
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from statistics import mean, median
import run_t07_windows_control as b

RUN=uuid.uuid4().hex[:8]
OUT=Path('T08/T08_4_Service_Failure')/RUN
OUT.mkdir(parents=True,exist_ok=False)
shutil.copy2(__file__, OUT/Path(__file__).name)
EVENTS='gl-events_*'
SPECS={
 'L': ('T08 - Linux Service Failure Detection','6aee68091965bac1c24b8673','linux-server-index-set_*','linux-server','message:"bkk-t08-svc" AND message:"Failed with result"'),
 'W': ('Windows Service Failure','6aee696d1965bac1c24b8cb6','windows-server-index-set_*','windows-server','Channel:System AND EventID:7000 AND message:"bkk-t08-svc"')}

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
def ps(code,name):
    cmd=b.ps("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;\n"+code)
    require(len(cmd)<7500,'Windows encoded command too long')
    p=b.remote('w',cmd,timeout=120);b.record(p,OUT/name,check=False);require(p.returncode==0,'Windows command failed: '+name);return p.stdout

def linux_root(code):
    cmd=('IFS= read -r PASS64 || exit 1; PASS=$(printf "%s" "$PASS64" | base64 -d); '
         '{ printf "%s\\n" "$PASS"; cat; } | sudo -k -S -p "" python3 -u -c '+shlex.quote(code))
    p=b.remote('l',cmd,b.enc(LINUX_PASSWORD)+'\n',timeout=120)
    b.record(p,OUT/'linux_generation.txt');return json.loads(p.stdout)

def linux_generate(cases):
    code=r'''
import json,subprocess,time,socket,re
from datetime import datetime,timezone
assert socket.gethostname()=='linux-server'
assert subprocess.run(['systemctl','is-active','--quiet','rsyslog']).returncode==0
rows=[]
for c in CASES:
    u=c['unit']+'.service'
    assert re.fullmatch(r'bkk-t08-svc-[a-f0-9]{8}-l[ab][1-3]\.service',u)
    before=subprocess.run(['systemctl','show',u,'-p','LoadState','--value'],capture_output=True,text=True)
    assert before.stdout.strip()=='not-found',before.stdout
    failed=c['expected_event']; binary='/bin/false' if failed else '/bin/true'
    try:
        p=subprocess.run(['systemd-run','--unit='+u,'--wait',binary],capture_output=True,text=True,timeout=30)
        assert p.returncode==(1 if failed else 0),p.stderr
        time.sleep(1)
        j=subprocess.check_output(['journalctl','-u',u,'--no-pager','-o','json'],text=True)
        logs=[json.loads(x) for x in j.splitlines() if x.strip()]
        rows.append(dict(case=c['case'],unit=c['unit'],exit_code=p.returncode,stdout=p.stdout,stderr=p.stderr,journal=logs))
    finally:
        if failed: subprocess.run(['systemctl','reset-failed',u],check=True,capture_output=True)
print(json.dumps(rows))
'''.replace('CASES',repr(cases),1)
    return linux_root(code)

def windows_generate(cases):
    assignments=';'.join("'%s'=%s"%(c['unit'], '$true' if c['expected_event'] else '$false') for c in cases)
    code=r'''
if($env:COMPUTERNAME -ne 'WINDOWS-SERVER'){throw 'Wrong host'}
if((Get-Service nxlog).Status -ne 'Running'){throw 'NXLog not running'}
$plan=[ordered]@{PLAN}
$rows=@(foreach($u in $plan.Keys){
 if($u -notmatch '^bkk-t08-svc-[a-f0-9]{8}-w[ab][1-3]$'){throw 'Invalid test service'}
 $path="C:\BKK_Experiments\$u.exe"
 if((Test-Path -LiteralPath $path) -or (Get-Service -Name $u -ErrorAction SilentlyContinue)){throw 'Test collision'}
 $create=@(sc.exe create $u binPath= $path start= demand); if($LASTEXITCODE -ne 0){throw ($create -join ' ')}
 try {
  $rc=$null; $out=@(); if($plan[$u]){$out=@(sc.exe start $u);$rc=$LASTEXITCODE;if($rc -ne 2){throw "Unexpected start code $rc"}}
  [pscustomobject]@{unit=$u;expected_event=$plan[$u];start_exit=$rc;create_output=$create;start_output=$out}
 } finally { $del=@(sc.exe delete $u); if($LASTEXITCODE -ne 0){throw ($del -join ' ')} }
})
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
'''.replace('PLAN',assignments)
    return json.loads(ps(code,'windows_generation.txt').strip())

def windows_source():
    code=r'''
$rows=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';Id=7000,7045;StartTime=(Get-Date).AddMinutes(-20)} -ErrorAction SilentlyContinue | ForEach-Object {
 $e=$_; $x=[xml]$e.ToXml(); $m=[regex]::Match($e.Message,'(?i)bkk-t08-svc-RUN-w[ab][1-3]');
 if($m.Success){[pscustomobject]@{unit=$m.Value.ToLowerInvariant();event_id=$e.Id;record_id=$e.RecordId;created_utc=$e.TimeCreated.ToUniversalTime().ToString('o');message=$e.Message;xml=$e.ToXml()}}
})
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
'''.replace('RUN',RUN)
    return json.loads(ps(code,'windows_source.txt').strip())

def contains(text,unit): return bool(re.search(r'(?<![A-Za-z0-9])'+re.escape(unit)+r'(?![A-Za-z0-9])',text,re.I))
def own(h,c): return contains(h['_source'].get('message',''),c['unit'])
def marker(h,c):
    x=h['_source'];m=x.get('message','')
    if c['os']=='L':return bool(re.search(r'systemd\[1\]:\s+'+re.escape(c['unit'])+r'\.service: Failed with result',m))
    return x.get('EventID')==7000 and x.get('Channel')=='System'
def control(h,c):
    x=h['_source'];m=x.get('message','')
    if c['os']=='L':return bool(re.search(r'systemd\[1\]:\s+'+re.escape(c['unit'])+r'\.service: Deactivated successfully',m))
    return x.get('EventID')==7045 and x.get('Channel')=='System'
def source_ok(h,c):
    s=SPECS[c['os']];x=h['_source'];return x.get('source')==s[3] and s[1] in x.get('streams',[])
def event_case(h,cases,raw):
    x=h['_source'];text=json.dumps(x,ensure_ascii=True);context=x.get('origin_context') or ''
    candidates={c['case'] for c in cases if contains(text,c['unit'])}
    for r in raw:
        ids=[r.get('_id'),r['_source'].get('gl2_message_id')]
        if any(i and re.search(r'(?<![A-Za-z0-9])'+re.escape(str(i))+r'(?![A-Za-z0-9])',context) for i in ids):
            candidates.update(c['case'] for c in cases if own(r,c))
    return next(iter(candidates)) if len(candidates)==1 else None

def main():
    global LINUX_PASSWORD
    print('RUN:',RUN,'\nEVIDENCE:',OUT.resolve(),flush=True)
    b.SUDO_PASSWORD=getpass.getpass('Graylog Linux sudo password: ');b.API_PASSWORD=getpass.getpass('Graylog admin password: ');LINUX_PASSWORD=getpass.getpass('Linux source sudo password: ')
    health=b.osget('/_cluster/health');save('cluster_health.json',health);require(health['status']=='green','Cluster not green')
    listing=api('/events/definitions?page=1&per_page=100');save('event_definitions.json',listing)
    entries=listing if isinstance(listing,list) else listing.get('event_definitions',listing.get('definitions',listing.get('elements',[])))
    defs={}
    for k,(title,stream,index,host,q) in SPECS.items():
        matches=[x for x in entries if x.get('title')==title];require(len(matches)==1,'Expected one rule: '+title)
        d=api('/events/definitions/'+matches[0]['id']);save('definition_'+k+'.json',d);c=d['config']
        require(d['state']=='ENABLED' and c['type']=='aggregation-v1' and c['streams']==[stream] and c['search_within_ms']==300000 and c['execute_every_ms']==60000 and not c.get('use_cron_scheduling') and not c.get('filters') and not d.get('notifications') and not c.get('group_by') and not c.get('series') and not (c.get('conditions') or {}).get('expression'),'Rule must be enabled Filter has results: '+title)
        require(re.sub(r'\s+',' ',c['query'].strip())==q,'Query differs: '+title+' actual='+c['query']);defs[k]=d['id']
    cases=[dict(case=k+label+str(i),os=k,unit='bkk-t08-svc-'+RUN+'-'+k.lower()+label.lower()+str(i),expected_event=label=='B') for k in ('L','W') for label in ('A','B') for i in range(1,4)]
    save('test_plan.json',cases)
    def logs():
        return [h for k,s in SPECS.items() for h in search(s[2],{'bool':{'should':[{'match_phrase':{'message':c['unit']}} for c in cases if c['os']==k],'minimum_should_match':1}})]
    since=now()-timedelta(seconds=10)
    def events():return search(EVENTS,{'bool':{'filter':[{'terms':{'event_definition_id':list(defs.values())}},{'range':{'timestamp_processing':{'gte':int(since.timestamp()*1000),'format':'epoch_millis'}}}]}})
    require(not logs(),'Run collision');save('event_query_preflight.json',events());print('PREFLIGHT: PASS',flush=True)
    L=linux_generate([c for c in cases if c['os']=='L']);save('linux_source.json',L);print('LINUX CASES:',len(L),flush=True)
    W=windows_generate([c for c in cases if c['os']=='W']);save('windows_operations.json',W);print('WINDOWS CASES:',len(W),flush=True)
    deadline=time.monotonic()+390;polls=[]
    while True:
        raw=logs();ev=events();save('latest_raw_logs.json',raw);save('latest_raw_events.json',ev)
        identified={event_case(h,cases,raw) for h in ev}-{None}
        p=dict(checked_utc=now().isoformat(),related_logs=len(raw),events=len(ev),detected_cases=sorted(identified));polls.append(p);save('event_visibility_poll.json',polls)
        print('Related logs:',len(raw),'| Events:',len(ev),'| Detected cases:',len(identified),flush=True)
        left=deadline-time.monotonic()
        if left<=0:break
        time.sleep(min(10,left))
    ws=windows_source();save('windows_source.json',ws);rows=[]
    unmatched=[h for h in ev if event_case(h,cases,raw) is None];save('unmatched_events.json',unmatched)
    for c in cases:
        k=c['os'];expect=c['expected_event'];hits=[h for h in raw if own(h,c) and h['_index'].startswith(SPECS[k][2].rstrip('*'))];f=[h for h in hits if marker(h,c)];n=[h for h in hits if control(h,c)];srcf=[];srcn=[];stamp=None;ids_match=None
        if k=='L':
            rr=next(r for r in L if r['case']==c['case']);j=rr['journal'];srcf=[x for x in j if str(x.get('MESSAGE','')).startswith(c['unit']+'.service: Failed with result')];srcn=[x for x in j if str(x.get('MESSAGE','')).startswith(c['unit']+'.service: Deactivated successfully')]
            inp=len(srcf)==len(f)==int(expect) and (expect or len(srcn)==len(n)==1) and rr['exit_code']==int(expect) and all(source_ok(h,c) for h in f+n)
            if srcf:stamp=datetime.fromtimestamp(int(srcf[0]['__REALTIME_TIMESTAMP'])/1e6,timezone.utc)
        else:
            ss=[r for r in ws if r['unit']==c['unit']];srcf=[r for r in ss if r['event_id']==7000];srcn=[r for r in ss if r['event_id']==7045]
            ids_match=Counter(int(x['record_id']) for x in srcf+srcn)==Counter(int(h['_source']['RecordNumber']) for h in f+n)
            inp=len(srcf)==len(f)==int(expect) and len(srcn)==len(n)==1 and ids_match and all(source_ok(h,c) for h in f+n)
            if srcf:stamp=dt(srcf[0]['created_utc'])
        own_ev=[h['_source'] for h in ev if event_case(h,cases,raw)==c['case']];wrong=any(x.get('event_definition_id')!=defs[k] for x in own_ev)
        detected=bool(own_ev);label='INVALID' if not inp or wrong else ('TP' if detected else 'FN') if expect else ('FP' if detected else 'TN')
        latency=(min(dt(x['timestamp_processing']) for x in own_ev)-stamp).total_seconds() if inp and expect and detected and stamp else None
        if latency is not None and latency<0:label='INVALID'
        r=dict(c,source_failure=len(srcf),indexed_failure=len(f),source_control=len(srcn),indexed_control=len(n),record_id_match=ids_match,input_validity=inp,wrong_definition=wrong,event_count=len(own_ev),detected=detected,classification=label,detection_latency_s=latency);rows.append(r);print(json.dumps(r),flush=True)
    def summary(rs):
        m={k:sum(r['classification']==k for r in rs) for k in ('TP','TN','FP','FN','INVALID')};tp,tn,fp,fn=(m[k] for k in ('TP','TN','FP','FN'));valid=m['INVALID']==0 and not unmatched and any(r['classification']=='TP' for r in rs);ratio=lambda a,d:a/d if valid and d else None;lat=[r['detection_latency_s'] for r in rs if r['classification']=='TP']
        return dict(experiment_validity='PASS' if valid else 'REVIEW_REQUIRED',cases=len(rs),confusion_matrix=m,accuracy=ratio(tp+tn,tp+tn+fp+fn),precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1_score=ratio(2*tp,2*tp+fp+fn),event_count=sum(r['event_count'] for r in rs),latency_mean_s=mean(lat) if valid and lat else None,latency_median_s=median(lat) if valid and lat else None,latency_min_s=min(lat) if valid and lat else None,latency_max_s=max(lat) if valid and lat else None)
    result=dict(run_id=RUN,**summary(rows),linux=summary([r for r in rows if r['os']=='L']),windows=summary([r for r in rows if r['os']=='W']),unmatched_events=len(unmatched),notification_delivery_tested=False,latency_reference='source journal realtime timestamp or Windows System TimeCreated to first Graylog event timestamp_processing',windows_negative='service registered but not started')
    with (OUT/'T08_4_Case_Results.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    save('T08_4_Case_Results.json',rows);save('T08_4_Summary.json',result);print('\n===== T08.4 FINAL RESULT =====\n'+json.dumps(result,indent=2));print('EVIDENCE:',OUT.resolve())

if __name__=='__main__':
    try:main()
    except Exception as exc:save('run_error.json',{'error':str(exc),'at_utc':now().isoformat()});raise
