"""T08.3: controlled local Windows audit-event detection test in the BKK lab."""
import csv, getpass, json, re, shlex, time, uuid, shutil
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from statistics import mean, median
import run_t07_windows_control as b

RUN = uuid.uuid4().hex[:8]
PREFIX = 't08winbkk' + RUN
PILOT = 't08winp' + RUN
TITLE = 'T08 - Windows Failed Logon Detection Test'
STREAM = '6aee696d1965bac1c24b8cb6'
INDEX = 'windows-server-index-set_*'
EVENTS = 'gl-events_*'
OUT = Path('T08/T08_3_Windows_Logon') / RUN
OUT.mkdir(parents=True, exist_ok=False)
shutil.copy2(__file__, OUT / Path(__file__).name)

def save(name, data):
    (OUT/name).write_text(json.dumps(data, indent=2, ensure_ascii=True), encoding='utf-8')
def require(ok, msg):
    if not ok: raise RuntimeError(msg)
def now(): return datetime.now(timezone.utc)
def dt(s):
    d = datetime.fromisoformat(re.sub(r'(\.\d{6})\d+',r'\1',s).replace('Z','+00:00'))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
def search(index, query):
    x=b.osget('/'+index+'/_search',{'size':1000,'track_total_hits':True,'query':query})
    h=x['hits']; t=h['total']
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
    require(p.returncode==0,p.stderr)
    return json.loads(p.stdout)
def ps(code, name):
    cmd=b.ps("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;\n"+code)
    require(len(cmd)<7500,'Windows encoded command too long')
    p=b.remote('w',cmd,timeout=90)
    b.record(p,OUT/name,check=False)
    require(p.returncode==0,'Windows command failed: '+name)
    return p.stdout

def source(prefix, name):
    code=r'''
$rows=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddMinutes(-15)} -ErrorAction SilentlyContinue | ForEach-Object {
 $e=$_; $x=[xml]$e.ToXml(); $f=@{}; foreach($n in $x.Event.EventData.Data){$f[[string]$n.Name]=[string]$n.'#text'}
 if($f.TargetUserName -like 'PREFIX*') { [pscustomobject]@{username=$f.TargetUserName;record_id=$e.RecordId;created_utc=$e.TimeCreated.ToUniversalTime().ToString('o');status=$f.Status;substatus=$f.SubStatus;logon_type=$f.LogonType;ip=$f.IpAddress;xml=$e.ToXml()} }
})
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
'''.replace('PREFIX',prefix)
    raw=ps(code,name+'.txt'); rows=json.loads(raw.strip()); require(isinstance(rows,list),'Source records not array')
    save(name+'.json',rows); return rows

def logs_for(users):
    return search(INDEX,{'bool':{'filter':[{'terms':{'TargetUserName':users}},{'term':{'EventID':4625}},{'term':{'Channel':'Security'}}]}})

def field_ok(h):
    x=h['_source']; return x.get('source')=='windows-server' and STREAM in x.get('streams',[]) and x.get('EventID')==4625 and x.get('Channel')=='Security'
def record_num(h):
    return int(h['_source']['RecordNumber'])

def generate(plan, name):
    # Only locally nonexistent, unique test accounts; one fixed dummy secret, no real credentials.
    assignments=';'.join("'%s'=%d"%(u,n) for u,n in plan)
    code=r'''
if($env:COMPUTERNAME -ne 'WINDOWS-SERVER'){throw 'Wrong Windows host'}
if((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4){throw 'Domain controller not permitted'}
if((Get-Service nxlog).Status -ne 'Running'){throw 'NXLog not running'}
$plan=[ordered]@{PLAN}
$existing=@(Get-LocalUser | Select-Object -ExpandProperty Name)
foreach($u in $plan.Keys){if($u -notmatch '^t08win[a-z0-9]{1,14}$' -or $u.Length -gt 20 -or $existing -contains $u){throw 'Unsafe test username'}}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class BkkAuditTest {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool LogonUserW(string user,string domain,string password,int type,int provider,out IntPtr token);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr token);
 public static int Attempt(string user) {
 IntPtr token; bool ok=LogonUserW(user,".","BKK-dummy-not-a-real-password!",2,0,out token);
 int err=Marshal.GetLastWin32Error(); if(ok){CloseHandle(token);throw new Exception("Unexpected successful logon");} return err;
 }
}
'@
$rows=@(foreach($u in $plan.Keys){for($i=1;$i -le $plan[$u];$i++){
 $t=[DateTime]::UtcNow.ToString('o'); $rc=[BkkAuditTest]::Attempt($u)
 [pscustomobject]@{username=$u;sequence=$i;attempt_utc=$t;win32_error=$rc}
 if($rc -ne 1326){throw "Unexpected local logon status $rc"}; Start-Sleep -Milliseconds 250
}})
ConvertTo-Json -InputObject $rows -Compress
'''.replace('PLAN',assignments)
    # Explicit entry point avoids Unicode name mangling ambiguity.
    code=code.replace('CharSet=CharSet.Unicode,SetLastError=true','CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true')
    rows=json.loads(ps(code,name+'.txt').strip()); save(name+'.json',rows)
    require(len(rows)==sum(n for _,n in plan) and all(r['win32_error']==1326 for r in rows),'Unexpected attempt count/status')
    return rows

def event_user(h, users):
    text=json.dumps(h['_source'])
    matches=[u for u in users if re.search(r'(?<![A-Za-z0-9])'+re.escape(u)+r'(?![A-Za-z0-9])',text)]
    return matches[0] if len(matches)==1 else None

def main():
    print('RUN:',RUN,'\nEVIDENCE:',OUT.resolve(),flush=True)
    b.SUDO_PASSWORD=getpass.getpass('Graylog Linux sudo password: ')
    b.API_PASSWORD=getpass.getpass('Graylog admin password: ')
    health=b.osget('/_cluster/health');save('cluster_health.json',health);require(health['status']=='green','Cluster not green')
    listing=api('/events/definitions?page=1&per_page=100');save('event_definitions.json',listing)
    # Known API response wrapper, also handle alternative list key.
    entries=listing if isinstance(listing,list) else listing.get('event_definitions',listing.get('definitions',listing.get('elements',[])))
    matches=[x for x in entries if x.get('title')==TITLE]
    if len(matches)!=1:
        eid=input('Event definition ID from Graylog URL: ').strip()
        require(re.fullmatch(r'[0-9a-fA-F]{24}',eid) is not None,'Invalid definition ID')
    else: eid=matches[0]['id']
    d=api('/events/definitions/'+eid);save('event_definition.json',d);c=d['config'];e=c['conditions']['expression']
    require(d['title']==TITLE and d['state']=='ENABLED' and c['type']=='aggregation-v1' and c['group_by']==['TargetUserName'] and c['streams']==[STREAM] and c['search_within_ms']==300000 and c['execute_every_ms']==60000 and not c.get('use_cron_scheduling') and not c.get('filters') and not d.get('notifications') and e['expr']=='>' and e['right']['value']==2 and any(s['type']=='count' and s['id']==e['left']['ref'] for s in c['series']), 'Definition differs from test plan')
    require(re.sub(r'\s+',' ',c['query'].strip())=='EventID:4625 AND Channel:Security AND TargetUserName:t08winbkk*','Unexpected query')
    save('event_index_mapping.json',b.osget('/'+EVENTS+'/_mapping'))
    def event_hits(since):
        return search(EVENTS,{'bool':{'filter':[{'term':{'event_definition_id':eid}},{'range':{'timestamp_processing':{'gte':int(since.timestamp()*1000),'format':'epoch_millis'}}}]}})
    save('event_query_preflight.json',event_hits(now()-timedelta(minutes=1)))
    ps("auditpol /get /subcategory:'Logon'; Get-Service nxlog | Format-List Status,Name",'windows_preflight.txt')
    print('PREFLIGHT: PASS',flush=True)
    # One separate pilot validates this generation method and RecordNumber before the 27 main attempts.
    require(not logs_for([PILOT]),'Pilot ID collision')
    generate([(PILOT,1)],'pilot_attempt')
    deadline=time.monotonic()+60
    while True:
        s=source(PILOT,'pilot_source'); h=logs_for([PILOT]);save('pilot_indexed.json',h)
        if len(s)>=1 and len(h)>=1: break
        if time.monotonic()>=deadline: break
        time.sleep(3)
    require(len(s)==len(h)==1 and field_ok(h[0]) and record_num(h[0])==int(s[0]['record_id']),'Pilot failed: source/index RecordNumber or field mismatch; main not started')
    print('PILOT: PASS (one real 4625; source RecordId matched)',flush=True)
    cases=[dict(case=f'{label}{i}',username=PREFIX+label.lower()+str(i),expected_failed=n,expected_event=n>=3) for label,n in [('A',0),('B',2),('C',3),('D',4)] for i in range(1,4)]
    save('test_plan.json',cases);users=[c['username'] for c in cases]
    require(not logs_for(users) and not source(PREFIX,'source_before'),'Run ID collision')
    attempts=generate([(c['username'],c['expected_failed']) for c in cases],'main_attempts')
    require(len(attempts)==27,'Unexpected main attempt count')
    since=min(dt(a['attempt_utc']) for a in attempts)-timedelta(seconds=10)
    deadline=time.monotonic()+390; polls=[]
    while True:
        logs=logs_for(users); events=event_hits(since)
        save('latest_raw_logs.json',logs);save('latest_raw_events.json',events)
        observed={event_user(h,users) for h in events}-{None}
        polls.append(dict(checked_utc=now().isoformat(),indexed=len(logs),events=len(events),detected_users=sorted(observed)));save('event_visibility_poll.json',polls)
        print(f'Indexed: {len(logs)}/27 | Events: {len(events)} | Detected cases: {len(observed)}',flush=True)
        left=deadline-time.monotonic()
        if left<=0:break
        time.sleep(min(10,left))
    src=source(PREFIX,'main_source_records');rows=[]
    unmatched=[h for h in events if event_user(h,users) is None];save('unmatched_events.json',unmatched)
    for c in cases:
        u=c['username']; n=c['expected_failed']; own=[x for x in src if x['username']==u]; indexed=[h for h in logs if h['_source'].get('TargetUserName')==u]
        own_ids=[int(x['record_id']) for x in own];idx_ids=[record_num(h) for h in indexed]
        inp=len(own)==len(indexed)==n and len(set(own_ids))==n and Counter(own_ids)==Counter(idx_ids) and all(field_ok(h) for h in indexed)
        ev=[h['_source'] for h in events if event_user(h,users)==u]; detected=bool(ev);expected=c['expected_event']
        label='INVALID' if not inp else ('TP' if detected else 'FN') if expected else ('FP' if detected else 'TN')
        latency=None
        if inp and expected and detected:
            third=sorted(own,key=lambda x:(dt(x['created_utc']),int(x['record_id'])))[2]
            latency=(min(dt(x['timestamp_processing']) for x in ev)-dt(third['created_utc'])).total_seconds()
            if latency<0:label='INVALID'
        r=dict(c,source_records=len(own),indexed=len(indexed),record_id_match=inp,source_record_ids=own_ids,indexed_record_ids=idx_ids,event_count=len(ev),detected=detected,classification=label,detection_latency_s=latency)
        rows.append(r);print(json.dumps(r),flush=True)
    m={k:sum(r['classification']==k for r in rows) for k in ['TP','TN','FP','FN','INVALID']};tp,tn,fp,fn=(m[k] for k in ['TP','TN','FP','FN'])
    valid=m['INVALID']==0 and len(src)==len(logs)==27 and not unmatched and any(r['detected'] for r in rows)
    ratio=lambda a,d:a/d if valid and d else None
    lat=[r['detection_latency_s'] for r in rows if r['classification']=='TP']
    summary=dict(run_id=RUN,event_definition_id=eid,experiment_validity='PASS' if valid else 'REVIEW_REQUIRED',pilot_records=1,main_attempts=len(attempts),source_records=len(src),indexed=len(logs),cases=len(rows),confusion_matrix=m,accuracy=ratio(tp+tn,tp+tn+fp+fn),precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1_score=ratio(2*tp,2*tp+fp+fn),latency_mean_s=mean(lat) if valid and lat else None,latency_median_s=median(lat) if valid and lat else None,latency_min_s=min(lat) if valid and lat else None,latency_max_s=max(lat) if valid and lat else None,notification_delivery_tested=False,negative_control='A: zero authentication attempts; B: below threshold',latency_reference='third source Security record TimeCreated UTC to first event timestamp_processing')
    with (OUT/'T08_3_Case_Results.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    save('T08_3_Case_Results.json',rows);save('T08_3_Summary.json',summary)
    print('\n===== T08.3 FINAL RESULT =====\n'+json.dumps(summary,indent=2));print('EVIDENCE:',OUT.resolve())

if __name__=='__main__':
    try:main()
    except Exception as exc:
        save('run_error.json',{'error':str(exc),'at_utc':now().isoformat()});raise
