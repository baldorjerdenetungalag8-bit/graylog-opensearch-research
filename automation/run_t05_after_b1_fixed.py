"""T05 Windows mapping: continue B2, A2, A3, B3 (A1 and B1 already complete) using existing runner.
Run from BKK_Automation on management PC. No index deletion.
"""
import base64
import getpass
import json
import pathlib
import re
import runpy
import shlex
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent
RUNNER = ROOT / 'run_split_comparison.py'
OUT = ROOT / 'results' / 'T05_control_after_B1'
PLAN = [('B2','t05-win-opt',3),
        ('A2','t05-win-base',2), ('A3','t05-win-base',3),
        ('B3','t05-win-opt',4)]
SSH = ['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10',
       '-J','root@10.3.130.196','graylog-server@10.20.20.10']
LINUX_INDEX = 'linux-server-index-set_0'
NORMAL = 'windows-server-index-set'


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def ssh(command, payload='', timeout=120):
    p = subprocess.run(SSH+[command], input=payload.encode('utf-8'),
                       capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(p.stderr.decode('utf-8','replace').strip() or
                           p.stdout.decode('utf-8','replace').strip())
    return p.stdout.decode('utf-8','replace')


# HTTP credentials travel inside SSH on stdin, not in command arguments.
REMOTE_API = '''import sys,json,base64,urllib.request
p=json.load(sys.stdin)
a=base64.b64encode(('admin:'+p['password']).encode()).decode()
h={'Authorization':'Basic '+a,'Accept':'application/json','Content-Type':'application/json','X-Requested-By':'BKK-T05'}
b=None if p['body'] is None else json.dumps(p['body']).encode()
r=urllib.request.Request('http://127.0.0.1:9000/api'+p['path'],data=b,headers=h,method=p['method'])
with urllib.request.urlopen(r,timeout=90) as f:
    print(f.read().decode() or '{}')
'''


def api(path, method='GET', body=None):
    payload = json.dumps(dict(password=API_PASSWORD,path=path,method=method,body=body))
    return json.loads(ssh('python3 -c '+shlex.quote(REMOTE_API),payload))


def osget(path, body=None):
    cmd = ['docker','exec','graylog-opensearch-1','curl','-fsS',
           'http://localhost:9200'+path]
    if body is not None:
        cmd += ['-H','Content-Type: application/json','-X','POST','-d',json.dumps(body)]
    command = 'sudo -k -S -p "" '+shlex.join(cmd)
    return json.loads(ssh(command,SUDO_PASSWORD+'\n'))


def save(name, data):
    (OUT/name).write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf-8')


def current(prefix):
    d = api('/system/deflector/'+SETS[prefix]['id'])
    i = d.get('current_target')
    require(d.get('is_up') and isinstance(i,str) and
            re.fullmatch(re.escape(prefix)+r'_\d+',i),'Unexpected deflector: '+str(d))
    return i


def stats(index):
    d=osget('/'+index+'/_stats')
    require(d['_shards']['failed']==0,'Failed stats shards')
    return d


def primary(d,index):
    return d['indices'][index]['primaries']


def mapping(index):
    return osget('/'+index+'/_mapping')


def type_of(d,index):
    return d[index]['mappings'].get('properties',{}).get('win_event_id',{}).get('type')


def route(prefix):
    target=SETS[prefix]['id']
    api('/streams/'+STREAM_ID,'PUT',{'index_set_id':target,'remove_matches_from_default_stream':True})
    state=api('/streams/'+STREAM_ID)
    require(state['index_set_id']==target and state['remove_matches_from_default_stream'] is True,
            'Stream routing verification failed')
    print('Route ->',prefix,flush=True)
    return state


def quiet():
    # Three consecutive clean samples. No manual refresh/force merge.
    deadline=time.monotonic()+180
    stable=0
    while time.monotonic()<deadline:
        health=osget('/_cluster/health')
        m=osget('/_stats/merge')['_all']['total']['merges']['current']
        good=(health['status']=='green' and health['relocating_shards']==0 and
              health['initializing_shards']==0 and health['number_of_pending_tasks']==0 and m==0)
        stable=stable+1 if good else 0
        if stable>=3: return
        time.sleep(5)
    raise RuntimeError('Cluster did not settle')


def fresh(prefix, number):
    wanted=f'{prefix}_{number}'
    old=current(prefix)
    if old!=wanted:
        require(old==f'{prefix}_{number-1}',f'Unexpected active index: {old}; expected {wanted} or predecessor')
        require(prefix in ('t05-win-base','t05-win-opt'),'Refusing non-test rotation')
        api('/system/deflector/'+SETS[prefix]['id']+'/cycle','POST')
        for _ in range(60):
            if current(prefix)==wanted: break
            time.sleep(2)
    require(current(prefix)==wanted,'Rotation did not reach '+wanted)
    quiet()
    d=stats(wanted); p=primary(d,wanted)
    require(p['docs']['count']==0 and p['docs']['deleted']==0,'Index is not empty: '+wanted)
    s=osget('/'+wanted+'/_settings')[wanted]['settings']['index']
    require(str(s['number_of_shards'])=='1' and str(s['number_of_replicas'])=='0','Shard setting mismatch')
    m=mapping(wanted); t=type_of(m,wanted)
    require(t=='keyword' if prefix.endswith('opt') else t in (None,'long'),'Unexpected mapping before: '+str(t))
    return wanted,d,m,s


def read_measurement(path, index, phase):
    # measure_logs_v2.py stores its printed row under details["summary"].
    raw = json.loads(path.read_text(encoding='utf-8-sig'))
    require(isinstance(raw, dict), 'Invalid measurement JSON: '+str(path))
    row = raw.get('summary', raw)
    require(isinstance(row, dict), 'Invalid measurement summary: '+str(path))
    wanted = dict(status='PASS', index=index, expected=60000, indexed=60000,
                  retrieved=60000, unique=60000, missing=0, duplicates=0,
                  unexpected=0, invalid=0)
    errors = {k: {'expected': v, 'actual': row.get(k)}
              for k,v in wanted.items() if row.get(k) != v}
    require(not errors, 'Measurement failed '+phase+': '+json.dumps(errors))
    rid = row.get('run_id')
    require(isinstance(rid, str) and re.fullmatch(re.escape(phase)+r'W1000[A-Fa-f0-9]{8}W',rid)
            and path.name == rid+'_measurement_v2.json', 'Wrong run ID: '+str(rid))
    for key in ('missing_sequences','unexpected_sequences','duplicate_sequences'):
        require(not raw.get(key), 'Nonempty '+key+' in '+str(path))
    return row


def runner(phase,index):
    # Reuse the exact existing code and its IDLE + W1000 protocol.
    oldargv=sys.argv[:]; original=getpass.getpass
    def supplied(prompt='Password: ',*args,**kwargs):
        if 'sudo' in prompt.lower(): return SUDO_PASSWORD
        if 'admin' in prompt.lower(): return API_PASSWORD
        raise RuntimeError('Unexpected runner password prompt')
    try:
        getpass.getpass=supplied
        sys.argv=[str(RUNNER),'--index',LINUX_INDEX,'--windows-index',index,
                  '--phase',phase,'--repeat','1','--scenarios','W1000']
        runpy.run_path(str(RUNNER),run_name='__main__')
    finally:
        getpass.getpass=original; sys.argv=oldargv
    files=list((ROOT/'results'/phase).glob('*W1000*W_measurement_v2.json'))
    require(len(files)==1,'Expected one W1000 measurement JSON; found '+str(len(files)))
    return read_measurement(files[0], index, phase)


def distribution(index, rid):
    q={'match_phrase':{'message':rid}}
    d=osget('/graylog_*,windows-server-index-set_*,t05-win-*,linux-server-index-set_*/_search',
            {'size':0,'track_total_hits':True,'query':q,'aggs':{'indices':{'terms':{'field':'_index','size':100}}}})
    b=d['aggregations']['indices']['buckets']
    require(not d['timed_out'] and not d['_shards']['failed'] and d['hits']['total']['value']==60000 and
            len(b)==1 and b[0]['key']==index and b[0]['doc_count']==60000,'Cross-index validation failed')
    e=osget('/'+index+'/_search',{'size':0,'track_total_hits':True,'query':q,'aggs':{
        'event_ids':{'terms':{'field':'win_event_id','size':100}},
        'missing_event_id':{'missing':{'field':'win_event_id'}}}})
    require(not e['timed_out'] and not e['_shards']['failed'] and e['hits']['total']['value']==60000 and
            e['aggregations']['missing_event_id']['doc_count']==0 and
            e['aggregations']['event_ids']['sum_other_doc_count']==0 and
            sum(x['doc_count'] for x in e['aggregations']['event_ids']['buckets'])==60000,'Event ID validation failed')
    return d,e


def summarize(phase,index,before,after,measurement):
    a,b=primary(before,index),primary(after,index)
    n=b['docs']['count']-a['docs']['count']; z=b['store']['size_in_bytes']-a['store']['size_in_bytes']
    ops=b['indexing']['index_total']-a['indexing']['index_total']
    ms=b['indexing']['index_time_in_millis']-a['indexing']['index_time_in_millis']
    fail=b['indexing']['index_failed']-a['indexing']['index_failed']
    require(n>=60000 and ops==n and fail==0,'Unexpected indexing stats')
    return dict(phase=phase,index=index,run_id=measurement['run_id'],documents=n,
                extra_documents=n-60000,storage_growth_bytes=z,storage_growth_mib=z/1048576,
                bytes_per_document=z/n,indexing_operations=ops,indexing_time_ms=ms,
                ms_per_indexing_operation=ms/ops,index_failed=fail,segments=b['segments']['count'],
                current_merges=b['merges']['current'],first_page_took_ms=measurement.get('first_page_took_ms'),
                client_retrieval_ms=measurement.get('client_retrieval_ms'))


def main():
    global API_PASSWORD,SUDO_PASSWORD,SETS,STREAM_ID
    require(RUNNER.is_file(),'Put this file beside run_split_comparison.py')
    for tag,_,_ in PLAN:
        require(not (ROOT/'results'/('T05'+tag)).exists(),'Existing phase T05'+tag+'; refusing rerun')
    OUT.mkdir(parents=True,exist_ok=True)
    SUDO_PASSWORD=getpass.getpass('Graylog Linux sudo password: ')
    API_PASSWORD=getpass.getpass('Graylog admin password: ')
    all_sets=api('/system/indices/index_sets')['index_sets']
    SETS={}
    for prefix in (NORMAL,'t05-win-base','t05-win-opt'):
        matches=[x for x in all_sets if x.get('index_prefix')==prefix]
        require(len(matches)==1,'Missing/ambiguous index set '+prefix)
        SETS[prefix]=matches[0]
    streams=api('/streams')['streams']
    matches=[x for x in streams if x['title'].casefold()=='windows server logs']
    require(len(matches)==1,'Missing/ambiguous Windows stream')
    stream=matches[0]; STREAM_ID=stream['id']
    require(stream['index_set_id']==SETS[NORMAL]['id'] and stream['remove_matches_from_default_stream'] is True,
            'First restore Windows stream to Windows Server Index Set with Remove matches checked')
    save('stream_original.json',stream); save('index_sets.json',SETS)
    require(current('t05-win-base')=='t05-win-base_1' and current('t05-win-opt')=='t05-win-opt_2',
            'Unexpected starting aliases; do not rerun blindly')
    require(primary(stats('t05-win-base_1'),'t05-win-base_1')['docs']['count']>=60000,'A1 missing')
    require(primary(stats('t05-win-opt_2'),'t05-win-opt_2')['docs']['count']>=60000,'B1 missing')
    # Validate existing results without rerunning either completed experiment.
    reference_events = None
    for tag,index,expected_type in [('A1','t05-win-base_1','long'),('B1','t05-win-opt_2','keyword')]:
        phase='T05'+tag
        files=list((ROOT/'results'/phase).glob('*W1000*W_measurement_v2.json'))
        require(len(files)==1,'Expected exactly one existing measurement for '+phase)
        measurement=read_measurement(files[0], index, phase)
        require(type_of(mapping(index),index)==expected_type,'Wrong existing mapping: '+phase)
        d,e=distribution(index,measurement['run_id'])
        save(phase+'_distribution.json',d); save(phase+'_event_ids.json',e)
        events={str(x['key']):x['doc_count'] for x in e['aggregations']['event_ids']['buckets']}
        if reference_events is None: reference_events=events
        require(events==reference_events,'Event ID distribution mismatch: '+phase)
        save(phase+'_existing_measurement.json',measurement)
        print(phase+' existing PASS; not rerunning',flush=True)
    # Do not invent the missing B1 before_stats snapshot.
    save('B1_snapshot_note.json', {'before_stats_missing':True,
         'note':'Use original B1 after_stats and precheck empty-index evidence. No exact before/after indexing-time delta without a valid baseline.'})
    summaries=[]
    try:
        for tag,prefix,num in PLAN:
            phase='T05'+tag
            print('\n===== '+phase+' =====',flush=True)
            index,before,mb,s=fresh(prefix,num)
            save(phase+'_before_stats.json',before); save(phase+'_before_mapping.json',mb); save(phase+'_settings.json',s)
            try:
                save(phase+'_route.json',route(prefix))
                time.sleep(5)
                measurement=runner(phase,index)
                # Same sampling order as A1, before restoring the stream.
                after=stats(index); ma=mapping(index)
                save(phase+'_after_stats.json',after); save(phase+'_mapping.json',ma)
            finally:
                route(NORMAL)
            require(type_of(ma,index)==('keyword' if prefix.endswith('opt') else 'long'),'Wrong final mapping')
            d,e=distribution(index,measurement['run_id'])
            save(phase+'_distribution.json',d); save(phase+'_event_ids.json',e)
            events={str(x['key']):x['doc_count'] for x in e['aggregations']['event_ids']['buckets']}
            require(events==reference_events,'Event ID distribution mismatch: '+phase)
            summary=summarize(phase,index,before,after,measurement)
            if summary['current_merges']!=0:
                print('NOTE: Merge active at initial snapshot; preserving both snapshots',flush=True)
            quiet(); save(phase+'_settled_stats.json',stats(index))
            save(phase+'_summary.json',summary)
            summaries.append(summary); save('completed_summaries.json',summaries)
            print(json.dumps(summary,indent=2),flush=True)
            print(phase+' PASS',flush=True)
    finally:
        route(NORMAL)
    print('\nALL FOUR REMAINING T05 RUNS COMPLETED. Original stream restored.',flush=True)
    print('Results:',ROOT/'results',flush=True)


if __name__=='__main__':
    main()
