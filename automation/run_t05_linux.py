"""T05 Linux mapping functional comparison. No rotation or deletion.
Run on management PC. Original Linux stream restored in finally.
"""
import base64
import getpass
import json
import pathlib
import re
import ipaddress
import uuid
from collections import Counter
import shlex
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent
RUNNER = ROOT / 'run_split_comparison.py'
OUT = ROOT / 'results' / 'T05Linux'
SSH = ['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10',
       '-J','root@10.3.130.196','graylog-server@10.20.20.10']
LINUX_INDEX = 'linux-server-index-set_0'
NORMAL = 'linux-server-index-set'
OPT = 't05-linux-opt'
N = 1000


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




def types(index):
    props = mapping(index)[index]['mappings']['properties']
    return {f: props.get(f, {}).get('type') for f in ('ssh_src_ip','ssh_src_port')}


def route(prefix, remove):
    target = SETS[prefix]['id']
    api('/streams/'+STREAM_ID, 'PUT', {'index_set_id': target,
                                      'remove_matches_from_default_stream': remove})
    state = api('/streams/'+STREAM_ID)
    require(state['index_set_id'] == target and state['remove_matches_from_default_stream'] == remove,
            'Stream routing verification failed')
    print('Route ->', prefix, flush=True)
    return state


def search(index, rid, extra=None, size=1500):
    filters = [{'match_phrase': {'message': rid}}]
    if extra is not None: filters.append(extra)
    body = {'size':size,'track_total_hits':True,
            '_source':['message','ssh_src_ip','ssh_src_port'],
            'query':{'bool':{'filter':filters}}}
    d = osget('/'+index+'/_search',body)
    require(not d['timed_out'] and d['_shards']['failed']==0 and d['hits']['total']['relation']=='eq',
            'Incomplete search response')
    return d


def seqs(d, rid):
    hits = d['hits']['hits']
    require(len(hits)==d['hits']['total']['value'], 'Truncated search results')
    result = {}
    for h in hits:
        src=h['_source']; msg=src.get('message','')
        m=re.search(r'run_id='+re.escape(rid)+r'\s+seq=(\d+)\b',msg)
        require(m is not None,'Invalid sequence message: '+str(msg)[:200])
        n=int(m.group(1)); require(1<=n<=N and n not in result,'Duplicate or unexpected sequence')
        result[n]=src
    return result


def replay(rid):
    target='linux-server@10.20.20.20'
    cmd=('cd ~/BKK_Experiments/scripts && python3 replay_linux_v2.py '
         '--file ~/BKK_Experiments/datasets/raw/SSH.log '
         f'--count {N} --rate 100 --run-id {rid}')
    p=subprocess.run(SSH[:-1]+[target,cmd],capture_output=True,timeout=120)
    output=p.stdout.decode('utf-8','replace')+'\n'+p.stderr.decode('utf-8','replace')
    (OUT/(rid+'_replay.txt')).write_text(output,encoding='utf-8')
    print(output,flush=True)
    require(p.returncode==0,'Linux replay failed')


def run(label,index,prefix):
    rid='T05LINUX'+label+uuid.uuid4().hex[:8].upper()
    save(label+'_route.json',route(prefix,True)); time.sleep(5)
    replay(rid)
    deadline=time.monotonic()+120
    while True:
        d=search(index,rid,size=0); total=d['hits']['total']['value']
        require(total<=N,'Too many hits')
        if total==N: break
        require(time.monotonic()<deadline,f'Only {total}/{N} visible')
        time.sleep(2)
    d=search(index,rid); records=seqs(d,rid)
    require(set(records)==set(range(1,N+1)),'Missing sequences')
    distribution=osget('/graylog_*,linux-server-index-set_*,windows-server-index-set_*,t05-*/_search',
       {'size':0,'track_total_hits':True,'query':{'match_phrase':{'message':rid}},
        'aggs':{'indices':{'terms':{'field':'_index','size':100}}}})
    buckets=distribution['aggregations']['indices']['buckets']
    require(not distribution['timed_out'] and distribution['_shards']['failed']==0 and
            distribution['hits']['total']['value']==N and len(buckets)==1 and
            buckets[0]['key']==index and buckets[0]['doc_count']==N,'Cross-index routing mismatch')
    save(label+'_documents.json',d); save(label+'_distribution.json',distribution)
    print(label, 'unique:',len(records),'missing: 0 duplicates: 0',flush=True)
    return rid,records


def normalized(src):
    ip=src.get('ssh_src_ip'); port=src.get('ssh_src_port')
    require((ip is None)==(port is None),'Partial SSH field extraction')
    if ip is None: return None
    ip=ipaddress.ip_address(str(ip)); port=int(port)
    require(0<=port<=65535,'Invalid port')
    return ip,port


def values(records,rid):
    result={}; raw_checked=0
    for n,src in records.items():
        val=normalized(src); result[n]=val
        # Compare parsed fields to the original text carried in the replay message.
        m=re.search(r'Failed password for\s+(?:invalid user\s+)?\S+\s+from\s+(\S+)\s+port\s+(\d+)\b',src['message'])
        if m:
            raw_checked+=1
            require(val==(ipaddress.ip_address(m.group(1)),int(m.group(2))),f'Raw SSH value mismatch: {rid} seq={n}')
    require(raw_checked>0,'No matching Failed password lines; inspect source data')
    return result,raw_checked


def query_test(label,index,rid,query,expected):
    try:
        d=search(index,rid,query)
    except RuntimeError as e:
        save(label+'_query_error.json',{'query':query,'error':str(e)})
        return {'expected':len(expected),'error':str(e),'exact_match':False}
    found=set(seqs(d,rid)); save(label+'_query.json',{'query':query,'response':d})
    return {'expected':len(expected),'actual':len(found),'false_positive':len(found-expected),
            'false_negative':len(expected-found),'exact_match':found==expected}


def main():
    global SUDO_PASSWORD,API_PASSWORD,SETS,STREAM_ID,OUT
    OUT=OUT / time.strftime('%Y%m%d_%H%M%S')
    OUT.mkdir(parents=True,exist_ok=False)
    SUDO_PASSWORD=getpass.getpass('Graylog Linux sudo password: ')
    API_PASSWORD=getpass.getpass('Graylog admin password: ')
    allsets=api('/system/indices/index_sets')['index_sets']; SETS={}
    for prefix in (NORMAL,OPT):
        matches=[x for x in allsets if x.get('index_prefix')==prefix]
        require(len(matches)==1,'Missing or ambiguous index set '+prefix); SETS[prefix]=matches[0]
    streams=api('/streams')['streams']
    matches=[x for x in streams if x.get('index_set_id')==SETS[NORMAL]['id'] and
             x.get('title','').casefold()=='linux server logs']
    if not matches:
        matches=[x for x in streams if x.get('index_set_id')==SETS[NORMAL]['id'] and
                 any(r.get('field')=='source' and r.get('value')=='linux-server' for r in x.get('rules',[]))]
    require(len(matches)==1,'Cannot uniquely identify original Linux stream')
    stream=api('/streams/'+matches[0]['id']); STREAM_ID=stream['id']; original_remove=stream['remove_matches_from_default_stream']
    require(not stream.get('disabled',False),'Linux stream disabled')
    save('original_stream.json',stream)
    a,b=current(NORMAL),current(OPT)
    require(types(a)=={'ssh_src_ip':'keyword','ssh_src_port':'keyword'},'Baseline mapping differs')
    require(types(b)=={'ssh_src_ip':'ip','ssh_src_port':'long'},'Optimized mapping differs')
    require(primary(stats(b),b)['docs']['count']==0,'Optimized index not empty; inspect before rerunning')
    save('before_mapping.json',{'baseline':mapping(a),'optimized':mapping(b)})
    try:
        ar,ad=run('BASE',a,NORMAL)
        br,bd=run('OPT',b,OPT)
    finally:
        save('restored_stream.json',route(NORMAL,original_remove))
    av,ac=values(ad,ar); bv,bc=values(bd,br)
    require(av==bv,'IP/port values differ between runs')
    def payload(src, rid, seq):
        m=re.search(r'run_id='+re.escape(rid)+r'\s+seq='+str(seq)+r'\b(.*)',src['message'],re.S)
        require(m is not None,'Missing replay payload')
        return m.group(1)
    require(all(payload(ad[n],ar,n)==payload(bd[n],br,n) for n in ad),
            'Replay payloads differ between conditions')
    have={n:v for n,v in av.items() if v is not None}
    require(bool(have),'No SSH fields available')
    # Select the most frequent observed /24 (IPv4) or /64 (IPv6); report selection rule.
    networks=Counter(ipaddress.ip_network((ip,24 if ip.version==4 else 64),strict=False) for ip,port in have.values())
    network=networks.most_common(1)[0][0]
    expected={n for n,(ip,port) in have.items() if ip.version==network.version and ip in network}
    report={'baseline_index':a,'optimized_index':b,'baseline_run_id':ar,'optimized_run_id':br,
            'unique_per_condition':N,'field_pairs_equal':len(have),'both_fields_absent':N-len(have),
            'raw_failed_password_checked_baseline':ac,'raw_failed_password_checked_optimized':bc,
            'cidr_selection':'most frequent observed IPv4 /24 or IPv6 /64','cidr':str(network),'queries':{}}
    q={'term':{'ssh_src_ip':str(network)}}
    report['queries']['CIDR']={'baseline':query_test('BASE_CIDR',a,ar,q,expected),
                               'optimized':query_test('OPT_CIDR',b,br,q,expected)}
    for low,high in [(0,1023),(1024,49151),(49152,65535)]:
        expected={n for n,(ip,port) in have.items() if low<=port<=high}
        key=f'PORT_{low}_{high}'
        report['queries'][key]={'baseline':query_test('BASE_'+key,a,ar,{'range':{'ssh_src_port':{'gte':str(low),'lte':str(high)}}},expected),
                                'optimized':query_test('OPT_'+key,b,br,{'range':{'ssh_src_port':{'gte':low,'lte':high}}},expected)}
    report['status']='PASS' if all(x['optimized']['exact_match'] for x in report['queries'].values()) else 'FAIL'
    save('linux_mapping_summary.json',report)
    print(json.dumps(report,indent=2),flush=True)
    print('Results:',OUT,flush=True)
    require(report['status']=='PASS','Optimized query validation failed')

if __name__=='__main__':
    main()
