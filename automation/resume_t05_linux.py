"""Resume completed T05 Linux replay without replay, rotation or stream updates."""
import json
import re
import time
import getpass
import ipaddress
from collections import Counter
from pathlib import Path
import run_t05_linux as m

BASE = 'T05LINUXBASEBA699E7D'
OPT = 'T05LINUXOPT4DC3D79B'
ROOT = Path(__file__).resolve().parent / 'results' / 'T05Linux'
N = 1000


def canonical(src, rid, seq):
    message = src['message']
    # The replay source appends this metadata at the end, after the original message.
    pattern = (r'(?P<body>.*?)\brun_id=' + re.escape(rid) +
               r'\s+seq=' + str(seq) + r'\s+dataset=SSH\.log\s+'
               r'original_host=(?P<host>\S+)\s+original_time=(?P<original>.*?)'
               r'\s+sent_ns=(?P<sent>\d+)\s*\Z')
    match = re.fullmatch(pattern, message, flags=re.S)
    m.require(match is not None, f'Unexpected replay message format: {rid} seq={seq}: {message!r}')
    return (match['body'], match['host'], match['original'])


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def verify_search(data, rid):
    m.require(not data['timed_out'] and data['_shards']['failed'] == 0 and
              data['hits']['total']['relation'] == 'eq', 'Incomplete saved response')
    records = m.seqs(data, rid)
    m.require(set(records) == set(range(1, N+1)), 'Missing saved sequences')
    indices = {h['_index'] for h in data['hits']['hits']}
    m.require(len(indices) == 1, 'Ambiguous index')
    return indices.pop(), records


def verify_distribution(data, index):
    m.require(not data['timed_out'] and data['_shards']['failed'] == 0 and
              data['hits']['total']['relation'] == 'eq' and data['hits']['total']['value'] == N,
              'Invalid saved distribution')
    buckets = data['aggregations']['indices']['buckets']
    m.require(len(buckets) == 1 and buckets[0]['key'] == index and
              buckets[0]['doc_count'] == N, 'Unexpected routing distribution')


def main():
    dirs = [p for p in ROOT.glob('*') if p.is_dir() and
            all((p / f).is_file() for f in (BASE+'_replay.txt', OPT+'_replay.txt',
                  'BASE_documents.json', 'OPT_documents.json', 'BASE_distribution.json',
                  'OPT_distribution.json', 'original_stream.json', 'restored_stream.json'))]
    m.require(len(dirs) == 1, f'Expected one matching evidence directory, found {len(dirs)}: {dirs}')
    evidence = dirs[0]
    m.OUT = evidence / ('validation_resume_' + time.strftime('%Y%m%d_%H%M%S'))
    m.OUT.mkdir(exist_ok=False)
    a, ad = verify_search(load(evidence/'BASE_documents.json'), BASE)
    b, bd = verify_search(load(evidence/'OPT_documents.json'), OPT)
    m.require(a.startswith('linux-server-index-set_') and b.startswith('t05-linux-opt_'), 'Wrong index prefixes')
    verify_distribution(load(evidence/'BASE_distribution.json'), a)
    verify_distribution(load(evidence/'OPT_distribution.json'), b)
    original = load(evidence/'original_stream.json')
    restored = load(evidence/'restored_stream.json')
    for k in ('id','index_set_id','remove_matches_from_default_stream'):
        m.require(original[k] == restored[k], 'Saved original stream restoration mismatch: '+k)
    av, ac = m.values(ad, BASE)
    bv, bc = m.values(bd, OPT)
    m.require(av == bv, 'IP/port pairs differ between runs')
    mismatches = []
    for n in sorted(ad):
        x, y = canonical(ad[n], BASE, n), canonical(bd[n], OPT, n)
        if x != y:
            mismatches.append({'seq':n,'baseline':x,'optimized':y})
    m.save('payload_comparison.json', {'compared':N,'matched':N-len(mismatches),
          'excluded_replay_metadata':['run_id','sent_ns'], 'mismatches':mismatches})
    m.require(not mismatches, f'{len(mismatches)} actual payload mismatches; see payload_comparison.json')
    print('Saved BASE/OPT: 1000 unique each; payload agreement: 1000/1000; IP/port agreement: PASS',flush=True)
    print('Original stream restoration confirmed from saved API responses.',flush=True)
    m.SUDO_PASSWORD = getpass.getpass('Graylog Linux sudo password: ')
    # Read-only OpenSearch requests. No API password, replay, stream update, or rotation.
    for idx, expected in [(a,{'ssh_src_ip':'keyword','ssh_src_port':'keyword'}),
                          (b,{'ssh_src_ip':'ip','ssh_src_port':'long'})]:
        m.require(m.types(idx)==expected, 'Live mapping mismatch: '+idx)
    for idx,rid,saved in [(a,BASE,ad),(b,OPT,bd)]:
        _, live=verify_search(m.search(idx,rid),rid)
        m.require(live==saved, 'Live documents differ from saved evidence: '+idx)
    have={n:v for n,v in av.items() if v is not None}
    m.require(bool(have),'No extracted IP/port pairs')
    networks=Counter(ipaddress.ip_network((ip,24 if ip.version==4 else 64),strict=False) for ip,port in have.values())
    network=sorted(networks, key=lambda x:(-networks[x],str(x)))[0]
    expected={n for n,(ip,port) in have.items() if ip.version==network.version and ip in network}
    report={'baseline_index':a,'optimized_index':b,'baseline_run_id':BASE,'optimized_run_id':OPT,
            'unique_per_condition':N,'payload_agreement':N,'field_pairs_equal':len(have),'both_fields_absent':N-len(have),
            'raw_failed_password_checked_baseline':ac,'raw_failed_password_checked_optimized':bc,
            'cidr_selection':'most frequent observed IPv4 /24 or IPv6 /64; lexical tie break','cidr':str(network),'queries':{}}
    q={'term':{'ssh_src_ip':str(network)}}
    report['queries']['CIDR']={'baseline':m.query_test('BASE_CIDR',a,BASE,q,expected),
                               'optimized':m.query_test('OPT_CIDR',b,OPT,q,expected)}
    for low,high in [(0,1023),(1024,49151),(49152,65535)]:
        expected={n for n,(ip,port) in have.items() if low<=port<=high}
        key=f'PORT_{low}_{high}'
        report['queries'][key]={'baseline':m.query_test('BASE_'+key,a,BASE,{'range':{'ssh_src_port':{'gte':str(low),'lte':str(high)}}},expected),
                                'optimized':m.query_test('OPT_'+key,b,OPT,{'range':{'ssh_src_port':{'gte':low,'lte':high}}},expected)}
    report['status']='PASS' if all(x['optimized']['exact_match'] for x in report['queries'].values()) else 'FAIL'
    m.save('linux_mapping_summary.json',report)
    print(json.dumps(report,indent=2),flush=True)
    print('Results:',m.OUT,flush=True)
    m.require(report['status']=='PASS','Optimized query validation failed')

if __name__=='__main__':
    main()
