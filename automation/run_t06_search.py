#!/usr/bin/env python3
"""T06 read-only search benchmark for the verified T05 datasets."""
import argparse
import csv
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlencode

RUNS = {
    'A1': ('t05-win-base_1', 'T05A1W1000BCBE4DF3W'),
    'B1': ('t05-win-opt_2', 'T05B1W1000ECEFB7BCW'),
    'A2': ('t05-win-base_2', 'T05A2W100073672A9EW'),
    'B2': ('t05-win-opt_3', 'T05B2W10007F5325C0W'),
    'A3': ('t05-win-base_3', 'T05A3W100000FA600EW'),
    'B3': ('t05-win-opt_4', 'T05B3W1000B1528936W'),
}
# Sequence sets derived from the uploaded Windows source JSONL (60,000 rows).
EXPECTED = {
    4624: (17490, '006eadb9b6a5b43b700f042e0e811d8c4f78152115bd76d140408bbba2de8bf0'),
    4688: (1733, '3557d1d7b4b3c6657280be89290549cf02720c322f6a7667515075d2bccea20b'),
    4625: (160, 'f1a6886a9987a028e3a61368f4d863e9508a2e2211a1618e58b97182d9c19b81'),
    1100: (1, 'b0336585810d36201e128ef52540a132d84facede4509a6e832651b518c37b5c'),
}
LINUX = 't05-linux-opt_0'
LINUX_RUN = 'T05LINUXOPT4DC3D79B'
SEED = 20261203


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def stamp():
    return datetime.now(timezone.utc).isoformat()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


class Client:
    def __init__(self, ip):
        self.ip = ip
        self.conn = http.client.HTTPConnection(ip, 9200, timeout=120)

    def request(self, method, path, body=None):
        payload = None if body is None else json.dumps(body, separators=(',', ':')).encode()
        start = time.perf_counter_ns()
        self.conn.request(method, path, body=payload, headers={'Content-Type': 'application/json', 'Accept': 'application/json'})
        response = self.conn.getresponse()
        raw = response.read()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        require(200 <= response.status < 300, f'HTTP {response.status}: {raw[:1500]!r}')
        data = json.loads(raw)
        require(not data.get('timed_out', False), 'Search timed out')
        require(not data.get('terminated_early', False), 'Search terminated early')
        require(data.get('_shards', {}).get('failed', 0) == 0, 'Failed shards')
        return data, elapsed

    def get(self, path):
        return self.request('GET', path)[0]

    def search(self, indices, body, scroll=False):
        params = {'request_cache': 'false', 'allow_partial_search_results': 'false'}
        if scroll:
            params['scroll'] = '2m'
        return self.request('POST', '/' + indices + '/_search?' + urlencode(params), body)

    def close(self):
        self.conn.close()


def connect():
    cmd = ['docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}', 'graylog-opensearch-1']
    ips = subprocess.check_output(cmd, text=True).split()
    for ip in ips:
        c = Client(ip)
        try:
            info = c.get('/')
            require(info['version']['number'] == '2.19.6', 'Unexpected OpenSearch version')
            return c, info
        except Exception as e:
            c.close()
            print(f'Connection attempt {ip}: {e}', flush=True)
    raise RuntimeError('Cannot reach OpenSearch container directly. No timed benchmark was run.')


def run_clause(rid):
    return {'match_phrase': {'message': rid}}


def filters(*clauses):
    return {'bool': {'filter': list(clauses)}}


def term(event, keyword):
    return {'term': {'win_event_id': str(event) if keyword else event}}


def count_body(query):
    return {'size': 0, 'track_total_hits': True, 'query': query}


def total(data):
    h = data['hits']['total']
    require(h['relation'] == 'eq', 'Total not exact')
    return h['value']


def digest(seq):
    return hashlib.sha256(','.join(map(str, sorted(seq))).encode()).hexdigest()


def sequences(c, index, query, rid, expected, sha):
    body = {'size': 5000, 'sort': ['_doc'], 'track_total_hits': True,
            '_source': ['message', 'win_event_id'], 'query': query}
    data, _ = c.search(index, body, scroll=True)
    sid = data.get('_scroll_id')
    seen = set()
    pat = re.compile(r'\brun_id=' + re.escape(rid) + r'\s+seq=(\d+)\b')
    try:
        require(total(data) == expected, f'{index} count differs from source')
        while data['hits']['hits']:
            for hit in data['hits']['hits']:
                m = pat.search(hit['_source']['message'])
                require(m is not None, f'{index}: missing sequence')
                seq = int(m.group(1))
                require(1 <= seq <= 60000 and seq not in seen, f'{index}: invalid or duplicate sequence')
                seen.add(seq)
            require(sid, 'Missing scroll id')
            data, _ = c.request('POST', '/_search/scroll', {'scroll': '2m', 'scroll_id': sid})
            sid = data.get('_scroll_id', sid)
        require(len(seen) == expected and digest(seen) == sha, f'{index}: source sequence set mismatch')
    finally:
        if sid:
            c.request('DELETE', '/_search/scroll', {'scroll_id': [sid]})
    return {'count': len(seen), 'sequence_sha256': digest(seen)}


def field_type(c, index, field):
    d = c.get('/' + index + '/_mapping/field/' + field)
    return d[index]['mappings'][field]['mapping'][field]['type']


def result_ids(c, index, query, expected):
    r, _ = c.search(index, {'size': 1000, 'track_total_hits': True, '_source': False, 'query': query})
    require(total(r) == expected and len(r['hits']['hits']) == expected, f'{index}: unexpected result set')
    return sorted(h['_id'] for h in r['hits']['hits'])


def percentile(values, p):
    return sorted(values)[max(0, math.ceil(len(values) * p) - 1)]


def describe(values):
    return {'n': len(values), 'mean': statistics.mean(values), 'p50': statistics.median(values),
            'p95_nearest_rank': percentile(values, .95), 'min': min(values), 'max': max(values),
            'sample_sd': statistics.stdev(values) if len(values) > 1 else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True, help='Parent results directory')
    ap.add_argument('--repeat', type=int, default=30)
    ap.add_argument('--warmup', type=int, default=5)
    a = ap.parse_args()
    require(a.repeat >= 20 and a.warmup >= 1, 'Use >=20 repeats and >=1 warmup')
    os.umask(0o022)
    out = Path(a.out) / datetime.now().strftime('T06_%Y%m%d_%H%M%S')
    out.mkdir(parents=True, exist_ok=False)
    print('Results:', out, flush=True)
    c, info = connect()
    try:
        all_indices = ','.join([v[0] for v in RUNS.values()] + [LINUX])
        health = c.get('/_cluster/health')
        require(health['status'] == 'green', 'Cluster is not green')
        save(out/'cluster_before.json', health)
        save(out/'server.json', info)
        save(out/'settings.json', c.get('/'+all_indices+'/_settings?include_defaults=true'))
        save(out/'mapping.json', c.get('/'+all_indices+'/_mapping'))
        save(out/'stats_before_validation.json', c.get('/'+all_indices+'/_stats'))
        validation = {}
        groups = []
        # A: exact Event ID count, three independent index pairs, four selectivities.
        for label, (index, rid) in RUNS.items():
            keyword = label.startswith('B')
            require(field_type(c, index, 'win_event_id') == ('keyword' if keyword else 'long'), f'{index}: wrong mapping')
            d, _ = c.search(index, count_body(run_clause(rid)))
            require(total(d) == 60000, f'{index}: missing run')
            validation[label] = {'index': index, 'run_id': rid, 'events': {}}
            for event, (n, sha) in EXPECTED.items():
                q = filters(run_clause(rid), term(event, keyword))
                validation[label]['events'][str(event)] = sequences(c, index, q, rid, n, sha)
            print('Source sequence validation PASS:', label, flush=True)
            save(out/'validation.json', validation)
        for pair in (1, 2, 3):
            for event, (n, _) in EXPECTED.items():
                variants = []
                for label in ('A'+str(pair), 'B'+str(pair)):
                    index, rid = RUNS[label]
                    variants.append((label, index, count_body(filters(run_clause(rid), term(event, label.startswith('B')))), n))
                groups.append(('A_mapping', f'pair{pair}_event{event}', variants))
        # B: Linux phrase vs extracted fields, verified identical document IDs.
        require(field_type(c, LINUX, 'ssh_src_ip') == 'ip' and field_type(c, LINUX, 'ssh_src_port') == 'long', 'Linux mapping mismatch')
        d, _ = c.search(LINUX, count_body(run_clause(LINUX_RUN)))
        require(total(d) == 1000, 'Linux sample count mismatch')
        raw = filters(run_clause(LINUX_RUN), {'match_phrase': {'message': 'Failed password'}})
        structured = filters(run_clause(LINUX_RUN), {'exists': {'field': 'ssh_src_ip'}}, {'exists': {'field': 'ssh_src_port'}})
        ids1 = result_ids(c, LINUX, raw, 214)
        ids2 = result_ids(c, LINUX, structured, 214)
        require(ids1 == ids2, 'Text and structured queries are not equivalent on this sample')
        validation['linux_text_vs_fields'] = {'count': 214, 'same_document_ids': True, 'ids': ids1}
        groups.append(('B_text_vs_fields', 'linux_failed_password', [('text', LINUX, count_body(raw), 214), ('fields', LINUX, count_body(structured), 214)]))
        # C: identical scoped search across 3 keyword indices versus just the target;
        # and the incremental effect of adding an exact absolute time restriction.
        index, rid = RUNS['B3']
        broad = ','.join(RUNS[k][0] for k in ('B1','B2','B3'))
        bounds_body = count_body(run_clause(rid))
        bounds_body['aggs'] = {'earliest': {'min': {'field': 'timestamp'}}, 'latest': {'max': {'field': 'timestamp'}}}
        bounds, _ = c.search(index, bounds_body)
        lo = bounds['aggregations']['earliest']['value']
        hi = bounds['aggregations']['latest']['value']
        require(lo is not None and hi is not None, 'Missing timestamps')
        absolute = {'range': {'timestamp': {'gte': int(lo), 'lte': int(hi), 'format': 'epoch_millis'}}}
        validation['scope_time_bounds'] = {'min_epoch_ms': lo, 'max_epoch_ms': hi, 'index': index, 'broad_indices': broad}
        for event in (4624, 4625):
            n = EXPECTED[event][0]
            q = filters(run_clause(rid), term(event, True))
            qt = filters(run_clause(rid), term(event, True), absolute)
            # A narrow query is a subset of the broad query. Adding a filter is also a subset.
            groups.append(('C_index_scope', f'event{event}', [('three_indices', broad, count_body(q), n), ('one_index', index, count_body(q), n)]))
            groups.append(('C_time_range', f'event{event}', [('no_time_filter', index, count_body(q), n), ('absolute_time', index, count_body(qt), n)]))
        # D: score vs filter context for top-10 hits; hit order need not be the same.
        for event in (4624, 4625):
            n = EXPECTED[event][0]
            q1 = {'bool': {'filter': [run_clause(rid)], 'must': [term(event, True)]}}
            q2 = filters(run_clause(rid), term(event, True))
            def top(q):
                return {'size': 10, '_source': ['win_event_id','message'], 'track_total_hits': True, 'query': q}
            groups.append(('D_score_vs_filter', f'event{event}', [('query_context', index, top(q1), n), ('filter_context', index, top(q2), n)]))
        # Validate counts for every variant before any measured run.
        for exp, name, variants in groups:
            for label, indices, body, n in variants:
                d, _ = c.search(indices, body)
                require(total(d) == n, f'{exp}/{name}/{label}: count {total(d)} != {n}')
        save(out/'validation.json', validation)
        save(out/'query_plan.json', {'seed': SEED, 'repeat': a.repeat, 'warmup': a.warmup,
            'request_cache': False, 'query_cache': 'default, not cleared', 'groups': groups})
        save(out/'stats_before_benchmark.json', c.get('/'+all_indices+'/_stats'))
        print('All prechecks PASS; starting timed requests.', flush=True)
        rng = random.Random(SEED)
        rows = []
        fields = ['timestamp','experiment','group','variant','iteration','phase','indices','expected','matched','returned','took_ms','client_ms','shards_total','shards_skipped']
        with (out/'timings.csv').open('w', encoding='utf-8', newline='') as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            # Randomize group order and A/B order per repetition, never run concurrently.
            rng.shuffle(groups)
            for exp, name, variants in groups:
                for phase, count in [('warmup', a.warmup), ('measure', a.repeat)]:
                    for i in range(1, count+1):
                        order = list(variants)
                        rng.shuffle(order)
                        for label, indices, body, n in order:
                            d, elapsed = c.search(indices, body)
                            require(total(d) == n, f'{exp}/{name}/{label}: result count changed')
                            row = dict(timestamp=stamp(), experiment=exp, group=name, variant=label, iteration=i, phase=phase,
                                indices=indices, expected=n, matched=total(d), returned=len(d['hits']['hits']), took_ms=d['took'],
                                client_ms=round(elapsed,6), shards_total=d['_shards']['total'], shards_skipped=d['_shards'].get('skipped',0))
                            w.writerow(row)
                            if phase == 'measure': rows.append(row)
                        f.flush()
                print(f'PASS {exp} / {name}', flush=True)
        save(out/'stats_after_benchmark.json', c.get('/'+all_indices+'/_stats'))
        save(out/'cluster_after.json', c.get('/_cluster/health'))
        summary = []
        for exp, name, variants in sorted(groups):
            for label, _, _, n in variants:
                subset = [r for r in rows if (r['experiment'],r['group'],r['variant']) == (exp,name,label)]
                require(len(subset) == a.repeat, 'Missing repetitions')
                summary.append({'experiment': exp, 'group': name, 'variant': label, 'expected': n,
                                'took_ms': describe([r['took_ms'] for r in subset]), 'client_ms': describe([r['client_ms'] for r in subset])})
        save(out/'summary.json', {'status':'PASS','measured_requests':len(rows),'summary':summary,
            'limitations':['Warm-cache repeated search, request cache disabled; query cache and OS cache not cleared.',
                'Server took has integer millisecond resolution. Client duration includes local HTTP and response transfer, not Graylog UI.',
                'Different T05 index segment layouts and background documents may affect mapping comparisons.',
                'Linux equivalence validated only on the 1,000-document sample.',
                'Index scope and time range comparisons keep the same run_id and same exact result count.',
                'Top-10 query/filter comparison preserves total match set, not relevance ordering.']})
        with (out/'summary.csv').open('w', encoding='utf-8', newline='') as f:
            w = csv.writer(f)
            w.writerow(['experiment','group','variant','expected','n','took_mean_ms','took_p50_ms','took_p95_ms','client_mean_ms','client_p50_ms','client_p95_ms'])
            for s in summary:
                t, cl = s['took_ms'], s['client_ms']
                w.writerow([s['experiment'],s['group'],s['variant'],s['expected'],t['n'],t['mean'],t['p50'],t['p95_nearest_rank'],cl['mean'],cl['p50'],cl['p95_nearest_rank']])
        print('FINAL STATUS: PASS', flush=True)
        print('Measured requests:', len(rows), flush=True)
        print('Results:', out, flush=True)
    except Exception as e:
        save(out/'failure.json', {'status':'FAIL','error':str(e),'timestamp':stamp()})
        raise
    finally:
        c.close()


if __name__ == '__main__':
    main()
