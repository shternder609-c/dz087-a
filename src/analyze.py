#!/usr/bin/env python3
import csv, json, math, re, statistics, sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

def read_json(p):
    decoder = json.JSONDecoder()
    records = []
    for line in p.read_text().splitlines():
        if not line.startswith('{'):
            continue
        while line:
            record, end = decoder.raw_decode(line)
            records.append(record)
            line = line[end:].lstrip()
    return records


def pct(vals, p):
    return round(sorted(vals)[max(0, math.ceil(len(vals)*p)-1)], 3) if vals else None

def analyze(d):
    a = read_json(d/'app.jsonl')
    start, end = a[0], a[-1]
    assert start['event']=='start' and end['event']=='end'
    ops = [x for x in a if x['event']=='operation']
    reqs = [x for x in a if x['event']=='request']
    sv = read_json(d/'server.jsonl')
    sv = [x for x in sv if parse_qs(urlsplit(x['path']).query).get('run') == [start['run']]]
    ok = sum(x['ok'] for x in ops)
    elapsed = end['elapsed_s']
    r = dict(run=start['run'], version=start['version'], rate=start['rate'],
        mode='trace' if (d/'packets.tsv').exists() else 'perf',
        pid=start['pid'], planned=end['planned'], completed=ok,
        full_success=sum(x['all_ok'] for x in ops),
        request_errors=sum(not x['ok'] for x in reqs),
        work=sum(x['path']=='/work' for x in reqs),
        checks=sum(x['path']=='/check' for x in reqs),
        server_work=sum(urlsplit(x['path']).path=='/work' and x['status']==200 for x in sv),
        server_checks=sum(urlsplit(x['path']).path=='/check' and x['status']==200 for x in sv),
        response_body_bytes=sum(x['body_bytes'] for x in reqs),
        seconds=round(elapsed, 6), throughput=round(ok/elapsed, 3),
        op_p50_ms=pct([x['ms'] for x in ops if x['ok']], .5),
        op_p95_ms=pct([x['ms'] for x in ops if x['ok']], .95),
        late_p95_ms=pct([x['late_ms'] for x in ops], .95),
        deadline_miss=sum(x['deadline_miss'] for x in ops))
    if r['mode']=='trace':
        streams={}; out_bytes=in_bytes=out_payload=in_payload=0
        for x in csv.DictReader((d/'packets.tsv').open(), delimiter='\t'):
            if not x['tcp.stream']: continue
            t=float(x['frame.time_epoch']); s=x['tcp.stream']
            q=streams.setdefault(s, dict(syn=None, end=None, sport=None, synack=False))
            outgoing=x['tcp.dstport']=='18087'
            if outgoing:
                out_bytes+=int(x['ip.len']); out_payload+=int(x['tcp.len'])
                if x['tcp.flags.syn'].lower() in ('1', 'true') and x['tcp.flags.ack'].lower() in ('0', 'false') and q['syn'] is None:
                    q.update(syn=t, sport=int(x['tcp.srcport']))
            else:
                in_bytes+=int(x['ip.len']); in_payload+=int(x['tcp.len'])
                if x['tcp.flags.syn'].lower() in ('1', 'true') and x['tcp.flags.ack'].lower() in ('1', 'true'): q['synack']=True
            if x['tcp.flags.fin'].lower() in ('1', 'true') or x['tcp.flags.reset'].lower() in ('1', 'true'):
                if q['end'] is None: q['end']=t
        valid=[x for x in streams.values() if x['syn'] is not None]
        durations=[1000*(x['end']-x['syn']) for x in valid if x['end'] is not None and x['end']>=x['syn']]
        port_matches=sum(any(y['sport']==x['sport'] and x['syn']<=y['ts']<=x['syn']+2 for y in sv) for x in valid)
        calls=[x for x in (d/'connect.log').read_text().splitlines()
               if 'connect(' in x and 'sin_port=htons(18087)' in x and '127.0.0.1' in x]
        (d/'connect_target.txt').write_text('\n'.join(calls)+'\n')
        m=re.search(r'(\d+) packets dropped by kernel', (d/'capture.log').read_text())
        dropped=int(m.group(1)) if m else None
        r.update(connections=len(valid), synack=sum(x['synack'] for x in valid),
            duration_observed=len(durations), short_le_1000ms=sum(x<=1000 for x in durations),
            conn_p50_ms=pct(durations,.5), conn_p95_ms=pct(durations,.95),
            out_ip_bytes=out_bytes, in_ip_bytes=in_bytes,
            out_tcp_payload=out_payload, in_tcp_payload=in_payload,
            connections_per_s=round(len(valid)/elapsed,3),
            connections_per_op=round(len(valid)/ok,3) if ok else None,
            strace_connect=len(calls), matched_server_ports=port_matches,
            dropped=dropped, streams_without_syn=len(streams)-len(valid))
        r['evidence_ok']=(len(valid)==len(calls)==len(sv)==len(reqs)==port_matches==len(durations)
                          and r['synack']==len(valid) and dropped==0
                          and r['streams_without_syn']==0 and r['request_errors']==0
                          and r['completed']==r['planned']==r['full_success'])
        with (d/'flows.tsv').open('w') as f:
            w=csv.writer(f,delimiter='\t'); w.writerow(['stream','sport','syn_epoch','first_fin_rst_epoch','duration_ms'])
            for k,x in streams.items():
                dur=round(1000*(x['end']-x['syn']),3) if x['end'] is not None and x['syn'] is not None else ''
                w.writerow([k,x['sport'],x['syn'],x['end'],dur])
    (d/'metrics.json').write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(r,indent=2))
    return r

if __name__=='__main__':
    analyze(Path(sys.argv[1]))
