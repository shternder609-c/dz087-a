import json, sys, statistics
from pathlib import Path
if len(sys.argv)>1:
    r=json.loads((Path(sys.argv[1])/'metrics.json').read_text())
    groups=[['run','pid','planned','completed','full_success','request_errors'],
        ['work','checks','server_work','server_checks','strace_connect','matched_server_ports'],
        ['connections','synack','duration_observed','short_le_1000ms','dropped','evidence_ok'],
        ['seconds','connections_per_s','connections_per_op','conn_p50_ms','conn_p95_ms'],
        ['out_ip_bytes','in_ip_bytes','out_tcp_payload','in_tcp_payload'],
        ['throughput','op_p95_ms','late_p95_ms','deadline_miss']]
    for g in groups:
        print(' | '.join(f'{k}={r[k]}' for k in g if k in r))
else:
    rows=[json.loads(p.read_text()) for p in Path('results').glob('*/metrics.json')]
    def med(ver,rate,key,mode='trace'):
        a=[r[key] for r in rows if r['version']==ver and r['rate']==rate and r['mode']==mode and r.get(key) is not None]
        if len(a)!=3: raise SystemExit(f'Expected 3 runs: {ver}/{rate}/{mode}/{key}; got {len(a)}')
        return statistics.median(a)
    print('version rate C       out_IP   in_IP   p95_conn_ms   short')
    for v in ('v1','v2'):
        for rate in (1,2,6):
            vals=[med(v,rate,k) for k in ('connections','out_ip_bytes','in_ip_bytes','conn_p95_ms','short_le_1000ms')]
            print(v,rate,*vals,sep='\t')
    base,load,update,both=[med(v,r,'connections') for v,r in [('v1',2),('v1',6),('v2',2),('v2',6)]]
    print(f'C00={base} C10={load} C01={update} C11={both}')
    print(f'load={load-base}; update={update-base}; interaction={both-load-update+base}; total={both-base}')
    for v in ('v1','v2'):
        a=[r['connections_per_op'] for r in rows if r['mode']=='trace' and r['version']==v and r['connections_per_op'] is not None]
        print(f'{v} C/op range: {min(a)}..{max(a)}')
