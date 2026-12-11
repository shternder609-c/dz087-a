import csv, json, statistics
from pathlib import Path
from collections import defaultdict
rows=[json.loads(p.read_text()) for p in sorted(Path('results').glob('*/metrics.json'))]
if not rows: raise SystemExit('No metrics')
keys=list(dict.fromkeys(k for r in rows for k in r))
with open('results/runs.csv','w') as f:
    w=csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
groups=defaultdict(list)
for r in rows: groups[r['mode'],r['version'],r['rate']].append(r)
metrics=['completed','full_success','request_errors','connections','connections_per_s',
         'connections_per_op','out_ip_bytes','in_ip_bytes','out_tcp_payload','in_tcp_payload',
         'conn_p50_ms','conn_p95_ms','short_le_1000ms','throughput','op_p95_ms',
         'late_p95_ms','deadline_miss','strace_connect','matched_server_ports','dropped']
profiles=[]
for (mode,ver,rate),g in sorted(groups.items()):
    p=dict(mode=mode,version=ver,rate=rate,n=len(g),
           clean_runs=sum(x.get('evidence_ok') is True for x in g) if mode=='trace' else '')
    for key in metrics:
        vals=[x[key] for x in g if x.get(key) is not None]
        if vals:
            p[key+'_median']=round(statistics.median(vals),3)
            p[key+'_min']=min(vals); p[key+'_max']=max(vals)
    profiles.append(p)
keys=list(dict.fromkeys(k for r in profiles for k in r))
with open('results/profiles.csv','w') as f:
    w=csv.DictWriter(f,fieldnames=keys); w.writeheader(); w.writerows(profiles)
print('mode  ver  rate  n  clean  C/s      C/op     ops/s    p95_ms')
for p in profiles:
    print(' '.join(str(p.get(k,'-')).ljust(n) for k,n in
          [('mode',5),('version',4),('rate',5),('n',3),('clean_runs',6),
           ('connections_per_s_median',8),('connections_per_op_median',8),
           ('throughput_median',8),('op_p95_ms_median',8)]))
