#!/usr/bin/env python3
"""Recalculate archived metrics without modifying evidence. Optional fresh TShark extraction."""
import argparse
import contextlib
import importlib.util
import io
import csv
import json
import shutil
import statistics as st
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--out', required=True, type=Path, help='New output directory')
parser.add_argument('--pcap', action='store_true', help='Extract fields again from the original PCAP with tshark')
args = parser.parse_args()
if args.pcap and not shutil.which('tshark'):
    parser.error('tshark is required for --pcap')
args.out.mkdir(parents=True, exist_ok=False)
spec = importlib.util.spec_from_file_location('archived_analyze', ROOT/'src/analyze.py')
module = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(module)
metrics = []
checks = []
source_dirs = sorted(p for p in (ROOT/'results').iterdir() if p.is_dir())
if len(source_dirs) != 36:
    raise SystemExit(f'Expected 36 runs, found {len(source_dirs)}')
fields = ['frame.time_epoch','tcp.stream','ip.src','ip.dst','tcp.srcport','tcp.dstport',
          'tcp.flags.syn','tcp.flags.ack','tcp.flags.fin','tcp.flags.reset','ip.len','tcp.len']
with tempfile.TemporaryDirectory(prefix='dz087a-recalc-') as td:
    for src in source_dirs:
        d = Path(td)/src.name
        shutil.copytree(src,d)
        before = json.loads((src/'metrics.json').read_text())
        if args.pcap and before['mode'] == 'trace':
            cmd = ['tshark','-n','-r',str(d/'traffic.pcap'),'-Y','ip && tcp.port == 18087',
                   '-T','fields','-E','header=y','-E','separator=/t','-E','occurrence=f']
            for field in fields:
                cmd += ['-e',field]
            with (d/'packets.tsv').open('wb') as out:
                subprocess.run(cmd,stdout=out,check=True)
        with contextlib.redirect_stdout(io.StringIO()):
            module.analyze(d)
        after = json.loads((d/'metrics.json').read_text())
        differences = {k:(before.get(k),after.get(k)) for k in before.keys()|after.keys()
                       if before.get(k)!=after.get(k)}
        if differences:
            raise SystemExit(f'{src.name}: discrepancies: {differences}')
        if after['mode']=='trace' and not after['evidence_ok']:
            raise SystemExit(f'{src.name}: invalid capture included')
        checks.append(f'{src.name}: all metrics match')
        metrics.append(after)
groups=defaultdict(list)
for r in metrics:
    groups[r['mode'],r['version'],r['rate']].append(r)
if len(groups)!=12 or any(len(g)!=3 for g in groups.values()):
    raise SystemExit('Incorrect experimental matrix')
keys=['planned','completed','full_success','request_errors','work','checks','server_work','server_checks',
      'response_body_bytes','seconds','throughput','op_p50_ms','op_p95_ms','late_p95_ms','deadline_miss',
      'connections','synack','duration_observed','short_le_1000ms','conn_p50_ms','conn_p95_ms',
      'out_ip_bytes','in_ip_bytes','out_tcp_payload','in_tcp_payload','connections_per_s','connections_per_op',
      'strace_connect','matched_server_ports','dropped','streams_without_syn']
with (args.out/'statistics.csv').open('w',newline='',encoding='utf-8') as f:
    w=csv.writer(f); w.writerow(['mode','version','rate','metric','n','mean','median','sample_sd','min','max','cv_percent'])
    for (mode,version,rate),g in sorted(groups.items()):
        for k in keys:
            vals=[x[k] for x in g if x.get(k) is not None]
            if not vals: continue
            m=st.mean(vals); sd=st.stdev(vals) if len(vals)>1 else None
            w.writerow([mode,version,rate,k,len(vals),m,st.median(vals),sd,min(vals),max(vals),
                        100*sd/m if sd is not None and m!=0 else ''])
base,load,update,both=[st.median(x['connections'] for x in groups['trace',v,r])
                       for v,r in [('v1',2),('v1',6),('v2',2),('v2',6)]]
passes=sum(x['completed']==x['planned']==x['full_success'] and x['request_errors']==0 and x['deadline_miss']==0
           and x['throughput']>=0.95*x['rate'] and x['op_p95_ms']<=100
           for x in metrics if x['mode']=='perf')
correct=sum((x['connections_per_op']>1.5)==(x['version']=='v2') for x in metrics if x['mode']=='trace')
(args.out/'causes.txt').write_text(f'C00={base} C10={load} C01={update} C11={both}\n'
 f'load={load-base}; update={update-base}; interaction={both-load-update+base}; total={both-base}\n'
 f'K>1.5 correct={correct}/18; perf criteria={passes}/18\n',encoding='utf-8')
checks += ['36/36 metrics files match; 18/18 trace runs valid',
           'Source: archived JSONL, strace and '+('freshly extracted PCAP fields' if args.pcap else 'archived packets.tsv'),
           'Pilot and rejected runs excluded from statistics.']
(args.out/'check.txt').write_text('\n'.join(checks)+'\n',encoding='utf-8')
print('\n'.join(checks[-3:]))
