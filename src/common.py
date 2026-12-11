import argparse, http.client, json, os, time

def emit(**fields):
    print(json.dumps(dict(ts=time.time(), pid=os.getpid(), **fields)),
          flush=True)

def request(path, run, op, seq):
    conn = http.client.HTTPConnection('127.0.0.1', 18087, timeout=1)
    t = time.monotonic()
    ok = False
    try:
        conn.request('GET', f'{path}?run={run}&op={op}&seq={seq}',
                     headers={'Connection': 'close'})
        response = conn.getresponse()
        body = response.read()
        expected = b'RESULT-087A\n' if path == '/work' else b'OK\n'
        ok = response.status == 200 and body == expected
        emit(event='request', path=path, op=op, seq=seq,
             ok=ok, status=response.status, body_bytes=len(body),
             ms=1000*(time.monotonic()-t))
    except (OSError, http.client.HTTPException) as e:
        emit(event='request', path=path, op=op, seq=seq, ok=False,
             error=repr(e), body_bytes=0, ms=1000*(time.monotonic()-t))
    finally:
        conn.close()
    return ok

def run(version, extra):
    p = argparse.ArgumentParser()
    p.add_argument('--rate', type=int, choices=[1, 2, 6], required=True)
    p.add_argument('--seconds', type=int, default=10, choices=[2, 10])
    p.add_argument('--run', required=True)
    a = p.parse_args()
    if not a.run.replace('_', '').isalnum():
        p.error('run must contain letters, numbers or underscores')
    emit(event='start', version=version, rate=a.rate,
         seconds=a.seconds, run=a.run, extra=extra)
    start = time.monotonic()
    planned = a.rate*a.seconds
    for i in range(1, planned+1):
        due = start+(i-1)/a.rate
        time.sleep(max(0, due-time.monotonic()))
        t = time.monotonic()
        work_ok = request('/work', a.run, i, 0)
        checks = [request('/check', a.run, i, j+1) for j in range(extra)]
        finish = time.monotonic()
        emit(event='operation', op=i, ok=work_ok,
             all_ok=work_ok and all(checks), ms=1000*(finish-t),
             late_ms=1000*max(0,t-due),
             deadline_miss=finish > due+1/a.rate)
    time.sleep(max(0, start+a.seconds-time.monotonic()))
    emit(event='end', elapsed_s=time.monotonic()-start, planned=planned)
