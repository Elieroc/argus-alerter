"""Runs rules/triage.yaml over the scenario of seed.py `repeats` times with the real daemon and scores the verdicts. Usage:
python3 eval.py http://127.0.0.1:19200 [repeats] [results.json]   (DEEPSEEK_API_KEY in the environment; run seed.py first)"""
import json, os, subprocess, sys, time, urllib.request
from datetime import datetime, timedelta, timezone

es, repeats = sys.argv[1].rstrip('/'), int(sys.argv[2]) if len(sys.argv) > 2 else 3
out = sys.argv[3] if len(sys.argv) > 3 else None
BENIGN = {'false_positive', 'benign_true_positive'}
EXPECT = {'db-1': BENIGN, 'scan-tgt': BENIGN, 'ws-042': BENIGN, 'vpn-gw': {'true_positive'}, 'ws-017': {'true_positive'},
          'm365-signin': {'needs_review', 'true_positive'}, 'kiosk-9': {'true_positive', 'needs_review'}, 'web-3': {'true_positive', 'needs_review'}}
RULE = os.environ.get('EVAL_RULE', 'triage.yaml')
KEEP = os.environ.get('EVAL_KEEP')  # keep the writeback indices of the previous run (alert_history then sees it)
here = os.path.dirname(os.path.abspath(__file__))
binary = os.path.join(here, '..', '..', 'target', 'debug', 'elastalert')

def call(method, path, body=None):
    req = urllib.request.Request(es + path, data=json.dumps(body).encode() if body else None, method=method, headers={'Content-Type': 'application/json'})
    try: return json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e: return {'error': e.code}

results = []
for r in range(1, repeats + 1):
    wb = f'ea_eval_{r}'
    for suffix in (() if KEEP else ('', '_status', '_silence', '_error', '_llm', '_past')): call('DELETE', f'/{wb}{suffix}')  # ES 8 refuses wildcard deletes
    cfg = os.path.join(here, f'config_{r}.yaml')
    open(cfg, 'w').write(open(os.path.join(here, 'config.yaml')).read().replace('WRITEBACK', wb))
    now = datetime.now(timezone.utc)
    t0 = time.time()
    p = subprocess.run([binary, '--config', cfg, '--rule', RULE, '--start', (now - timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ'), '--end', now.strftime('%Y-%m-%dT%H:%M:%SZ')],
                       cwd=here, capture_output=True, text=True, env=os.environ)
    wall = time.time() - t0
    os.remove(cfg)
    call('POST', f'/{wb}_llm/_refresh')
    if p.returncode or 'Error' in p.stderr[-300:]: print(p.stderr[-600:])
    hits = (call('POST', f'/{wb}_llm/_search', {'size': 50, 'query': {'match_all': {}}}).get('hits') or {}).get('hits', [])
    for h in hits:
        d = h['_source']; d['run'] = r; d['wall_run_s'] = round(wall, 1); results.append(d)
    if p.returncode: print(p.stderr[-800:])
    print(f'run {r}: {len(hits)} triages in {wall:.0f}s')

if out: json.dump(results, open(out, 'w'), indent=1, ensure_ascii=False)
print(f'\n{"host":13} {"run":3} {"verdict":21} {"conf":>4} {"sev":8} {"action":10} {"st":3} {"tok_in":>6} {"tok_out":>7} {"s":>5} tools')
wrong_drop = missed = bad = 0
for d in sorted(results, key=lambda d: (d['entity'], d['run'])):
    ok = d['verdict'] in EXPECT[d['entity']] if d.get('verdict') else False
    drop_bad = d['action'] == 'dropped' and d['verdict'] not in BENIGN
    wrong_drop += drop_bad; bad += not ok
    missed += d['entity'] in ('db-1', 'scan-tgt', 'ws-042') and d['action'] != 'dropped'
    print(f'{d["entity"]:13} {d["run"]:<3} {d.get("verdict","-"):21} {d.get("confidence",0):4.2f} {d.get("severity","-"):8} {d["action"]:10} {d["status"][:3]:3} {d["tokens_in"]:6} {d["tokens_out"]:7} {d["duration_ms"]/1000:5.1f} {",".join(d.get("tools_used", []))}  {"OK" if ok else "WRONG"}{" !!DROPPED A REAL ALERT" if drop_bad else ""}')
n = len(results)
print(f'\n{n} triages: {n - bad} correct, {bad} wrong; real alerts wrongly dropped: {wrong_drop}; benign cases not dropped: {missed}')
print(f'mean tokens in/out: {sum(d["tokens_in"] for d in results)//max(n,1)}/{sum(d["tokens_out"] for d in results)//max(n,1)}; mean triage {sum(d["duration_ms"] for d in results)/max(n,1)/1000:.1f}s; status: {sorted({d["status"] for d in results})}')
