"""Conventions of omega/playbooks and of the `omega.playbook` link of every rule. Usage: python3 playbooks.py [pack ...]
Called by lint.py. See omega/playbooks/README.md for the format."""
import os, re, sys, yaml
import lib

PB = os.path.join(lib.ROOT, 'omega', 'playbooks')
PHASES = ['qualify', 'scope', 'contain', 'eradicate', 'recover', 'close']
ACTION_PHASES = {'contain', 'eradicate', 'recover', 'close'}
VERDICTS = {'false_positive', 'benign_true_positive'}
PLACE = re.compile(r'\{\{\s*([^}]+?)\s*\}\}')
WHEN = re.compile(r'^(alert|now)([+-]\d+[smhd])?$|^\d{4}-\d\d-\d\d')
# Playbooks are read at three in the morning: short. Limits in characters (steps: count).
MAX = {'summary': 170, 'title': 60, 'manual': 260, 'decide': 120, 'condition': 130, 'input': 70}
MAX_STEPS = 8
NO_DOCS = {'risk', 'baseline', 'log_loss', 'flatline', 'outlier', 'beacon'}  # the alert carries no event of the cases


def flat(d, p=''):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from flat(v, f'{p}{k}.')
        else:
            yield p + k


def flat_keys(q):
    return [] if q is None else q if isinstance(q, list) else [q]


def walk(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from walk(v)
    elif isinstance(x, list):
        for v in x:
            yield from walk(v)


def check(packs, strict=True):
    """Returns the list of error strings."""
    errs = []
    cat = yaml.safe_load(open(os.path.join(PB, 'actions.yaml')))
    actions, tools = cat['actions'], cat['tools']
    for n, a in actions.items():
        if a.get('risk') not in ('write', 'destructive') or a.get('approval') not in ('none', 'analyst', 'two_person'):
            errs.append(f'actions.yaml: {n}: risk and approval are required')
        rb = a.get('rollback')
        if rb and rb not in actions:
            errs.append(f'actions.yaml: {n}: rollback {rb} is not an action')
        if not rb and not a.get('rollback_reason'):
            errs.append(f'actions.yaml: {n}: no rollback and no rollback_reason')
    rules = {}  # playbook id -> [(rule name, rule, pack)]
    for pack in packs:
        prefix = lib.PREFIX[pack]
        for f in lib.rule_files(os.path.join(lib.PACKS, pack)):
            r, _ = lib.load(f)
            pid = (r.get('omega') or {}).get('playbook')
            rel = os.path.relpath(f, lib.ROOT)
            if not pid:
                errs.append(f'{rel}: omega.playbook missing')
            elif not os.path.exists(os.path.join(PB, pack, pid + '.yaml')):
                errs.append(f'{rel}: omega.playbook {pid} has no file in omega/playbooks/{pack}/')
            else:
                rules.setdefault(pid, []).append((r['name'], r, pack))
    for pack in packs:
        prefix = lib.PREFIX[pack]
        d = os.path.join(PB, pack)
        for fn in sorted(os.listdir(d)):
            if not fn.endswith('.yaml'):
                continue
            stem, rel = fn[:-5], os.path.join('omega', 'playbooks', pack, fn)
            e = lambda m: errs.append(f'{rel}: {m}')
            if not re.fullmatch(rf'omega-playbook-{prefix}(-[a-z0-9]+){{1,}}', stem):
                e(f'name must look like omega-playbook-{prefix}-<family> (lowercase, digits, dashes)')
            try:
                p = yaml.safe_load(open(os.path.join(d, fn)))
            except Exception as x:
                e(f'cannot load: {x}')
                continue
            if p.get('id') != stem:
                e(f'id {p.get("id")!r} must equal the file name {stem!r}')
            for k in ('title', 'summary'):
                if not isinstance(p.get(k), str) or not p[k].strip():
                    e(f'{k} missing or empty')
                elif len(p[k]) > MAX[k if k in MAX else 'summary']:
                    e(f'{k} is {len(p[k])} characters, at most {MAX[k]}')
            if not isinstance(p.get('mitre_attack'), list) or not p['mitre_attack']:
                e('mitre_attack must be a non-empty list')
            inputs = p.get('inputs')
            if not isinstance(inputs, dict) or not inputs:
                e('inputs must map ECS field names to {description, required}')
                inputs = {}
            for k, v in inputs.items():
                if not isinstance(v, dict) or not v.get('description'):
                    e(f'inputs.{k} needs a description')
                elif len(v['description']) > MAX['input']:
                    e(f'inputs.{k}: description is {len(v["description"])} characters, at most {MAX["input"]}')
                elif set(v) - {'description', 'required'}:
                    e(f'inputs.{k} has keys {sorted(set(v) - {"description", "required"})}: a comma in an inline mapping splits the text, quote it')
            if stem not in rules:
                e('no rule points to this playbook (omega.playbook)')
            esc = p.get('escalate_if')
            if not isinstance(esc, list) or not esc or not all(isinstance(x, str) and x.strip() for x in esc):
                e('escalate_if must be a non-empty list of conditions')
            elif len(esc) > 3 or any(len(x) > MAX['condition'] for x in esc):
                e(f'escalate_if: at most 3 conditions of {MAX["condition"]} characters')
            cl = p.get('close_if')
            if not isinstance(cl, list) or not cl:
                e('close_if must be a non-empty list of {when, verdict}')
            else:
                if len(cl) > 3:
                    e('close_if: at most 3 conditions')
                for c in cl:
                    if isinstance(c, dict) and len(str(c.get('when', ''))) > MAX['condition']:
                        e(f'close_if: a condition is longer than {MAX["condition"]} characters')
                    if not isinstance(c, dict) or set(c) != {'when', 'verdict'} or c.get('verdict') not in VERDICTS:
                        e(f'close_if entries are {{when, verdict: {"|".join(sorted(VERDICTS))}}}')
            steps = p.get('steps')
            if not isinstance(steps, list) or not 3 <= len(steps) <= MAX_STEPS:
                e(f'steps must be a list of 3 to {MAX_STEPS} steps')
                continue
            ids, last, n_tool = set(), -1, 0
            if steps[0].get('phase') != 'qualify':
                e('the first step is in phase qualify')
            for i, s in enumerate(steps):
                w = f'steps[{i}] ({s.get("id")})'
                if not re.fullmatch(r'[a-z0-9]+(-[a-z0-9]+)*', str(s.get('id', ''))):
                    e(f'{w}: id must be kebab-case')
                if s.get('id') in ids:
                    e(f'{w}: duplicate id')
                ids.add(s.get('id'))
                ph = s.get('phase')
                if ph not in PHASES:
                    e(f'{w}: phase must be one of {PHASES}')
                elif PHASES.index(ph) < last:
                    e(f'{w}: phases must not go back ({ph} after {PHASES[last]})')
                else:
                    last = PHASES.index(ph)
                for k in ('title', 'manual'):
                    if not isinstance(s.get(k), str) or not s[k].strip():
                        e(f'{w}: {k} is required (the step must be doable by hand)')
                    elif len(s[k]) > MAX[k]:
                        e(f'{w}: {k} is {len(s[k])} characters, at most {MAX[k]}')
                if s.get('decide') and len(s['decide']) > MAX['decide']:
                    e(f'{w}: decide is {len(s["decide"])} characters, at most {MAX["decide"]}')
                if s.get('tool') and s.get('action'):
                    e(f'{w}: tool and action are exclusive')
                args = s.get('args')
                if s.get('tool'):
                    n_tool += 1
                    t = tools.get(s['tool'])
                    if not t:
                        e(f'{w}: unknown tool {s["tool"]} (known: {", ".join(tools)})')
                    else:
                        a = args or {}
                        for k in t['required']:
                            if k not in a:
                                e(f'{w}: tool {s["tool"]} needs arg {k}')
                        if 'index' in a:
                            e(f'{w}: no index arg: index names are deployment specific, the tool reads the rule\'s own indices')
                        for k in a:
                            if k not in t['allowed']:
                                e(f'{w}: tool {s["tool"]} has no arg {k} (allowed: {", ".join(t["allowed"])})')
                        for k in ('from', 'to'):
                            if k in a and not WHEN.match(str(a[k])):
                                e(f'{w}: {k}: {a[k]!r} is not alert[+-N{{s,m,h,d}}], now[+-N...] or an ISO date')
                elif s.get('action'):
                    a = actions.get(s['action'])
                    if not a:
                        e(f'{w}: unknown action {s["action"]}')
                    else:
                        if ph not in ACTION_PHASES:
                            e(f'{w}: an action runs in {sorted(ACTION_PHASES)}, not {ph}')
                        for k in (args or {}):
                            if k not in a['params']:
                                e(f'{w}: action {s["action"]} has no param {k} (params: {", ".join(a["params"])})')
                elif args:
                    e(f'{w}: args without tool or action')
                for t in walk([s.get('title'), s.get('manual'), s.get('decide'), args]):
                    for m in PLACE.findall(t):
                        if m not in inputs:
                            e(f'{w}: {{{{{m}}}}} is not declared in inputs')
            if n_tool == 0:
                e('no step calls a tool: add at least one search_logs / aggregate_logs / reputation step so an AI can run it')
            if not any(s.get('phase') in ('contain', 'close') for s in steps):
                e('no contain or close step')
            for k, v in inputs.items():  # a required input must exist in the alerts of every rule that uses the playbook
                if not isinstance(v, dict) or not v.get('required'):
                    continue
                for name, r, _ in rules.get(stem, []):
                    if r.get('type') in NO_DOCS:
                        continue
                    cf = os.path.join(lib.CASES, name + '.yaml')
                    if not os.path.exists(cf):
                        continue
                    docs = yaml.safe_load(open(cf)).get('docs', [])
                    fields = {x for d in docs if d.get('match') for x in flat(d['doc'])}
                    fields |= set((r.get('risk_objects') or {}).values()) | set(flat_keys(r.get('query_key'))) | set(r.get('compound_query_key') or [])
                    if k not in fields:
                        e(f'inputs.{k} is required but never in the matching case documents of {name}')
    return errs


if __name__ == '__main__':
    packs = [a for a in sys.argv[1:] if not a.startswith('--')] or [p for p in lib.PREFIX if os.path.isdir(os.path.join(PB, p))]
    errs = check(packs)
    for m in errs:
        print('ERROR', m)
    print(f'playbooks: {len(errs)} error(s)')
    sys.exit(1 if errs else 0)
