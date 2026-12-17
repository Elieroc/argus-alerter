"""Writes `omega.playbook` into rule files, keeping the file as text. Usage: python3 set_playbook.py [--partial] <pack> map.yaml
map.yaml: {omega-playbook-<pack>-<family>: [rule name, ...]}. Every rule of the pack must end up in exactly one family (--partial: only the rules of the map are written)."""
import os, re, sys, yaml
import lib

partial = '--partial' in sys.argv
args = [a for a in sys.argv[1:] if not a.startswith('--')]
pack, mp = args[0], yaml.safe_load(open(args[1]))
files = {os.path.basename(f)[:-5]: f for f in lib.rule_files(os.path.join(lib.PACKS, pack))}
seen = {}
for pid, names in mp.items():
    for n in names:
        if n not in files:
            sys.exit(f'{pid}: no rule {n} in {pack}')
        if n in seen:
            sys.exit(f'{n} is in {seen[n]} and {pid}')
        seen[n] = pid
missing = sorted(set(files) - set(seen))
if missing and not partial:
    sys.exit(f'{len(missing)} rule(s) without a playbook: {", ".join(missing[:10])}')
for n, pid in seen.items():
    f = files[n]
    lines = open(f).read().split('\n')
    i = next(i for i, l in enumerate(lines) if l == 'omega:')
    lines = [l for j, l in enumerate(lines) if not (j > i and l.startswith('  playbook:'))]
    t = next(j for j in range(i + 1, len(lines)) if lines[j].startswith('  tier:'))
    lines.insert(t + 1, f'  playbook: {pid}')
    open(f, 'w').write('\n'.join(lines))
print(f'{len(seen)} rule(s) in {len(mp)} playbook(s)')
