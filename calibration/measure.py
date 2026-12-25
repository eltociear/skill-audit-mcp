#!/usr/bin/env python3
"""Measure how often the scanner raises HIGH or CRITICAL on published agent skills.

  python3 calibration/measure.py calibration/tuned.json   ~/corpora/tuned     # re-run a set
  python3 calibration/measure.py --new REPOS.txt out.json ~/corpora/new       # start one
  ... --not-in calibration/tuned.json ~/corpora/tuned                         # skip skills copied from that set

A set file lists every repository with the commit that was scanned. Missing checkouts are cloned
at that commit. The unit is one skill: a folder with a SKILL.md, scanned the way cli.py scans it,
with nested skills counted on their own. Skills whose files are byte-identical count once.
"""
import hashlib
import json
import multiprocessing
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import cli  # noqa: E402


def git(*args, cwd=None):
    return subprocess.run(('git',) + args, cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


def checkout(base, repo, commit):
    d = os.path.join(base, repo.replace('/', '_'))
    if not os.path.isdir(d):
        os.makedirs(d)
        git('init', '-q', cwd=d)
        git('fetch', '-q', '--depth', '1', 'https://github.com/%s.git' % repo, commit or 'HEAD', cwd=d)
        git('checkout', '-q', 'FETCH_HEAD', cwd=d)
    head = git('rev-parse', 'HEAD', cwd=d)
    if commit and head != commit:
        raise SystemExit('%s is at %s, expected %s' % (d, head, commit))
    return d, head


def find_skills(top):
    for root, dirs, files in os.walk(top):
        dirs[:] = [d for d in dirs if d not in ('.git', 'node_modules')]
        if 'SKILL.md' in files and not os.path.islink(os.path.join(root, 'SKILL.md')):
            yield root


def scan_skill(job):
    top, skill = job
    digest = hashlib.sha256()
    nested = [s for s in find_skills(skill) if s != skill]
    for root, dirs, files in os.walk(skill):
        dirs.sort()
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in nested and d != '.git']
        for f in sorted(files):
            p = os.path.join(root, f)
            if os.path.isfile(p) and os.path.getsize(p) < 5_000_000:
                digest.update(os.path.relpath(p, skill).encode('utf-8', 'replace'))
                with open(p, 'rb') as fh:
                    digest.update(fh.read())
    hits = []
    for r in cli.scan_directory(skill)[0]:
        if r['file_context'] != 'production' or any(r['file'].startswith(n + os.sep) for n in nested):
            continue
        hits += [{'file': os.path.relpath(r['file'], top), 'line': f['line'], 'severity': f['severity'],
                  'rule': f['id']} for f in r['findings'] if f['severity'] in ('CRITICAL', 'HIGH')]
    return digest.hexdigest(), os.path.relpath(skill, top), hits


def jobs_for(repos, base):
    base = os.path.expanduser(base)
    jobs, tops = [], {}
    for r in repos:
        top, r['commit'] = checkout(base, r['repo'], r['commit'])
        tops[top] = r['repo']
        jobs += [(top, s) for s in find_skills(top)]
    return jobs, tops


def main(argv):
    exclude = []
    if '--not-in' in argv:
        i = argv.index('--not-in')
        with open(argv[i + 1]) as f:
            exclude = jobs_for(json.load(f)['repos'], argv[i + 2])[0]
        argv = argv[:i] + argv[i + 3:]
    if argv[:1] == ['--new']:
        with open(argv[1]) as f:
            repos = [{'repo': x.strip(), 'commit': None} for x in f if x.strip()]
        out, base = argv[2], argv[3]
    else:
        out, base = argv
        with open(out) as f:
            repos = json.load(f)['repos']
    jobs, tops = jobs_for(repos, base)
    with multiprocessing.Pool(min(8, os.cpu_count() or 2)) as pool:
        rows = pool.map(scan_skill, jobs, chunksize=8)
        excluded = {digest for digest, _, _ in pool.map(scan_skill, exclude, chunksize=8)}
    seen, flagged, rules, total = set(), [], {}, 0
    for (top, _), (digest, skill, hits) in zip(jobs, rows):
        if digest in seen or digest in excluded:
            continue
        seen.add(digest)
        total += 1
        if hits:
            flagged.append({'repo': tops[top], 'skill': skill, 'hits': hits})
            for rule in {h['rule'] for h in hits}:
                rules[rule] = rules.get(rule, 0) + 1
    result = {'engine': cli.VERSION, 'skills_found': len(jobs), 'skills_unique': total,
              'flagged': len(flagged), 'flagged_pct': round(100 * len(flagged) / max(total, 1), 2),
              'skills_per_rule': dict(sorted(rules.items(), key=lambda x: -x[1])),
              'repos': repos, 'matches': flagged}
    with open(out, 'w') as f:
        json.dump(result, f, indent=1)
        f.write('\n')
    print({k: v for k, v in result.items() if k not in ('repos', 'matches')})


if __name__ == '__main__':
    main(sys.argv[1:])
