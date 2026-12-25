#!/usr/bin/env python3
"""Detection rate on MaliciousSkillBench (ProtectSkills, CC-BY-4.0, arXiv:2608.19901).

    pip install pyarrow
    python3 calibration/detection.py DATA_DIR test [--json out.json]

DATA_DIR holds the dataset's primary.parquet, m_structural_disjoint.csv, package_manifest.csv and
packages/*.tar.gz. The packages are real and synthetic MALWARE: they are read from the archives in
memory, never unpacked to disk and never run.

A package counts as caught when any production file has a HIGH or CRITICAL finding, which is what
makes the scanner exit 1 by default. Benign samples exist only as SKILL.md text.
"""
import argparse
import collections
import csv
import json
import multiprocessing
import os
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import cli  # noqa: E402
import scanner  # noqa: E402


def rules_hit(files):
    out = set()
    for rel, data in files:
        base = os.path.basename(rel).lower()
        if os.path.splitext(base)[1] not in cli.SCAN_EXTENSIONS and base not in cli.SCAN_FILENAMES:
            continue
        r = cli.scan_text(data[:1000000].decode('utf-8', 'ignore'), rel, True)
        out |= {f['id'] for f in r['findings'] if f['severity'] in ('HIGH', 'CRITICAL')
                and (r['file_context'] == 'production' or f['id'] == 'hidden_unicode')}
    return out


def one(item):
    return item[0], sorted(rules_hit(item[1]))


def packages(data, wanted):
    """{benchmark_id: [(path, bytes)]}, read from the archives without extracting them."""
    by = collections.defaultdict(dict)
    with open(os.path.join(data, 'package_manifest.csv'), encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f):
            if r['benchmark_id'] in wanted:
                by[r['package_archive']][r['package_relative_path'].rstrip('/')] = r['benchmark_id']
    out = collections.defaultdict(list)
    for archive, paths in by.items():
        with tarfile.open(os.path.join(data, 'packages', archive)) as tar:
            for m in tar:
                if not m.isreg() or m.size > 5000000:
                    continue
                parts = m.name.lstrip('./').split('/')
                for k in range(len(parts), 0, -1):
                    bid = paths.get('/'.join(parts[:k]))
                    if bid:
                        out[bid].append(('/'.join(parts[k:]) or 'SKILL.md', tar.extractfile(m).read()))
                        break
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('data')
    ap.add_argument('split', choices=['train', 'validation', 'test'])
    ap.add_argument('--json')
    ap.add_argument('--jobs', type=int, default=max(1, (os.cpu_count() or 2) - 2))
    a = ap.parse_args()
    import pyarrow.parquet as pq
    csv.field_size_limit(10 ** 9)
    with open(os.path.join(a.data, 'm_structural_disjoint.csv'), encoding='utf-8', newline='') as f:
        ids = {r['benchmark_id'] for r in csv.DictReader(f) if r['split'] == a.split}
    rows = [r for r in pq.read_table(os.path.join(a.data, 'primary.parquet'), columns=[
        'benchmark_id', 'label', 'skill_text', 'source_id']).to_pylist() if r['benchmark_id'] in ids]
    source = {r['benchmark_id']: r['source_id'] for r in rows}
    bad = packages(a.data, {r['benchmark_id'] for r in rows if int(r['label'])})
    good = [(r['benchmark_id'], [('SKILL.md', (r['skill_text'] or '').encode())]) for r in rows if not int(r['label'])]
    with multiprocessing.Pool(a.jobs) as pool:
        caught = pool.map(one, sorted(bad.items()), chunksize=16)
        alarms = pool.map(one, good, chunksize=16)
    per = collections.defaultdict(lambda: [0, 0])
    for bid, hit in caught:
        per[source[bid]][0] += bool(hit)
        per[source[bid]][1] += 1
    n, k, fp = len(caught), sum(bool(h) for _, h in caught), sum(bool(h) for _, h in alarms)
    out = {'engine': scanner.VERSION, 'split': a.split, 'malicious_packages': n, 'caught': k,
           'caught_pct': round(100 * k / n, 1), 'benign_texts': len(alarms), 'benign_flagged': fp,
           'benign_flagged_pct': round(100 * fp / len(alarms), 1),
           'by_source': {s: '%d/%d' % tuple(v) for s, v in sorted(per.items(), key=lambda x: -x[1][1])},
           'packages_per_rule': dict(collections.Counter(r for _, h in caught for r in h).most_common())}
    text = json.dumps(out, indent=2) + '\n'
    if a.json:
        with open(a.json, 'w') as f:
            f.write(text)
    print(text, end='')


if __name__ == '__main__':
    main()
