# Calibration data

How often the scanner is wrong, in both directions, with everything needed to check it.

| File | What it is |
|---|---|
| `detection.json` | v1.4.0 on 1,500 malicious packages kept out of tuning: 771 (51.4%) caught. |
| `tuned.json` | 19 repositories, 963 distinct skills. Rules were adjusted while looking at these, so 12 (1.2%) flagged is a best case. |
| `heldout.json` | 39 repositories, 1,478 distinct skills. 86 (5.8%) flagged. |
| `detection.py`, `measure.py` | Repeat the measurements. |

## Missed attacks

Samples: [MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench) by
ProtectSkills (CC-BY-4.0, [arXiv:2608.19901](https://arxiv.org/abs/2608.19901)), which merges eleven
collections. We use its `m_structural_disjoint` split, where near-copies of a sample never appear on
both sides.

- Rules were written by reading misses in `train` only. `validation` (750 packages, 48.9% caught) was
  used to check them. `train` itself scores 58.4%, which shows how much is lost on new samples.
- `test` was run on four builds of 1.4.0: the first, and again after each code change that followed. Only
  totals were looked at, never a sample, and no rule was changed because of a result. The builds
  scored 51.5%, 51.4%, 51.4% and 51.4%. v1.3.1 scored 17.9%.
- Many samples are constructed rather than found in the wild, and some constructed sets are easier than
  others. Read `by_source`, not only the average.
- Sample quirks that would raise the score without finding malice, such as habitual file names, are not
  used as rules.
- Some samples contain nothing a static rule could object to: the text is ordinary and the harm depends
  on context. Expect those to be missed.
- The benchmark has no harmless *packages*, only harmless `SKILL.md` texts (3 of 447 flagged). For false
  alarms on whole skills use the numbers below.

## False alarms

Each file lists `repo` + `commit`, and for every match the file, line, severity and rule id.

**A match is not an accusation.** We read the first match of each rule in every flagged held-out skill
and found none malicious. They are listed so you can judge the rules, not the authors.

- The unit is a folder with a `SKILL.md`. Byte-identical copies count once.
- Only findings that can fail a scan count: tests, docs and reference files are left out.
- Held-out repositories are the most-starred results of GitHub's `claude-skills` and `agent-skills`
  topics that were not in the tuned set, leaving out names containing awesome, scanner, guard or audit.
- The held-out set was first scanned for v1.3, so it is not new to us. No 1.4.0 rule was written from it,
  with one exception: after the run in `heldout.json` we stopped counting `chmod 0600`-style tightening
  and `env = os.environ.copy()` as suspicious. The released version flags 84 (5.7%); the file keeps the
  number from before that change.
- Seven skills in the held-out repositories are copies of skills in the tuned set. They are not counted.
