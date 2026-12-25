# Calibration data

How often the scanner raises HIGH or CRITICAL on published agent skills, with everything needed to check it.

| File | What it is |
|---|---|
| `tuned.json` | 19 repositories, 963 distinct skills. Rules were adjusted while looking at these, so 23 (2.4%) flagged is a best case. |
| `heldout.json` | 39 repositories, 1,478 distinct skills, first scanned after the rules were frozen. 81 (5.5%) flagged. |
| `measure.py` | Clones each repository at the recorded commit and repeats the measurement. |

Each file lists `repo` + `commit`, and for every match the file, line, severity and rule id.

**A match is not an accusation.** We read the first match of each rule in every flagged held-out skill
and found none malicious. They are listed so you can judge the rules, not the authors.

Details that affect the numbers:

- The unit is a folder with a `SKILL.md`. Byte-identical copies count once.
- Only findings that can fail a scan count: tests, docs and reference files are left out.
- Held-out repositories are the most-starred results of GitHub's `claude-skills` and `agent-skills`
  topics that were not in the tuned set, leaving out names containing awesome, scanner, guard or audit.
- Seven skills in the held-out repositories are copies of skills in the tuned set. They are not counted.
- One bug found in the held-out run was fixed afterwards (`retrieval(requirements` matched the
  `eval(require` signature). `heldout.json` keeps the number from before that fix.
- These are popular, presumably honest skills, so this measures false alarms only. It says nothing
  about how many malicious skills are caught.
