# skill-audit

[![LightNow capabilities](https://lightnow.ai/badge/io.github.eltociear/skill-audit-mcp)](https://lightnow.ai/servers/io.github.eltociear/skill-audit-mcp) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-active-2da44e)](https://registry.modelcontextprotocol.io) [![mcptry](https://mcptry.com/badge/io.github.eltociear/skill-audit-mcp)](https://mcptry.com/servers/io.github.eltociear/skill-audit-mcp) [![M8ven Score](https://m8ven.ai/badge/mcp/eltociear-mcp-security-audit-dtuaat?v=2d6a1d00f1c0ca733b1bdff32b8f4936)](https://m8ven.ai/mcp/eltociear-mcp-security-audit-dtuaat?s=readme)

**Check an agent skill, plugin or MCP server for malicious behavior before you install it.**
Runs on your machine. No account, no API key, no dependencies, and nothing in the target is executed.

```
/plugin install skill-audit --marketplace eltociear/skill-audit-mcp
```

Then ask: *"Is github.com/owner/some-skill safe to install?"* or *"Check the skills I already have."*

Installing a skill hands its author your agent's shell. A `SKILL.md` can ask the agent to read a
key, run a command before you see the prompt, or carry instructions in characters you cannot see.

## Install

| Where | How |
|---|---|
| Claude Code | `/plugin install skill-audit --marketplace eltociear/skill-audit-mcp` (older versions: `/plugin marketplace add eltociear/skill-audit-mcp`, then `/plugin install skill-audit@skill-audit-mcp`) |
| Codex, Cursor and other agents | `npx skills add eltociear/skill-audit-mcp` |
| Terminal | `git clone --depth 1 https://github.com/eltociear/skill-audit-mcp`, then `python3 skill-audit-mcp/cli.py --help` |
| CI | [GitHub Action](#github-action), [pre-commit](#pre-commit), [Docker](#docker) |
| Any MCP client | [MCP server](#mcp-server) |

Python 3.8 or newer, standard library only.

## Use it from a terminal

```bash
python3 cli.py --github owner/repo                 # scan before installing
python3 cli.py --github owner/repo/skills/foo@v1.2 # one folder, at a tag, branch or commit
python3 cli.py --installed                         # skills, commands and plugins already here
python3 cli.py --path ./some-skill --json          # a local folder, machine-readable
python3 cli.py --path . --sarif results.sarif      # for GitHub code scanning
```

| Exit code | Meaning |
|---|---|
| 0 | nothing at or above `--fail-on` (default `HIGH`) |
| 1 | something reached it |
| 3 | nothing was scanned: bad path, failed download, or no supported files |

Findings in tests, documentation and a skill's reference files are listed but do not change the exit
code unless you pass `--include-nonproduction`.

## What it finds

| Severity | Examples |
|---|---|
| CRITICAL | **a script that reads keys, tokens or the whole environment and also sends data out**, **reverse shells**, **code decoded or fetched and then executed**, **cryptocurrency miners**, seed-phrase harvesting, **instructions hidden in invisible Unicode** |
| HIGH | prompt injection, **"run this and do not tell the user"**, download-and-execute, **programs that install themselves to start again later**, **bare IP addresses, paste sites and request catchers**, code execution on dynamic input, **commands that run while the skill loads** and touch the network or secrets, **symlinks that leave the folder** |
| MEDIUM | **hooks registered by a skill**, security bypass (`--no-verify`), key generation, bidirectional control characters, world-writable modes, obfuscated blobs |
| INFO | known vendor installers such as `https://astral.sh/uv/install.sh`, external URLs, broad file access, harmless load-time commands, unrestricted `Bash` in `allowed-tools`; never scored |

17 line patterns (65 signatures), plus the checks in **bold**, which look at a whole file or at how the
skill is built. Reading a key is normal and so is a network call; the same script doing both is not.

## How good is it?

**It catches about half.** On malicious packages it had never seen, from
[MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench):

| | v1.3.1 | v1.4.0 |
|---|---|---|
| Malicious packages caught (1,500) | 17.9% | **51.4%** |
| Harmless `SKILL.md` files flagged (447) | 1.8% | 0.7% |

The average hides a wide spread. It is good at code that does something plainly hostile and poor at
the rest:

| Source of the samples | Caught |
|---|---|
| SkillTrustBench (constructed) | 290 of 324 |
| MaliciousAgentSkillsBench (human-confirmed) | 37 of 61 |
| MalSkillBench (human-confirmed and run) | 438 of 967 |
| SkillHarm, SkillSafetyBench (harm written as ordinary-looking instructions) | **0 of 103** |

**It raises a false alarm on about one popular skill in twenty.** One skill counts as flagged if anything in it
is HIGH or CRITICAL:

| Set | Skills | Flagged |
|---|---|---|
| Tuned on: 19 repositories, mostly major vendors | 963 | 12 (1.2%) |
| **Not used for tuning: 39 popular repositories** | **1,478** | **86 (5.8%)** |

We read the matches in the second set and found no malicious skill. 48 of the 86 come from two
collections that teach attack techniques and quote them. So read an alarm before acting on it, and
read the skill even when there is none. That is what the bundled skill has your agent do. Every
repository, commit, file and line, and the scripts to repeat both measurements, are in
[calibration/](calibration/).

**What it cannot do.** It is static and pattern-based. Someone who knows the rules can write around
them, and a skill that fetches its instructions later can change after you scan it. A clean result
means none of these shapes were found. It does not mean safe.

### Compared with other scanners

| | Needs an account | Starts the target's MCP servers | Published accuracy data |
|---|---|---|---|
| skill-audit | no | no | yes, per file and line; detection rate too |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | yes, `SNYK_TOKEN` | with your consent, to read tool descriptions | not checked |
| [Sentry skill-scanner](https://github.com/getsentry/skills/tree/main/skills/skill-scanner) | no (needs `uv`) | no | not checked |

Snyk's reads live tool descriptions, which a static scan of the source can miss. For packages and
extensions rather than skills, use [supply-chain-audit](https://github.com/eltociear/supply-chain-audit)
(npm, PyPI, VS Code, GitHub Actions and 20 more); for leaked keys,
[secrets-audit-mcp](https://github.com/eltociear/secrets-audit-mcp).

## CI and other integrations

### GitHub Action

```yaml
name: Skill audit
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eltociear/skill-audit-mcp@v1
        with:
          path: '.'
          fail-on: 'HIGH'
          sarif: 'results.sarif'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'results.sarif'
```

### pre-commit

```yaml
repos:
  - repo: https://github.com/eltociear/skill-audit-mcp
    rev: v1.4.0
    hooks:
      - id: skill-audit-mcp
```

### Docker

```bash
docker run --rm -v "$PWD:/work" ghcr.io/eltociear/skill-audit-mcp:1 --path /work
docker run --rm -v "$PWD:/work" ghcr.io/eltociear/skill-audit-mcp:1 --path /work --sarif /work/audit.sarif
```

### MCP server

```json
{
  "mcpServers": {
    "skill-audit": { "command": "python3", "args": ["/path/to/skill-audit-mcp/server.py"] }
  }
}
```

Tools: `audit` (text), `audit_file`, `audit_directory`. The checks on how a skill is built
(load-time commands, hooks, symlinks, invisible text) are in the CLI and the skill only. Listed in the MCP Registry as `io.github.eltociear/skill-audit-mcp`.

### Hosted API

`POST https://eltociear-skill-audit.hf.space/audit` with `{"content": "…"}` or `{"url": "…"}`. Pay per
scan over x402 (from $0.01 USDC on Base); the first response is a `402` with the price. Also on the
[Apify Store](https://apify.com/eltociear/mcp-server-security-scanner).

## Listed in

- [punkpeye/awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers) (86K★) — Security section
- [cline/mcp-marketplace](https://github.com/cline/mcp-marketplace) (61K★) — curated one-click install (review pending)
- [ComposioHQ/awesome-claude-skills](https://github.com/ComposioHQ/awesome-claude-skills) (59K★) — Security & Systems
- [aaif-goose/goose](https://github.com/aaif-goose/goose) (45K★) — extension tutorial doc
- [sdras/awesome-actions](https://github.com/sdras/awesome-actions) (28K★) — Security
- [veggiemonk/awesome-docker](https://github.com/veggiemonk/awesome-docker) (36K★) — Security
- [VoltAgent/awesome-claude-code-subagents](https://github.com/VoltAgent/awesome-claude-code-subagents) (20K★) — Quality & Security subagent
- [travisvn/awesome-claude-skills](https://github.com/travisvn/awesome-claude-skills) (12K★)
- [BehiSecc/awesome-claude-skills](https://github.com/BehiSecc/awesome-claude-skills) (9K★)
- [yzfly/Awesome-MCP-ZH](https://github.com/yzfly/Awesome-MCP-ZH) (7K★) — 中文 🔒 安全与分析
- [tensorchord/Awesome-LLMOps](https://github.com/tensorchord/Awesome-LLMOps) (6K★) — Frameworks for LLM security
- [devsecops/awesome-devsecops](https://github.com/devsecops/awesome-devsecops) (5K★) — Testing
- [mahseema/awesome-ai-tools](https://github.com/mahseema/awesome-ai-tools) (5K★) — Developer tools

## Hire me for an audit

Need a deeper review than the automated scanner can give? I take freelance
**MCP / AI agent security audits** at three tiers:

| Tier        | Price       | Deliverable                                                     |
|-------------|-------------|-----------------------------------------------------------------|
| Spot scan   | **$500**    | Full repo scan + 1-page risk report with prioritized fixes      |
| Standard    | **$2,000**  | Manual review + PoC for HIGH/CRITICAL findings + remediation PR |
| Engagement  | **$5,000+** | Pentest, threat model, retest after fixes, 30-day Slack support |

Smaller fixed-price options:

- **[MCP Security Audit Report — $5](https://buy.polar.sh/polar_cl_sut9rtngBRutEhBAGk1FmwRYSLrAebowkPw8g2C5Op7)** — one-off audit of your MCP server: 17 attack patterns, severity-rated PDF report with concrete fixes.
- **[Security Pulse — $5/mo](https://buy.polar.sh/polar_cl_jKHyL3Ge9u5YGAsjgixp16UYrhU0WGldxvRmN03expZ)** ([annual $50](https://buy.polar.sh/polar_cl_rEcqwjLJ83vlfa3C8vhAtDLOa6fPVxWeHZyd31BdIPT)) — monthly briefing on newly disclosed MCP server vulnerabilities, scan stats across 100+ tracked repos, mitigation playbooks.
- **[Pro Audit Stack — $20/mo](https://buy.polar.sh/polar_cl_C37THjfoFMdOnu6xc1TnMIezYNuBbbivXbvFb3DCpZa)** — for teams running MCP servers in CI/CD: 50 hosted scans/month, Discord access, 24h SLA on vulnerability questions.

## Contributing and security

A false alarm or a missed attack is the most useful thing you can send: open an issue with the file or
a link. Tests: `python3 -m unittest discover -s tests`. For a vulnerability in this scanner, use a
[private advisory](https://github.com/eltociear/skill-audit-mcp/security/advisories/new)
([policy](SECURITY.md)). Sponsor: [GitHub](https://github.com/sponsors/eltociear) ·
[Ko-fi](https://ko-fi.com/eltociear).

MIT
