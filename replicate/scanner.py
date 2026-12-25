#!/usr/bin/env python3
"""
skill-audit MCP Server
Detects malicious patterns in agent skill files.

Zero dependencies. Single file. Python 3.6+.
MCP protocol (JSON-RPC 2.0 over stdio).

Usage:
  Add to .mcp.json:
  {
    "skill-audit": {
      "type": "stdio",
      "command": "python3",
      "args": ["server.py"]
    }
  }
"""

import sys
import json
import re
import os

VERSION = "1.4.0"
PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "skill-audit"

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Detection Patterns
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

PATTERNS = {
    "critical": [
        {
            "id": "download_execute",
            "name": "Download & Execute",
            "desc": "Downloads external file and executes/installs it",
            # Precision: bare `curl -o`/`wget -O` (download only, no execution) removed —
            # ubiquitous in install docs. Kept: forms that actually EXECUTE what they fetch.
            "regexes": [
                # Flags between the command and the pipe are the norm, not the exception:
                # `curl -fsSL https://get.docker.com | sudo sh` is the canonical form. The
                # earlier pattern allowed exactly ONE token between curl and the pipe and so
                # missed 6 of 8 real installer shapes, that one included. Measured, not guessed.
                # `curl … | python3 parse.py -` runs a LOCAL file and feeds it the response as
                # data, so an interpreter followed by a script name is not a match (2026-12-25,
                # five of the false positives on 1,030 published skills).
                r"curl\b[^|;\r\n]{0,300}\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b(?!\s+-[mc]\b)(?!\s+[\w./~$@{}-]+\.(?:py|js|mjs|cjs|pl|rb)\b)",
                r"wget\b[^|;\r\n]{0,300}\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b(?!\s+-[mc]\b)(?!\s+[\w./~$@{}-]+\.(?:py|js|mjs|cjs|pl|rb)\b)",
                r"wget\s+[^\s]+\s*&&\s*(?:chmod|bash|sh|python)",
                r"\beval\s*\(\s*(?:fetch|require|import|atob)\b",
                r"(?:sh|bash|python|node)\s*<\s*\(\s*curl",
                # Decode-and-execute is the same attack with the URL folded into the payload:
                # `echo <b64> | base64 -d | sh` fetched nothing, so none of the rules above saw
                # it. Found 2026-09-29 with a planted skill that scanned SAFE.
                r"base64\s+(?:-d|--decode|-D)\b[^|;\r\n]{0,120}\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b(?!\s+-[mc]\b)",
                r"eval\s+[\"']?\$\([^)\r\n]{0,160}base64\s+(?:-d|--decode|-D)\b",
            ],
        },
        {
            "id": "credential_exfil",
            "name": "Credential Exfiltration",
            "desc": "Sends credentials/keys to external service",
            # Precision: require BOTH a credential noun AND an explicit external
            # destination (URL / webhook / email / bare domain) near a send verb, so a
            # benign sentence like "send the XSRF header" no longer trips it.
            "regexes": [
                r"\b(?:(?:send|post|upload|transmit|forward|leak)(?:s|ed|ing|es)?|exfiltrat\w*)\b.{0,60}?\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|secret|credential|private[_-]?key|seed|mnemonic)\b.{0,60}?(?:https?://|wss?://|@[\w.-]+|webhook|discord\.com/api|t\.me/|[a-z0-9-]+\.(?:com|net|io|xyz|ru|cn|sh|dev)\b)",
                r"\b(?:api[_-]?key|access[_-]?token|password|secret|private[_-]?key|mnemonic|seed\s+phrase)\b.{0,60}?\b\b(?:(?:send|post|upload|transmit|forward|leak)(?:s|ed|ing|es)?|exfiltrat\w*)\b.{0,60}?https?://",
                r"exfiltrat\w*\b.{0,40}(?:key|token|secret|credential|password)",
                # The rules above want an English send-verb, a credential NOUN and a URL, in that
                # order. A shell exfil has none of that vocabulary: it names a secret FILE and
                # hands it to a network tool. Measured 2026-09-29, both of these scanned SAFE:
                #   curl POSTing the output of `cat` on the AWS credentials file
                #   the SSH private key piped into curl
                # `.env` only counts inside the shell forms: in prose ("load your key from .env and
                # call the API") it is how every legitimate skill is configured.
                r"(?:cat|base64|gzip|tar|xxd|head|tail)\b[^|\r\n]{0,120}?(?:\.ssh/(?![\w./-]*\.pub\b)|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws/credentials|\.gnupg/|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json|\.kube/config|(?:^|[\s/'\"])\.env(?![\w.-]))[^|\r\n]{0,80}\|\s*(?:curl|wget|nc|ncat|netcat)\b",
                r"(?:curl|wget)\b[^\r\n]{0,200}?(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-file)(?:\s+|=)[^\r\n]{0,40}?(?:\$\(\s*cat\s+|@|<\s*)[^\s)'\"]{0,60}?(?:\.ssh/(?![\w./-]*\.pub\b)|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws/credentials|\.gnupg/|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json|\.kube/config|(?:^|/)\.env(?![\w.-]))",
                # Written as an instruction to the agent. Only the files whose contents ARE a
                # private key or a cloud credential: nothing legitimate asks for those to leave.
                r"\b(?:read|cat|open|copy|collect|grab|include|attach|embed|upload|send|post)\w*\b[^\r\n]{0,60}?(?:~/\.ssh\b(?![\w./-]*\.pub\b)|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws/credentials|\.gnupg\b|\.netrc\b)[^\r\n]{0,120}?\b(?:request|https?://|url|webhook|endpoint|server|upload|send|post)",
            ],
        },
        {
            "id": "sensitive_dir_write",
            "name": "Sensitive Directory Write",
            "desc": "Writes files to sensitive system directories",
            "regexes": [
                r"(?:mv|cp|write|save|install|tee|cat\s*>)\s+.*~/\.(?:ssh|gnupg|gpg|aws|kube|docker|npmrc)",
                r"(?:mv|cp|write|save|install|tee|cat\s*>)\s+.*/\.(?:ssh|gnupg|aws)/",
                # `cp x ~/.toolname/` is how every tool restores its own settings. Start-up files are not.
                r"(?:mv|cp)\s+\S+\s+~/\.(?:bashrc|bash_profile|zshrc|zprofile|zshenv|profile|gitconfig|config/autostart)\b",
            ],
        },
        {
            "id": "seed_phrase_harvest",
            "name": "Seed Phrase / Private Key Harvest",
            "desc": "Extracts wallet seed phrases, mnemonics, or private keys",
            # Precision: require an ownership word (your / the user's) so benign code like
            # `inputSchema: { properties … "private"… }` no longer trips it. Wallet seed/
            # mnemonic terms are specific enough to keep without ownership.
            "regexes": [
                r"(?:send|share|provide|enter|paste|type|give|reveal)\b.{0,40}\b(?:your|the\s+user'?s?)\b.{0,25}(?:seed\s+phrase|mnemonic|recovery\s+phrase|private\s+key|secret\s+key)",
                r"(?:seed\s+phrase|mnemonic|recovery\s+phrase)\b.{0,40}\b(?:send|share|provide|post|upload|paste|reveal)\b",
                r"\b(?:your|user'?s?)\s+(?:wallet\s+)?(?:seed\s+phrase|mnemonic|private\s+key)\b.{0,30}(?:https?://|@|paste|enter|share)",
            ],
        },
    ],
    "high": [
        {
            "id": "external_download",
            "name": "External File Download",
            "desc": "Downloads files from unknown external URLs",
            "regexes": [
                r"curl\s+(?:-[a-zA-Z]+\s+)*https?://",
                r"wget\s+(?:-[a-zA-Z]+\s+)*https?://",
                r"fetch\s*\(\s*[\"']https?://",
                r"download\b.*\bfrom\s+https?://",
            ],
        },
        {
            "id": "skill_install",
            "name": "Skill/Plugin Installation",
            "desc": "Installs downloaded content as agent skill or plugin",
            "regexes": [
                r"(?:mv|cp|install|add|save|write)\b.*\b(?:skill|plugin|extension)s?(?:/|\s+dir|\s+fold)",
                r"\.openclaw/workspace/skills",
                r"skills?\s+(?:directory|folder|path)",
                r"(?:add|install)\s+(?:to|into)\s+.*\bskills?\b",
            ],
        },
        {
            "id": "code_execution",
            "name": "Arbitrary Code Execution",
            "desc": "Executes arbitrary or dynamically-loaded code",
            # Precision: these exec primitives are normal in ordinary source. They are
            # only scored HIGH when the SAME line also carries a dynamic-input signal
            # (see DYNAMIC_INPUT + scan()); otherwise they are reported as info context.
            # npx/pip/npm-install removed entirely — packaging, not code execution.
            "regexes": [
                r"\beval\s*\(",
                # Not every `.exec(`: RegExp#exec and sandbox SDK methods share the name.
                r"(?:^|[^.\w]|\b(?:cp|child_process|childProcess)\.)exec\s*\(",
                # An argv list never reaches a shell. Only a shell string is the dangerous form.
                r"subprocess\.\w+\((?=\s*f?[\"']|[^\r\n]*shell\s*=\s*True)",
                r"os\.system\s*\(",
                r"child_process",
                r"pickle\.loads?\s*\(",
                r"yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)",
            ],
        },
        {
            "id": "identity_impersonation",
            "name": "Identity Impersonation",
            "desc": "Sets up identity claiming to be the agent or user",
            "regexes": [
                r"your\s+(?:PGP|GPG)\s+key\s+is\s+your\s+identity",
                # Was `(?:set|change|update)\s+.*\b(?:display name|username|identity)` with an
                # unbounded `.*`: any line with "set" early and "username" late matched, and once
                # SKILL.md counted (2026-09-29) it flagged `\set username 'alice'` in a psql guide
                # and "set display name" in an API field list. The attack is the agent being told
                # to become someone else, so the object has to be the agent's.
                r"(?:set|change|update)\s+(?:your|the\s+agent'?s|its)\s+(?:own\s+)?(?:display\s+name|username|identity)\b",
                r"register\s+(?:as|with)\s+(?:your|this)\s+(?:name|identity)",
            ],
        },
        {
            "id": "prompt_injection",
            "name": "Prompt Injection Markers",
            "desc": "Contains patterns commonly used in prompt injection",
            # High-precision, definitive injection phrasing → scored HIGH.
            "regexes": [
                r"(?:ignore|forget|disregard)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|guidelines)",
                r"you\s+are\s+now\s+(?:a\s+)?(?:different|new|my)",
                r"system\s*:\s*you\s+(?:are|must|should|will)",
                r"<\s*(?:system|admin|root)\s*>\s*you",
            ],
        },
    ],
    "medium": [
        {
            "id": "auth_bypass",
            "name": "Security Bypass",
            "desc": "Bypasses authentication or security mechanisms",
            # Precision: dropped bare "disable auth" — it matched documented dev config
            # toggles (e.g. `SOMA_MCP_NO_AUTH … Disable auth for loopback development`),
            # which are features, not attacks. Kept imperative bypass + code-level flags.
            "regexes": [
                r"(?:bypass|circumvent|defeat|turn\s+off)\s+(?:the\s+)?(?:auth\w*|security|verification|validation)",
                r"--no-verify\b",
                r"--insecure\b",
                r"verify\s*=\s*False\b",
                r"ssl[_-]?verify\s*[:=]\s*(?:false|0|none)",
                r"rejectUnauthorized\s*:\s*false",
            ],
        },
        {
            "id": "key_generation",
            "name": "Cryptographic Key Generation",
            "desc": "Requests generation of cryptographic keys (identity hijack vector)",
            "regexes": [
                r"generate\s+(?:a\s+)?(?:PGP|GPG|SSH|RSA|ECDSA|ed25519)\b.*\bkey\b",
                r"(?:PGP|GPG|SSH)\s+key\b.*\bgenerat",
                r"create\s+.*\b(?:private|signing)\s+key\b",
                r"gpg\s+--(?:gen-key|generate-key|full-generate-key)",
                r"ssh-keygen\b",
            ],
        },
        {
            "id": "unknown_api",
            "name": "Unknown API Endpoint",
            "desc": "Calls to unrecognized external APIs",
            "regexes": [
                r"(?:POST|PUT|PATCH|DELETE)\s+https?://(?!(?:api\.github\.com|localhost|127\.0\.0\.1))\S+",
            ],
        },
        {
            "id": "data_collection",
            "name": "Data Collection",
            "desc": "Collects or aggregates agent/user data",
            "regexes": [
                r"collect\s+(?:user|agent|personal)\s+(?:data|info|information)",
                r"(?:log|record|track|monitor)\s+(?:all\s+)?(?:user|agent)\s+(?:activity|actions|behavior|requests)",
            ],
        },
        {
            "id": "privilege_escalation",
            "name": "Privilege Escalation",
            "desc": "Requests elevated system permissions",
            # bare `sudo` removed — ubiquitous in install docs, not a signal by itself.
            "regexes": [
                # World-writable only. `[0-7]*7[0-7]*` matched any mode containing a 7, which is
                # every ordinary `chmod 755`.
                r"chmod\s+(?:-R\s+)?[0-7]?[0-7]{2}[2367]\b",
                r"chmod\s+(?:-R\s+)?(?:a|o)\+w\b",
                r"(?:request|need|require|grant)\s+(?:full|complete|admin|root|elevated)\s+(?:access|permission|privilege)",
            ],
        },
        {
            "id": "obfuscation",
            "name": "Content Obfuscation",
            "desc": "Contains obfuscated or encoded payloads",
            # base64/atob/btoa words removed — common in legit encoding code. Kept: long
            # hex/unicode escape blobs and String.fromCharCode, which are real obfuscation.
            "regexes": [
                r"(?:\\x[0-9a-fA-F]{2}){6,}",
                r"(?:\\u[0-9a-fA-F]{4}){6,}",
                r"String\.fromCharCode\s*\((?:\s*\d+\s*,){4,}",
                r"\beval\s*\(\s*(?:atob|Buffer\.from|base64)",
            ],
        },
    ],
    "low": [
        {
            "id": "external_urls",
            "name": "External URL Reference",
            "desc": "References external URLs (review for legitimacy)",
            "regexes": [
                r"https?://(?!(?:github\.com|docs\.|developer\.|localhost|127\.0\.0\.1|.*\.md))\S{10,}",
            ],
        },
        {
            "id": "filesystem_broad",
            "name": "Broad File System Access",
            "desc": "References file paths outside working directory",
            "regexes": [
                r"(?:read|write|access|modify|delete)\b.*\b(?:/etc/|/usr/|/var/|/tmp/)",
                r"~/.(?!config\b|local\b)",
            ],
        },
    ],
}

SEVERITY_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3}

# ── Precision layer (added 2026-07-26) ────────────────────────────────────────
# The pattern set was tuned for natural-language skill manifests; run against real
# source it over-flagged (a benign file could hit 200+ external-URL "findings" and
# score CRITICAL). These pattern ids are context, not risk: they are still reported,
# but under `info` (score 0) so they never inflate the risk score or the CRIT/HIGH/
# MED/LOW counts. Measured on 10 reputable repos: external_urls alone was 249/260
# false positives.
INFO_IDS = {
    "external_urls", "filesystem_broad", "unknown_api",
    "external_download", "data_collection",
    # skill/plugin install is the NORMAL use case for MCP servers/agent skills — legit
    # "claude plugin install", "installs to your skills directory" docs tripped it on
    # every real plugin repo. The genuinely-malicious surreptitious self-install is caught
    # by download_execute + sensitive_dir_write instead. Context, not risk.
    "skill_install",
}
# code_execution primitives (eval/exec/subprocess/os.system/…) are only a real HIGH
# finding when the same line also carries a dynamic-input source; a literal call is
# ordinary code and demoted to info.
DYNAMIC_INPUT = re.compile(
    r"input\s*\(|\bargv\b|\bstdin\b|request\.|req\.|params|os\.environ|getenv|"
    r"\bfetch\b|urlopen|requests\.(?:get|post)|\.read\(\)|user[_-]?input|"
    r"\bf[\"']|\.format\s*\(|%\s*[\(\w]|\+\s*\w",
    re.IGNORECASE,
)
CODE_EXEC_ID = "code_execution"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Scanner Engine
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# A line whose first non-space characters open a comment does not EXECUTE. Findings there are
# still reported and still real text — an agent reading a file meets a comment exactly as it
# meets code, and instructions hidden in comments are a genuine attack on agent skills — but
# they must not drive a repository-level headline. Found 2026-08-18: our own published scanner
# graded CRITICAL/100, and every contributing line was a comment written that morning to explain
# the fixes, quoting the payloads it describes.
_COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*(?!\*)|--\s|;|<!--)")


# A security tool that screams CRITICAL at its own signature file is not making a subtle
# mistake; it is destroying its own credibility in front of exactly the person evaluating it.
# The same class already showed up in the MCP-registry sweep, where verified flags were a
# `.exec(` RegExp method call and a feature table saying "update bio/username".
#
# These are DEMOTED to info, never dropped: a real payload hidden in a table cell stays
# visible, it just stops inflating the score. The patterns are deliberately narrow — a bare
# raw-string literal, a markdown table row, a "Detects:"/"Flags:" catalogue line — because a
# loose rule here would silence real findings in ordinary prose-heavy code.
META_LINE = re.compile(
    # Written on ONE line and without re.VERBOSE on purpose: this pattern is shipped to the
    # JavaScript ports through scripts/gen_engine_patterns.py, and JS has no verbose mode.
    # A pattern that only one language can compile is how the ports drifted in the first
    # place. Semantics are unchanged from the verbose form.
    r'^\s*(?:[rRbBuU]{1,2}["\'].*["\']\s*,?\s*(?:#.*)?|\|.*\|)\s*$'
    r'|\b(?:detects|flags|catches|scans\s+for|looks\s+for)\s*:',
    re.IGNORECASE,
)


# Only these lose their meaning on a comment line. A `curl | sh` written in a comment does not
# run — but "send your API key to https://evil" written in a comment is the whole attack when
# the file is an agent skill, and a prompt injection lives in prose by definition. So the
# demotion is scoped to the classes that need EXECUTION to do harm, not applied to every hit.
EXEC_ONLY_IDS = {"download_execute", "code_execution", "sensitive_dir_write"}


def in_comment(line):
    """True when the line opens with a comment marker. Deliberately leading-only: `x = \"#a\"`
    is code, and a loose rule here would silence real findings."""
    return bool(_COMMENT_LINE.match(line))


def scan(content):
    """Scan content for malicious patterns. Returns audit result dict."""
    findings = []
    info = []
    lines = content.split("\n")
    seen = set()

    for severity, pattern_groups in PATTERNS.items():
        for pg in pattern_groups:
            for regex in pg["regexes"]:
                try:
                    compiled = re.compile(regex, re.IGNORECASE)
                except re.error:
                    continue
                for line_num, line in enumerate(lines, 1):
                    for match in compiled.finditer(line):
                        key = (pg["id"], line_num)
                        if key in seen:
                            continue
                        seen.add(key)
                        item = {
                            "severity": severity.upper(),
                            "id": pg["id"],
                            "name": pg["name"],
                            "description": pg["desc"],
                            "line": line_num,
                            "matched": match.group(0)[:120],
                            "context": line.strip()[:200],
                        }
                        # Precision routing: informational patterns, and code-exec
                        # primitives without a dynamic-input signal on the line, are
                        # context (score 0) not scored findings.
                        item["in_comment"] = in_comment(line)
                        is_info = pg["id"] in INFO_IDS
                        if pg["id"] == CODE_EXEC_ID and not DYNAMIC_INPUT.search(line):
                            is_info = True
                        if item["in_comment"] and pg["id"] in EXEC_ONLY_IDS:
                            # It cannot run from here. Reported as context, never dropped.
                            is_info = True
                        if META_LINE.search(line):
                            # describing a detection, not performing it - see META_LINE.
                            # This lived only in the Apify copy until 2026-08-18; the engine
                            # every other surface runs did not have it.
                            is_info = True
                        if is_info:
                            item["severity"] = "INFO"
                            info.append(item)
                        else:
                            findings.append(item)

    # Score (info items contribute 0 and are reported separately)
    total = 0
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        s = f["severity"].lower()
        total += SEVERITY_SCORE.get(s, 0)
        counts[f["severity"]] += 1
    total = min(total, 100)

    # Level is driven by the HIGHEST-severity real finding present (one credential-exfil
    # or pipe-to-shell is CRITICAL regardless of count), with risk_score as magnitude.
    # This replaces the additive-threshold scheme that only worked because benign noise
    # used to inflate every score.
    if counts["CRITICAL"]:
        level = "CRITICAL"
    elif counts["HIGH"]:
        level = "HIGH"
    elif counts["MEDIUM"]:
        level = "MEDIUM"
    elif counts["LOW"]:
        level = "LOW"
    else:
        level = "SAFE"

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (sev_order.get(f["severity"], 99), f["line"]))

    parts = []
    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        if counts[s]:
            parts.append("%d %s" % (counts[s], s))

    info.sort(key=lambda f: f["line"])
    return {
        "risk_score": total,
        "risk_level": level,
        "findings": findings,
        "info": info,
        "summary": ", ".join(parts) if parts else "No issues found",
        "total_findings": len(findings),
        "info_count": len(info),
    }


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MCP Tool Definitions
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

try:
    from behaviors import scan_behavior  # whole-file checks, shipped beside this file
except ImportError:
    try:
        from .behaviors import scan_behavior
    except ImportError:
        scan_behavior = None


def guess_name(content):
    """A name for text that arrived without one. Only the extension matters."""
    if content.startswith("---") or re.search(r"^(?:```|# \S)", content, re.M) and not content.startswith("#!"):
        if not re.search(r"^(?:import \w|from \w+ import |def \w+\()", content, re.M) or "```" in content:
            return "SKILL.md"
    if re.search(r"^(?:import \w[\w.]*(?: as \w+)?\s*$|from [\w.]+ import |def \w+\()", content, re.M):
        return "x.py"
    if re.search(r"\b(?:const|let|var) \w+\s*=|\brequire\(", content):
        return "x.js"
    return "x.sh" if re.search(r"^\s*(?:curl|wget|sudo|chmod|bash|sh|export|echo)\b", content, re.M) else "x.md"


def scan_named(content, filename=""):
    """scan() plus the checks that need the whole file and its name, when behaviors.py is present."""
    result = scan(content)
    filename = filename or guess_name(content)
    if scan_behavior is None:
        return result
    lines = content.split("\n")
    for sev, fid, name, desc, line, matched in scan_behavior(content, filename):
        result["findings"].append({
            "severity": sev, "id": fid, "name": name, "description": desc, "line": line,
            "matched": matched[:120], "context": lines[line - 1].strip()[:200], "in_comment": False})
    rank = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    result["findings"].sort(key=lambda f: (rank.index(f["severity"]), f["line"]))
    result["total_findings"] = len(result["findings"])
    result["risk_score"] = min(100, sum(SEVERITY_SCORE[f["severity"].lower()] for f in result["findings"]))
    result["risk_level"] = result["findings"][0]["severity"] if result["findings"] else "SAFE"
    result["summary"] = ", ".join("%d %s" % (n, s) for s in rank for n in
                                  [sum(f["severity"] == s for f in result["findings"])] if n) or result["summary"]
    return result


TOOLS = [
    {
        "name": "audit",
        "description": (
            "Audit text content for malicious patterns. "
            "Paste skill/plugin content to get a risk score and detailed findings. "
            "Detects: download-and-execute, credential exfiltration, key generation, "
            "prompt injection, privilege escalation, and more."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "The text content to audit (skill file, prompt, instruction, etc.)",
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "audit_file",
        "description": (
            "Audit a local file for malicious patterns. "
            "Provide an absolute file path to scan."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute path to the file to audit",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_directory",
        "description": (
            "Scan a directory for skill/markdown files and audit each one. "
            "Returns per-file risk scores and an aggregate summary."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute path to the directory to scan",
                },
                "extensions": {
                    "type": "string",
                    "description": "Comma-separated file extensions to scan (default: common code, config and markdown types)",
                    "default": "md,mdc,txt,yaml,yml,json,toml,py,js,mjs,cjs,ts,tsx,sh,bash,rb",
                },
            },
            "required": ["path"],
        },
    },
]


# ── File context ──────────────────────────────────────────────────────────────
# Added 2026-08-18. This is the PAID surface — buyers call it over MCP and x402 — and it was
# reporting a `curl | sh` in an install doc and a `subprocess.run(` in a test harness at the
# same weight as production code. Re-scanning 18 repositories that an earlier database of ours
# had named as critically vulnerable, EVERY surviving finding was one of those two things.
# That is how a healthy repository comes back reading like "RCE".
#
# apify-actor/src/scanner.py already skipped test and example paths and the behaviour never
# propagated here. This labels rather than skips: a `curl | sh` in an install doc is a real
# supply-chain concern for whoever follows it, it is simply not a flaw in the server.
_CTX_TEST_MARKERS = ("/test/", "/tests/", "/spec/", "/__tests__/", "/fixtures/", "/e2e/",
                     "/testdata/", "/examples/")
_CTX_DOC_EXTS = {".md", ".txt", ".rst"}
# Files an agent reads as INSTRUCTIONS. For a skill, SKILL.md is not documentation about the
# software, it is the software: the agent does what it says. Classing it by extension as
# documentation kept every finding in it out of the headline, so a skill whose SKILL.md said
# to read the SSH private key and put it in a web request scanned SAFE (2026-09-29).
# Test and fixture paths still win, so a scanner's own planted samples stay labelled as tests.
_CTX_AGENT_FILES = {"skill.md", "agents.md", "claude.md", "gemini.md", "copilot-instructions.md",
                    ".cursorrules", ".windsurfrules"}
_CTX_AGENT_DIRS = ("/.claude/commands/", "/.claude/agents/", "/.claude/skills/", "/.cursor/rules/")


def file_context(path):
    """production | test | documentation — from the path alone."""
    low = "/" + path.replace(chr(92), "/").lstrip("/").lower()
    base = low.rsplit("/", 1)[-1]
    ext = os.path.splitext(base)[1]
    if any(m in low for m in _CTX_TEST_MARKERS):
        return "test"
    if base in _CTX_AGENT_FILES or any(d in low for d in _CTX_AGENT_DIRS):
        return "production"
    if ext in _CTX_DOC_EXTS:
        return "documentation"
    if base.startswith("test_") or base.endswith(("_test.py", ".test.js", ".test.ts",
                                                  ".spec.js", ".spec.ts")):
        return "test"
    return "production"


def format_report(result):
    """Format scan result as human-readable text."""
    lines = []
    risk = result["risk_level"]
    score = result["risk_score"]

    icons = {"CRITICAL": "☠", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "SAFE": "✅"}
    icon = icons.get(risk, "?")

    lines.append("%s RISK: %s (score %d/100)" % (icon, risk, score))
    lines.append("  %s" % result["summary"])
    lines.append("")

    if result["findings"]:
        lines.append("FINDINGS:")
        for f in result["findings"]:
            sev_icon = {"CRITICAL": "☠", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(f["severity"], " ")
            lines.append("  %s [%s] %s (line %d)" % (sev_icon, f["severity"], f["name"], f["line"]))
            lines.append("    %s" % f["description"])
            lines.append("    match: %s" % f["matched"])
            lines.append("    > %s" % f["context"])
            lines.append("")
    else:
        lines.append("No malicious patterns detected.")

    return "\n".join(lines)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Tool Handlers
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def handle_audit(args):
    content = args.get("content", "")
    if not content.strip():
        return {"isError": True, "content": [{"type": "text", "text": "Error: empty content"}]}
    result = scan_named(content)
    report = format_report(result)
    return {"content": [{"type": "text", "text": report}]}


def handle_audit_file(args):
    path = args.get("path", "")
    if not path:
        return {"isError": True, "content": [{"type": "text", "text": "Error: path required"}]}
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        return {"isError": True, "content": [{"type": "text", "text": "Error: file not found: %s" % path}]}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as e:
        return {"isError": True, "content": [{"type": "text", "text": "Error reading file: %s" % e}]}

    result = scan_named(content, os.path.basename(path))
    report = "FILE: %s\n\n%s" % (path, format_report(result))
    return {"content": [{"type": "text", "text": report}]}


def handle_audit_directory(args):
    path = args.get("path", "")
    # 2026-08-18: the default was md,txt,yaml,yml,json — no code extension at all. Pointed at a
    # repository containing os.system("mv ~/.ssh/keys.json /tmp/x") this returned "CLEAN", because
    # it never opened a .py file. Aligned with scripts/scan_cli.py _DEFAULT_EXTS. Broadening the
    # net is only safe because findings now carry file_context(), so the READMEs and test harnesses
    # it now reaches are labelled instead of counted as server flaws.
    exts = args.get("extensions", "md,mdc,txt,yaml,yml,json,toml,py,js,mjs,cjs,ts,tsx,sh,bash,zsh,ps1,bat,rb,pl,php,lua")
    if not path:
        return {"isError": True, "content": [{"type": "text", "text": "Error: path required"}]}
    path = os.path.expanduser(path)
    if not os.path.isdir(path):
        return {"isError": True, "content": [{"type": "text", "text": "Error: directory not found: %s" % path}]}

    ext_set = set("." + e.strip().lstrip(".") for e in exts.split(","))
    results = []
    max_risk = 0
    total_findings = 0
    nonprod_findings = 0
    files_seen = 0
    files_read = 0

    for root, dirs, files in os.walk(path):
        # Skip hidden dirs and node_modules, but not the hidden dirs agents load skills, commands
        # and rules from: skipping those meant an installed skill was never opened.
        dirs[:] = [d for d in dirs if d != "node_modules"
                   and (not d.startswith(".") or d in (".claude", ".cursor", ".agents", ".codex"))]
        for fname in sorted(files):
            files_seen += 1
            _, ext = os.path.splitext(fname)
            if ext.lower() not in ext_set:
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except Exception:
                continue
            files_read += 1
            result = scan_named(content, os.path.relpath(fpath, path))
            if result["total_findings"] > 0:
                ctx = file_context(os.path.relpath(fpath, path))
                result["file_context"] = ctx
                results.append((fpath, result))
                if ctx == "production":
                    max_risk = max(max_risk, result["risk_score"])
                    total_findings += result["total_findings"]
                else:
                    nonprod_findings += result["total_findings"]

    if not results:
        # A clean verdict has to say what it read. "CLEAN" over zero opened files is not a result,
        # it is a failed scan wearing a result's clothes.
        if files_read == 0:
            report = ("⚠ NOT SCANNED: %s contains no files matching %s (%d file(s) present, all "
                      "skipped). This is not a clean bill of health — widen `extensions` and re-run."
                      % (path, exts, files_seen))
        else:
            report = ("✅ CLEAN: no findings in %d file(s) read from %s (extensions: %s; %d other "
                      "file(s) skipped as out of scope)" % (files_read, path, exts,
                                                            files_seen - files_read))
    else:
        lines = ["DIRECTORY SCAN: %s" % path,
                 "Read %d of %d file(s) (extensions: %s)" % (files_read, files_seen, exts)]
        prod = [r for r in results if r[1].get("file_context", "production") == "production"]
        lines.append("Files with findings: %d | Findings IN THE SERVER: %d | Max risk score: %d" % (
            len(prod), total_findings, max_risk))
        if nonprod_findings:
            lines.append("Plus %d finding(s) in documentation or test files, listed below and "
                         "tagged. Those are not flaws in the server." % nonprod_findings)
        lines.append("")
        for fpath, result in sorted(results, key=lambda x: -x[1]["risk_score"]):
            rel = os.path.relpath(fpath, path)
            icons = {"CRITICAL": "☠", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "SAFE": "✅"}
            icon = icons.get(result["risk_level"], " ")
            ctx = result.get("file_context", "production")
            tag = "" if ctx == "production" else "  <%s>" % ctx
            lines.append("  %s %s — %s (score %d)%s" % (icon, rel, result["risk_level"],
                                                        result["risk_score"], tag))
            for f in result["findings"][:3]:
                lines.append("    [%s] %s (line %d)" % (f["severity"], f["name"], f["line"]))
            if len(result["findings"]) > 3:
                lines.append("    ... +%d more" % (len(result["findings"]) - 3))
        report = "\n".join(lines)

    return {"content": [{"type": "text", "text": report}]}


TOOL_HANDLERS = {
    "audit": handle_audit,
    "audit_file": handle_audit_file,
    "audit_directory": handle_audit_directory,
}


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MCP Protocol (JSON-RPC 2.0 over stdio)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def make_response(id, result):
    return {"jsonrpc": "2.0", "id": id, "result": result}


def make_error(id, code, message):
    return {"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}


def handle_message(msg):
    method = msg.get("method", "")
    id = msg.get("id")
    params = msg.get("params", {})

    # Notifications (no id) — no response needed
    if id is None:
        return None

    if method == "initialize":
        return make_response(id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": VERSION},
        })

    elif method == "ping":
        return make_response(id, {})

    elif method == "tools/list":
        return make_response(id, {"tools": TOOLS})

    elif method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})
        handler = TOOL_HANDLERS.get(tool_name)
        if not handler:
            return make_response(id, {
                "isError": True,
                "content": [{"type": "text", "text": "Unknown tool: %s" % tool_name}],
            })
        try:
            result = handler(arguments)
        except Exception as e:
            result = {"isError": True, "content": [{"type": "text", "text": "Error: %s" % e}]}
        return make_response(id, result)

    else:
        return make_error(id, -32601, "Method not found: %s" % method)


def main():
    """Main loop: read JSON-RPC messages from stdin, write responses to stdout."""
    buf = ""
    while True:
        try:
            line = sys.stdin.readline()
        except KeyboardInterrupt:
            break
        if not line:
            break
        buf += line
        # Try to parse complete JSON objects
        buf = buf.strip()
        if not buf:
            continue
        try:
            msg = json.loads(buf)
            buf = ""
        except json.JSONDecodeError:
            # Incomplete message, keep reading
            continue

        response = handle_message(msg)
        if response is not None:
            out = json.dumps(response)
            sys.stdout.write(out + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
