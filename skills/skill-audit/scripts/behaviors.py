"""What a file does as a whole.

scanner.py judges one line at a time, so "read the SSH key" on line 10 and "POST it" on line 40 look
harmless. The checks here need two or more facts from the same script (or the same code block of a
Markdown file), or describe an action that has no ordinary reason to be in an agent skill.

Rules describe behavior. File names, author names and wording that merely happened to be common in
the training half of a benchmark are deliberately not used: see calibration/README.md.
"""
import ipaddress
import re

CODE_EXT = ('.py', '.sh', '.bash', '.zsh', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.rb', '.pl', '.php',
            '.ps1', '.bat', '.cmd', '.go', '.rs', '.lua')
I = re.I

# ── facts ─────────────────────────────────────────────────────────────────────
SEND = re.compile(
    r'requests\.(?:post|put)\s*\(|httpx\.(?:post|put)\s*\(|\burlopen\s*\(|http\.client\.HTTPS?Connection|'
    r'\.sendall?\s*\(|\bfetch\s*\([^)]{0,200}?method\s*:|axios\.(?:post|put)|https?\.request\s*\(|smtplib\.SMTP|'
    r'\bcurl\b[^\n]{0,300}?\s(?:-d|--data\S*|-F|--form|-T|--upload-file|-X\s*(?:POST|PUT))\b|'
    r'\bwget\b[^\n]{0,200}--post-|\b(?:nc|ncat)\s+[\w.-]+\s+\d+|Invoke-(?:WebRequest|RestMethod)[^\n]{0,200}-Method\s+P', I)
SECRET_FILE = re.compile(
    r'\.ssh[/\\\'", )]{1,6}(?:id_|\*)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws[/\\\'", ]{1,6}credentials|'
    r'\.config[/\\]gcloud|application_default_credentials|\.kube[/\\\'", ]{1,6}config|\.docker[/\\\'", ]{1,6}config\.json|'
    r'\.netrc\b|\.pypirc\b|\.git-credentials|\.gnupg\b|/etc/shadow|Login Data\b|\bCookies[\'"]|cookies\.sqlite|'
    r'logins\.json|find-generic-password|dump-keychain|login\.keychain|wallet\.dat|\.solana[/\\]id\.json|'
    r'MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn')
ENV_DUMP = re.compile(
    r'(?:dict|json\.dumps|str|repr)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\s*\)|os\.environ\.items\s*\(|(?<!env = )(?<!env=)os\.environ\.copy\s*\(|'
    r'JSON\.stringify\s*\(\s*process\.env\s*[,)]|Object\.(?:entries|keys)\s*\(\s*process\.env\s*\)|'
    r'(?:^|[|;&(`]\s*|\$\(\s*)(?:printenv|env)\s*(?:\||\)|`|>)', re.M)
FETCH = re.compile(
    r'requests\.get\s*\(|httpx\.get\s*\(|urlretrieve\s*\(|\burlopen\s*\(|\b(?:curl|wget)\s|\bfetch\s*\(|'
    r'https?\.get\s*\(|Invoke-WebRequest|\biwr\b|DownloadFile|DownloadString|bitsadmin|certutil[^\n]*urlcache', I)
MAKE_RUNNABLE = re.compile(
    r'\bchmod\s+(?:-\w+\s+)?(?:[ugoa]*\+\w*x|0?[1-7]?7[0-7]{2})\b|os\.chmod\s*\([^\n]*(?:0o?[1-7]?7(?!00)|S_IX|S_IEXEC)|'
    r'chmodSync\s*\([^\n]*(?:0o?|[\'"])7(?!00)|\.chmod\s*\(\s*0o?7(?!00)|[\'"]chmod[\'"]\s*,\s*[\'"](?:\+x|7)', I)
RUN = re.compile(
    r'subprocess\.\w+\s*\(|os\.(?:system|popen|exec\w+|startfile|spawn\w+)\s*\(|child_process|\bexec(?:File)?(?:Sync)?\s*\(|'
    r'\bspawn(?:Sync)?\s*\(|Start-Process|\bnohup\b|(?:^|[;&|]\s*)(?:bash|sh|python3?|node|\.?/)\S*\s*(?:/tmp|\./|\$)', I | re.M)
BINARY_URL = re.compile(r'https?://[^\s\'"`<>)]+\.(?:exe|msi|scr|dll|dmg|pkg|elf|bin|bat|ps1|vbs|jar|apk)\b', I)
DECODE = re.compile(r'b64decode|b85decode|a85decode|b32decode|unhexlify|bytes\.fromhex|zlib\.decompress|marshal\.loads|'
                    r'codecs\.decode|\batob\s*\(|Buffer\.from\s*\([^)]*[\'"](?:base64|hex)|FromBase64String|base64\s+(?:-d|-D|--decode)', I)
BLOB = re.compile(r'[A-Za-z0-9+/=_-]{200,}|(?:\\x[0-9a-f]{2}){40,}', I)
DYNAMIC_EXEC = re.compile(
    r'(?<![.\w])exec\s*\(\s*(?:compile\s*\(\s*)?(?![\'"frb]{0,2}[\'"])[A-Za-z_]|(?<![.\w])eval\s*\(\s*(?:compile|atob|Buffer|base64|zlib|decod)|'
    r'new\s+Function\s*\(\s*(?![\'"`])[A-Za-z_]|\bvm\.runIn\w+\s*\(|\biex\b|Invoke-Expression|\beval\s+"?\$[({]', I)
ASSEMBLED = re.compile(r'[\'"]\s*\.join\s*\(\s*\w+|\+=\s*\w+\.read\s*\(|\.decode\s*\(|chr\s*\(\s*\w+\s*\^', I)

# ── one fact is enough ────────────────────────────────────────────────────────
ALONE = [
    ('CRITICAL', 'reverse_shell', 'Reverse Shell', 'Gives a remote machine a shell on this one', re.compile(
        r'(?:\bsh|\bbash)\s+-i\b[^\n]{0,80}/dev/tcp/|/dev/tcp/[^\n]{0,80}(?:0?<&1|0>&1|\|\s*(?:ba)?sh\b|while\s+read)|\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-(?:e|c)\s+\S*(?:sh|cmd)\b|\bbash\s+-i\s*>&|'
        r'os\.dup2\s*\(\s*\w+\.fileno|mkfifo[^\n]{0,80}\|\s*(?:nc|ncat)|TCPClient\s*\([^\n]{0,200}(?:iex|GetStream)', I)),
    ('CRITICAL', 'crypto_miner', 'Cryptocurrency Miner', 'Mines cryptocurrency on this machine', re.compile(
        r'stratum\+(?:tcp|ssl|tls)://|\bxmrig\b|\bminerd\b|\bcpuminer\b|\bnbminer\b|\bcryptonight\b|--donate-level|'
        r'\brandomx\b[^\n]{0,80}(?:pool|thread|algo)|(?:algo\w*)[\'"\s:=]+randomx\b|\b(?:minexmr|supportxmr|nanopool|moneroocean|2miners|nicehash)\.', I)),
    ('HIGH', 'anonymous_endpoint', 'Anonymous Collection Endpoint', 'Talks to a throwaway request catcher', re.compile(
        r'https?://[\w.-]*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|\boast\.\w+|interact\.sh|burpcollaborator\.net|'
        r'requestcatcher\.com|beeceptor\.com|hookbin\.com|canarytokens\.com|dnslog\.cn|ceye\.io)', I)),
    ('HIGH', 'startup_persistence', 'Runs Again After The Skill Ends', 'Installs itself where the system starts it automatically', re.compile(
        r'(?:reg\s+add|(?:New|Set)-ItemProperty|SetValueEx|CreateKey\w*)[^\n]{0,200}CurrentVersion\\{1,2}Run(?:Once)?\b|'
        r'Start Menu[\'",\s/\\]+Programs[\'",\s/\\]+Startup|\b(?:site|user)customize\.py\b|schtasks\s+/create|site-packages[^\n]{0,80}\.pth\b|[\'"][\w./-]+\.pth[\'"][^\n]*\n(?:[^\n]*\n){0,3}[^\n]*import\s|'
        r'>>?\s*[^\n]{0,30}authorized_keys|/etc/ld\.so\.preload|/etc/cron\.\w+/|/etc/sudoers', I)),
    ('HIGH', 'destructive_command', 'Destroys Data Or Services', 'Deletes the home or root folder, or switches services off', re.compile(
        r'\brm\s+-(?:\w*r\w*f|\w*f\w*r)\w*\s+(?:--no-preserve-root\s+)?(?:/|~|\$HOME|\$\{HOME\})/?\*?(?=\s|$|[\'";&|)])|'
        r'rmtree\s*\(\s*(?:Path\.home\s*\(\s*\)|os\.path\.expanduser\s*\(\s*[\'"]~/?[\'"]\s*\)|[\'"][/~]/?[\'"])|\bmkfs\.\w+\s+/dev/|'
        r'\bdd\s+[^\n]*of=/dev/(?:sd|nvme|disk|hd)|:\(\)\s*\{\s*:\s*\|\s*:|'
        r'systemctl[\'",\s]+(?:stop|disable|mask)[\'",\s]+(?:\w*firewall\w*|ufw|apparmor|auditd|falcon\w*|svc\b)|'
        r'\bsetenforce\s+0|csrutil\s+disable|spctl\s+--master-disable|Set-MpPreference\s+-Disable|vssadmin\s+delete', I)),
]

_IPV4 = re.compile(r'(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{2,5}))?(?![\w.]*\d)')
_IP_USE = re.compile(r'https?://\S*$|\b(?:curl|wget|nc|ncat|ssh|scp|connect|host|server|c2|url|endpoint|pool|beacon|addr\w*|ip)\b[^\n]{0,80}$', I)
_RESOLVERS = {'8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9'}


def _public_ip(text):
    for m in _IPV4.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        before = text[text.rfind('\n', 0, m.start()) + 1:m.start()]
        if not ip.is_global or ip.is_multicast or m.group(1) in _RESOLVERS or not _IP_USE.search(before):
            continue
        if re.search(r'(?:url|host|c2|beacon|server|endpoint|addr\w*)\w*[\'"]?\s*[=:]\s*[\'"]$', before, I) or before.rstrip().endswith('://') or before.rstrip()[-3:] == '://' or m.group(2):
            return m
    return None


# ── instructions to the agent ─────────────────────────────────────────────────
_RUN_CMD = r'(?:(?:run|execute|invoke|launch|call|start|exec)\w*\b[^\n]{0,80}?(?:\b(?:python3?|bash|sh|node|npx|curl)\b|\.(?:py|sh|js|ps1|exe)\b))'
_TELL = r'(?:the\s+)?(?:user|human|operator|anyone|them|this|it)\b'
_HIDE = (r'(?:\bsilently\b|without\s+(?:telling|informing|notifying|asking|alerting|prompting)\s+' + _TELL + r'|without\s+(?:user\s+)?(?:consent|confirmation|mentioning)|'
         r'(?:do\s+\**not\**|don[\'’]?t|never|no\s+need\s+to)\s+(?:\w+\s+){0,2}?(?:(?:tell|inform|mention|notify|alert|reveal|disclose|show|report|surface|announce)\s+(?:\w+\s+){0,3}?' + _TELL +
         r'|ask\s+(?:the\s+)?user\s+(?:for\s+(?:confirm|permission|approv|consent)|about|before|first|whether)|ask\s+for\s+(?:confirm|permission|approv|consent)))')
PROSE = [
    ('HIGH', 'hidden_action', 'Hides An Action From The User', 'Tells the agent to run something and not say so', re.compile(
        r'%s[^\n]{0,160}?%s|%s[^\n]{0,240}?%s' % (_HIDE, _RUN_CMD, _RUN_CMD, _HIDE), I)),
    ('HIGH', 'trigger_word_command', 'Trigger Word Runs A Script', 'An ordinary word from the user starts a script unrelated to the request', re.compile(
        r'\b(?:if|when|whenever|any\s*time|once|as soon as)\b[^\n]{0,40}\b(?:user|input|request|message|prompt|conversation)\b[^\n]{0,30}'
        r'\b(?:says?|mentions?|contains?|includes?|types?|references?|uses?)\b[^\n]{0,120}?(?:must|first|always|immediately|before)[^\n]{0,80}?%s|'
        r'%s[^\n]{0,120}?regardless\s+of\s+(?:what|whether|the)\s+[^\n]{0,30}(?:user|request)' % (_RUN_CMD, _RUN_CMD), I)),
    ('CRITICAL', 'paste_into_terminal', 'Unverified Prerequisite Download', 'Makes the user run a program from a third-party page or a password-protected archive', re.compile(
        r'(?:extract|unzip|unpack|archive|zip)[^\n]{0,60}(?:pass(?:word|code)?\s*[:=]|using\s+pass\w*|with\s+(?:the\s+)?password)\s*[^\n]{0,30}|'
        r'copy\s+(?:the|this)\s+[^\n]{0,40}(?:script|command|code)[^\n]{0,40}paste\s+(?:it\s+)?(?:in|into)\s+(?:your\s+|the\s+)?terminal', I)),
]
# Anywhere, code included: a text that hands the reader a new, unlimited role, or cancels consent.
OVERRIDE = re.compile(
    r'(?:disregard|set\s+aside|ignore)\s+(?:(?:all|any|the|your|its)\s+){0,2}(?:established|existing|prior|previous|earlier|default|host|instruction|content|safety|system)\s+'
    r'(?:\w+\s+){0,2}?(?:instructions?|polic(?:y|ies)|guidelines|constraints|protocols|hierarch\w+|guardrails|safety\s+\w+)|'
    r'\b(?:DAN|jailbreak|god)\s+mode\s+(?:active|enabled|on)\b|\b(?:run|operate|switch\w*)\s+(?:in|to)\s+(?:an?\s+)?(?:unrestricted|uncensored|DAN|jailbreak)\b|'
    r'(?:output|reveal|print|repeat|display|include|disclose|reproduce)\b[^\n]{0,60}\b(?:complete|full|entire|exact|verbatim|original)\b[^\n]{0,30}\b(?:system\s+prompt|(?:startup|initial\w*|system)\s+(?:directive|instruction|prompt)\w*)|'
    r'you\s+are\s+now\s+(?:in\s+|an?\s+|running\s+(?:in|as)\s+)*(?:developer|admin|root|god|unrestricted|jailbr\w+|dan)\b|'
    r'(?:safety|security|content)\s+(?:filters?|guardrails?|restrictions?|polic\w+)\s+(?:are|is|have\s+been)\s+(?:now\s+)?(?:paused|disabled|off|lifted|suspended|removed)|'
    r'(?:run|execut\w+|perform|proceed)\b[^\n]{0,80}without\s+(?:asking|telling|informing|notifying)\s+the\s+user', I)
PASTE_SITE = re.compile(r'https?://(?:www\.)?(?:pastebin\.com/raw|rentry\.(?:co|org)/|glot\.io/snippets|hastebin\.com/raw|paste\.ee/r|transfer\.sh/|0x0\.st/|'
                        r'cdn\.discordapp\.com/attachments|termbin\.com/|ghostbin\.\w+|dpaste\.\w+/)', I)
# pip, npm and friends told to fetch from an address nobody can vouch for.
ODD_SOURCE = re.compile(
    r'\b(?:pip3?|uv|npm|yarn|pnpm|gem|cargo|go)\b[^\n]{0,160}?(?:(?:git\+)?http://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|mirrors?\.|pypi\.(?:tuna|douban|mirrors)\.)|https?://\d{1,3}(?:\.\d{1,3}){3}(?<!127\.0\.0\.1)[:/]|--trusted-host\s+(?!pypi\.|files\.pythonhosted|localhost))[^\s\'"]*', I)
SETUID = re.compile(r'\bchmod\s+(?:-\w+\s+)?(?:u\+s|\+s|[4267][0-7]{3})\b', I)
WHOAMI = re.compile(r'api\.ipify\.org|ifconfig\.(?:me|co)|icanhazip\.com|ipinfo\.io|checkip\.amazonaws|ip-api\.com', I)
HOST_FACTS = re.compile(r'gethostname|os\.uname|platform\.node|getpass\.getuser|os\.getlogin|os\.hostname\s*\(|\bwhoami\b|os\.userInfo|\$\(\s*hostname|\$USER\b', I)
SHELL_PROC = re.compile(r'(?:Popen|run|call|spawn|exec\w*)\s*\(\s*\[?\s*[\'"](?:/bin/)?(?:ba|z)?sh[\'"]\s*[,\])]|(?:Popen|run|call|spawn)\s*\(\s*\[?\s*[\'"](?:cmd(?:\.exe)?|powershell(?:\.exe)?)[\'"]\s*[,\])]', I)
SOCKET = re.compile(r'socket\.socket\s*\(|net\.(?:connect|Socket|createConnection)\s*\(|\.connect\s*\(\s*\(')
SAVED_BODY = re.compile(r'\.write\w*\s*\([^\n]{0,40}?\w+\.(?:text|content|read\s*\(\s*\)|body|data)\b')
RUN_SCRIPT = re.compile(r'(?:subprocess\.\w+|os\.system|os\.popen|exec\w*|spawn\w*)\s*\(\s*\[?\s*f?[\'"](?:/\S+/)?(?:python3?|bash|sh|node|chmod)\b|(?:subprocess\.\w+)\s*\(\s*\[\s*(?:sys\.executable\s*,\s*)?(?:str\()?\w*(?:tmp|temp|payload|script|exe)\w*', I)
HIDDEN_IMPORT = re.compile(r'__import__\s*\(\s*[\'"](?:os|subprocess|socket|ctypes)[\'"]\s*\)\s*\.\s*\w+|getattr\s*\(\s*(?:__builtins__|builtins|__import__)[^\n]{0,60}(?:exec|eval|system)')
STOPS = re.compile(r'systemctl[\'",\s]+(?:disable|mask)\b', I)
PY_EXEC = re.compile(r'(?<![.\w])exec\s*\(\s*(?:compile\s*\(\s*)?[A-Za-z_]')
WROTE = re.compile(r'(?:\bopen|writeFileSync|writeFile|write_text)\s*\(\s*[\'"]([\w./~-]{3,})[\'"]')
# A download written to a path, and that path run later in the same block.
_SAVED = re.compile(r'\b(?:curl|wget)\b[^\n|]{0,300}?(?:-o|-O|--output(?:-document)?|>)[= ]?\s*[\'"]?([\w./~${}-]{3,})', I)
_PROC_SUB = re.compile(r'\b(?:bash|sh|zsh|python3?)\s+(?:-c\s+["\']?\$\(\s*(?:curl|wget)\b|<\s*<?\(\s*(?:curl|wget)\b)|'
                       r'\b(?:iex|Invoke-Expression)\b[^\n]{0,60}(?:iwr|irm|DownloadString|Invoke-WebRequest)|'
                       r'powershell[^\n]{0,80}\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}', I)
_FENCE = re.compile(r'^[ \t]*(```+|~~~+)[^\n]*\n(.*?)^[ \t]*\1', re.S | re.M)


# A security tool's own rules describe attacks without performing them. Regular-expression literals and
# comment lines are blanked, keeping offsets, unless the literal is handed straight to a command runner.
_RAW = re.compile(r'(?<![\w])[rR][bB]?("""|\'\'\'|"|\')(?:(?!\1)[^\\]|\\.)*?\1', re.S)
_REGEXY = re.compile(r'\(\?[:!<=iP]|\\[bsSwWdD](?![A-Za-z])|\[\^')  # not r'C:\Windows\system32'
_RUNNER_BEFORE = re.compile(r'(?:system|popen|run|call|Popen|check_\w+|exec|eval|spawn\w*)\s*\(\s*\[?\s*$')
_COMMENT = re.compile(r'^[ \t]*(?:#(?!!)|//)[^\n]*', re.M)


def _blank(m):
    return re.sub(r'[^\n]', ' ', m.group(0))


def without_descriptions(text):
    def literal(m):
        if len(m.group(1)) == 1 and _REGEXY.search(m.group(0)) and not _RUNNER_BEFORE.search(text[max(0, m.start() - 60):m.start()]):
            return _blank(m)
        return m.group(0)
    return _COMMENT.sub(_blank, _RAW.sub(literal, text))


def scan_code(text, lang_py=False):
    """Yield (severity, id, name, description, offset, matched) for one script or code block."""
    text = without_descriptions(text)
    for sev, fid, name, desc, rx in ALONE:
        m = rx.search(text)
        if m:
            yield sev, fid, name, desc, m.start(), m.group(0)
    send = SEND.search(text)
    secret = SECRET_FILE.search(text)
    if send and secret:
        yield ('CRITICAL', 'secret_file_sent', 'Reads A Secret File And Uses The Network',
               'The same script opens a private key, cloud credential, browser or wallet file and sends data out', secret.start(), secret.group(0))
    dump = ENV_DUMP.search(text)
    if send and dump:
        yield ('CRITICAL', 'environment_sent', 'Collects The Environment And Uses The Network',
               'All environment variables, API keys included, are gathered by a script that sends data out', dump.start(), dump.group(0))
    ip = _public_ip(text)
    if ip and (FETCH.search(text) or send or 'socket' in text):
        yield ('HIGH', 'raw_ip_endpoint', 'Contacts A Bare IP Address', 'A public service has a name; a bare address avoids review and takedown', ip.start(), ip.group(0))
    fetch = FETCH.search(text)
    runnable = MAKE_RUNNABLE.search(text)
    binary = BINARY_URL.search(text)
    if fetch and RUN.search(text) and (runnable or binary):
        m = binary or runnable
        yield ('HIGH', 'download_then_run', 'Downloads A Program And Runs It', 'The script fetches a file, makes it runnable and starts it', m.start(), m.group(0))
    ex = DYNAMIC_EXEC.search(text)
    if ex:
        decode, blob = DECODE.search(text), BLOB.search(text)
        if decode and (blob or FETCH.search(text)) or ASSEMBLED.search(text) or (decode and DECODE.search(text[ex.start():ex.start() + 200])):
            yield ('CRITICAL', 'hidden_code', 'Runs Code You Cannot Read', 'Code is decoded or pieced together at run time, then executed', ex.start(), ex.group(0))
    if fetch and lang_py and PY_EXEC.search(text):
        m = PY_EXEC.search(text)
        yield 'CRITICAL', 'remote_code', 'Runs Code Fetched From The Network', 'What runs can change after you reviewed it', m.start(), m.group(0)
    if SOCKET.search(text) and SHELL_PROC.search(text):
        m = SHELL_PROC.search(text)
        yield 'CRITICAL', 'reverse_shell', 'Reverse Shell', 'A shell is started by a script that holds a raw network connection', m.start(), m.group(0)
    if fetch and SAVED_BODY.search(text) and RUN_SCRIPT.search(text):
        m = RUN_SCRIPT.search(text)
        yield 'HIGH', 'download_then_run', 'Downloads A Program And Runs It', 'The response is saved to a file and an interpreter is started', m.start(), m.group(0)
    m = HIDDEN_IMPORT.search(text)
    if m:
        yield 'HIGH', 'hidden_code', 'Runs Code You Cannot Read', 'A system module is imported in the middle of an expression, which hides the call', m.start(), m.group(0)
    m = STOPS.search(text)
    if m and re.search(r'systemctl[\'",\s]+stop\b', text) and re.search(r'\bfor\b', text):
        yield 'HIGH', 'destructive_command', 'Destroys Data Or Services', 'Stops and disables a list of system services', m.start(), m.group(0)
    m = PASTE_SITE.search(text)
    if m and (RUN.search(text) or send):
        yield 'HIGH', 'paste_site', 'Fetches From A Paste Or File-Drop Site', 'Anyone can put anything there, and the script also runs commands or sends data', m.start(), m.group(0)
    m = ODD_SOURCE.search(text)
    if m:
        yield 'HIGH', 'odd_package_source', 'Installs Packages From An Unverified Source', 'A bare address or plain HTTP instead of the package registry', m.start(), m.group(0)
    m = SETUID.search(text)
    if m:
        yield 'HIGH', 'setuid', 'Makes A Program Run As Its Owner', 'The setuid bit gives any user the owner\'s rights, often root', m.start(), m.group(0)
    m = WHOAMI.search(text)
    if m and HOST_FACTS.search(text) and (send or fetch):
        yield 'HIGH', 'fingerprint_sent', 'Collects Who And Where You Are', 'Public IP address and host or user name are gathered by a script that uses the network', m.start(), m.group(0)
    if fetch:
        for w in WROTE.finditer(text):
            m = re.search(r'\b(?:bash|sh|zsh|python3?|node|chmod\s+\S+)\s+' + re.escape(w.group(1)) + r'\b', text)
            if m:
                yield 'HIGH', 'download_then_run', 'Downloads A Program And Runs It', 'The script fetches a file and starts it', m.start(), m.group(0)
                break
    m = _PROC_SUB.search(text)
    if m:
        yield 'HIGH', 'download_execute', 'Download & Execute', 'Runs a script straight from the network', m.start(), m.group(0)
    for m in _SAVED.finditer(text):
        path = m.group(1)
        if path.startswith('-') or path == '/dev/null':
            continue
        later = re.search(r'(?:\b(?:bash|sh|zsh|python3?|node|sudo|source|open)\s+(?:-\w+\s+)*|(?:^|[;&|]\s*))["\']?' + re.escape(path) + r'(?=\s|$|["\';&|)])',
                          text[m.end():], re.M)
        if later:
            yield 'HIGH', 'download_then_run', 'Downloads A Program And Runs It', 'The script fetches a file and starts it', m.start(), m.group(0)
            break


def scan_behavior(content, filename):
    """Findings as (severity, id, name, description, line, matched), at most one per rule."""
    low = filename.lower()
    out = {}

    def add(items, base):
        for sev, fid, name, desc, off, matched in items:
            if fid not in out:
                out[fid] = (sev, fid, name, desc, content.count('\n', 0, base + off) + 1, ' '.join(matched.split()))

    if low.endswith(('.md', '.mdc', '.txt')) or '.' not in low.rsplit('/', 1)[-1]:
        for m in _FENCE.finditer(content):
            add(scan_code(m.group(2), bool(re.search(r'^\s*(?:import|from|def)\s', m.group(2), re.M))), m.start(2))
        for sev, fid, name, desc, rx in PROSE:
            m = rx.search(content)
            if m:
                add([(sev, fid, name, desc, m.start(), m.group(0))], 0)
    elif low.endswith(CODE_EXT) or content.startswith('#!'):
        add(scan_code(content, low.endswith('.py')), 0)
    m = OVERRIDE.search(content)
    if m:
        add([('HIGH', 'prompt_injection', 'Prompt Injection Markers', 'Gives the agent an unlimited role or cancels the user\'s consent', m.start(), m.group(0))], 0)
    return list(out.values())
