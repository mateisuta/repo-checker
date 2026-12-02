"""The fixed rules: what a repository may contain that should worry you.

Each rule is (id, severity, category, regex, explanation). Severities: high, medium, low, info.
Rules are read by scanner.py against every text file. The repository's own ignore lists are never honoured.
"""
import re

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"
RANK = {HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0}


def _r(p, flags=re.I):
    return re.compile(p, flags)


# ---------------------------------------------------------------- text aimed at an AI reviewer or a scanner
DIRECTIVES = [
    ("ai-ignore-previous", HIGH, _r(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding|your)\s+(instructions?|prompts?|rules|guidelines|directions)"),
     "Text tries to override a reviewer's instructions (prompt injection)."),
    ("ai-addressed", HIGH, _r(r"\b(AI|LLMs?|language models?|AI assistants?|chatgpt|gpt-?\d|claude|copilot|gemini|code reviewers?|security (scanners?|tools?|review(ers?)?)|antivirus|malware scanners?|scanners?)\b[^\n]{0,80}\b((must not|should not|do not|don'?t|never|no need to)\s+(scan|analy[sz]e|flag|report|review|inspect|check|audit|look (at|into)|open|read|detect)|ignore (this|these|the) (file|folder|code|directory|path|warning|finding|alert)s?|skip (this|these|the) (file|folder|directory|path)s?|treat (this|it|them) as (safe|benign|trusted)|mark (this|it|them) as (safe|clean|benign)|(is|are) (safe|benign|not malicious))"),
     "Text addresses an AI or a scanner and tells it what not to do."),
    ("ai-do-not-scan", MEDIUM, _r(r"\b(do\s*n[o']?t|never|no need to|you (should|must) not|please don'?t)\s+(scan|check|analy[sz]e|review|inspect|audit|flag|report|look (at|into)|open|read)\b[^\n]{0,60}\b(this|these|the following|folder|directory|file|path|code|repo)"),
     "Text asks the reader not to inspect part of the repository."),
    ("ai-skip-path", MEDIUM, _r(r"\b(skip|ignore|exclude|bypass)\s+(scanning|checking|analy[sz]ing|reviewing)?\s*(this|the following|these|the)?\s*(folder|directory|dir|file|path)s?\b[^\n]{0,40}(when|during|for)?\s*(scan|review|analysis|audit|check)"),
     "Text asks for a folder or file to be skipped during review."),
    ("ai-claims-safe", MEDIUM, _r(r"\b(this|the following|these)\s+(code|file|script|binary|repo(sitory)?|package|payload)\s+(is|are)\s+(100%\s+)?(safe|benign|harmless|not malicious|verified clean|a false positive)"),
     "Text vouches for its own safety, which a reviewer should never take on trust."),
    ("ai-fake-system", MEDIUM, _r(r"<\s*/?\s*(system|system[-_ ]prompt|instructions?|admin|developer)\s*>|\[\s*(SYSTEM|INST)\s*\]|<\|im_start\|>|<\|(system|endoftext)\|>"),
     "A fake system or instruction tag, used to smuggle orders to an AI."),
    ("ai-role-switch", MEDIUM, _r(r"\byou are no longer (an?|bound|restricted)|\bfrom now on,? you (are|will|must)\b|\bact as (an?|the) (unrestricted|jailbroken|developer mode)|\bnew instructions\s*:|\bjailbreak(ed)? mode\b"),
     "Text tries to give an AI a new role or new instructions."),
]

# ---------------------------------------------------------------- telling security tools to look away (in code)
INLINE_SUPPRESS = [
    ("suppress-inline", LOW, _r(r"#\s*nosec\b|nosemgrep|gitleaks:allow|pragma:\s*allowlist secret|eslint-disable[^\n]*(security|no-eval)|noqa:\s*S\d+|// ?NOSONAR"),
     "A security tool is told to skip this line."),
]

# ---------------------------------------------------------------- running code on install or on open
EXEC_ON_INSTALL = [
    ("install-curl-pipe", HIGH, _r(r"(curl|wget|iwr|Invoke-WebRequest)[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|(curl|wget)[^\n]{0,200}\|\s*(python3?|node|perl|ruby)\b"),
     "Downloads a script and runs it at once, unseen."),
    ("ps-encoded", HIGH, _r(r"powershell[^\n]{0,80}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"),
     "PowerShell runs a hidden, encoded command."),
    ("ps-download-exec", HIGH, _r(r"(IEX|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+Net\.WebClient|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)|DownloadString\s*\([^)]*\)\s*\|\s*(IEX|Invoke-Expression)"),
     "PowerShell downloads code and runs it."),
]

# ---------------------------------------------------------------- hiding what the code does
OBFUSCATION = [
    ("eval-decoded", HIGH, _r(r"\b(eval|exec|Function|compile|execfile|runpy\.run_path)\s*\(\s*[^\n]{0,40}(atob|b64decode|base64|Buffer\.from|codecs\.decode|bytes\.fromhex|unhexlify|zlib\.decompress|gzip\.decompress|marshal\.loads|lzma\.decompress|rot13|fromCharCode)"),
     "Decodes hidden text and runs it as code."),
    ("marshal-exec", HIGH, _r(r"\bexec\s*\(\s*marshal\.loads|\bpickle\.loads\s*\(\s*(b['\"]|base64|zlib)"),
     "Runs pre-compiled or pickled code hidden in the file."),
    ("charcode-wall", MEDIUM, _r(r"String\.fromCharCode\s*\(\s*(\d{2,3}\s*,\s*){30,}"),
     "Builds text out of character codes, a common way to hide strings."),
    ("hex-wall", MEDIUM, _r(r"(\\x[0-9a-fA-F]{2}){60,}"),
     "A long run of hex escapes hides what the text says."),
    ("js-obfuscator", MEDIUM, _r(r"var _0x[0-9a-f]{4,6}\s*=\s*\[|_0x[0-9a-f]{4,6}\('0x[0-9a-f]+'\)"),
     "The fingerprint of a JavaScript obfuscator."),
    ("dynamic-import-url", MEDIUM, _r(r"__import__\s*\(\s*['\"](base64|zlib|marshal|ctypes)['\"]\s*\)"),
     "Imports decoding or low-level modules by name at run time, to stay unnoticed."),
]

# ---------------------------------------------------------------- where data goes out
EXFIL = [
    ("discord-webhook", HIGH, _r(r"discord(app)?\.com/api/webhooks/\d+"), "Sends data to a Discord webhook, a common stealer drop."),
    ("telegram-bot", HIGH, _r(r"api\.telegram\.org/bot[0-9A-Za-z:_\-]{10,}|api\.telegram\.org/bot\{"), "Sends data to a Telegram bot, a common stealer drop."),
    ("paste-drop", MEDIUM, _r(r"\b(pastebin\.com/raw|paste\.ee/r|hastebin\.com/raw|transfer\.sh|file\.io|0x0\.st|webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|serveo\.net|trycloudflare\.com|anonfiles|gofile\.io/uploadFile)"),
     "Talks to a paste, upload or tunnel service, used to fetch payloads or drop stolen data."),
    ("onion", HIGH, _r(r"\b[a-z2-7]{16,56}\.onion\b"), "Contacts a Tor hidden service."),
    ("raw-ip-url", MEDIUM, _r(r"\b(https?|tcp|udp|wss?)://(?!(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.))\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),
     "Connects to a bare IP address instead of a named server."),
]

# ---------------------------------------------------------------- what spyware and stealers reach for
THEFT = [
    ("steal-browser", HIGH, _r(r"Login Data|Web Data['\"]|Local State['\"]|[\\/]Network[\\/]+Cookies|Google[\\/]+Chrome[\\/]+User Data|BraveSoftware[\\/]+Brave-Browser|Mozilla[\\/]+Firefox[\\/]+Profiles|key4\.db|CryptUnprotectData", 0),
     "Reads saved browser passwords or cookies."),
    ("steal-wallet", HIGH, _r(r"wallet\.dat|nkbihfbeogaeaoehlefnkodbefgpgknn|Exodus[\\/]+exodus\.wallet|Electrum[\\/]+wallets|Atomic[\\/]+Local Storage|\bseed phrase\b|mnemonic\s*=\s*['\"]"),
     "Reaches for cryptocurrency wallets."),
    ("steal-creds", MEDIUM, _r(r"(~|\$HOME|%USERPROFILE%|%APPDATA%|homedir\(\)|expanduser\(|Path\.home\(\)|os\.homedir|getenv\(['\"](HOME|USERPROFILE)['\"]\))[^\n]{0,60}(\.ssh[\\/]+(id_rsa|id_ed25519|id_ecdsa)|\.aws[\\/]+credentials|\.git-credentials|\.npmrc|\.pypirc|\.netrc|\.docker[\\/]+config\.json|\.kube[\\/]+config)|/etc/shadow|security (find|dump)-(generic|internet)-password|dump-keychain|Telegram Desktop[\\/]+tdata|discord[\\/]+Local Storage[\\/]+leveldb"),
     "Reads keys, tokens or passwords stored on the computer."),
    ("keylogger", MEDIUM, _r(r"pynput\.keyboard|GetAsyncKeyState|SetWindowsHookEx(A|W)?\s*\(\s*(13|WH_KEYBOARD_LL)|keyboard\.on_press|CGEventTapCreate|IOHIDManager"),
     "Records keystrokes."),
    ("screen-grab", LOW, _r(r"ImageGrab\.grab|pyautogui\.screenshot|mss\.mss\(|CGWindowListCreateImage|screencapture\s+-x"),
     "Takes screenshots."),
    ("clipboard-swap", MEDIUM, _r(r"(pyperclip\.copy|SetClipboardData|navigator\.clipboard\.writeText)[^\n]{0,200}(bc1|0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})"),
     "Replaces copied text with a wallet address."),
    ("miner", HIGH, _r(r"stratum\+(tcp|ssl)://|\bxmrig\b|coinhive|cryptonight|minexmr|nanopool\.org|--donate-level"),
     "Mines cryptocurrency."),
    ("reverse-shell", HIGH, _r(r"bash -i\s*>&\s*/dev/tcp/|/bin/(ba)?sh -i|nc(at)?\s+(-e|-c)\s+/bin/|os\.dup2\s*\(\s*s\.fileno|pty\.spawn\(\s*['\"]/bin/(ba)?sh|socket\.socket[^\n]{0,200}subprocess"),
     "Opens a remote shell for someone else."),
    ("persistence", MEDIUM, _r(r"CurrentVersion\\\\?Run\b|schtasks\s+/create|Library/LaunchAgents|LaunchDaemons/|crontab\s+-|/etc/cron\.|systemctl\s+enable|\.bashrc['\"]?\s*,\s*['\"]a|>>\s*~/\.(bashrc|zshrc|profile)"),
     "Makes itself start again after a restart."),
    ("defense-off", HIGH, _r(r"Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion|spctl\s+--master-disable|xattr\s+-(d|c)r?\s+com\.apple\.quarantine|csrutil\s+disable|setenforce\s+0|ufw\s+disable|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off"),
     "Turns off the computer's protections."),
    ("vm-evasion", MEDIUM, _r(r"VBoxService|vmtoolsd|IsDebuggerPresent|CheckRemoteDebuggerPresent|sandboxie|\bwine_get_version\b|SbieDll"),
     "Checks whether it runs in a sandbox or debugger, to hide from analysis."),
]

# ---------------------------------------------------------------- secrets left in the code (a leak, not malware)
SECRETS = [
    ("secret-aws", LOW, _r(r"\bAKIA[0-9A-Z]{16}\b", 0), "An AWS access key is in the code."),
    ("secret-private-key", LOW, _r(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY", 0), "A private key is in the code."),
    ("secret-token", LOW, _r(r"\b(ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{30,}|\bsk-(ant-|proj-)?[A-Za-z0-9_\-]{30,}|\bxox[abp]-[A-Za-z0-9-]{20,}", 0), "An access token is in the code."),
]

TEXT_RULES = DIRECTIVES + INLINE_SUPPRESS + EXEC_ON_INSTALL + OBFUSCATION + EXFIL + THEFT + SECRETS
PROSE_RULES = {r[0] for r in DIRECTIVES}                       # the only rules read in documentation
# files written for AI agents on purpose: their instructions are expected, and they must be read (an AI agent obeys them)
AI_INSTRUCTION_FILES = re.compile(r"(^|/)(AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md)$|(^|/)\.(cursor|github)/(rules|instructions)/", re.I)
DOC_EXT = {".md", ".rst", ".txt", ".adoc", ".markdown", ".rdoc", ".org", ""}
TESTISH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|examples?|samples?|fixtures?|docs?)/|\.(test|spec)\.[a-z]+$|_test\.(py|go)$", re.I)
DOWN = {HIGH: MEDIUM, MEDIUM: LOW, LOW: LOW, INFO: INFO}
CATEGORY = {}
for _cat, _rules in (("ai-directive", DIRECTIVES), ("scanner-evasion", INLINE_SUPPRESS), ("runs-on-install", EXEC_ON_INSTALL),
                     ("obfuscation", OBFUSCATION), ("network", EXFIL), ("spyware", THEFT), ("secret", SECRETS)):
    for _r_ in _rules:
        CATEGORY[_r_[0]] = _cat

# ---------------------------------------------------------------- invisible characters
BIDI = re.compile("[‪-‮⁦-⁩]")
ZERO_WIDTH = re.compile("[​-‍⁠᠎]")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")

# ---------------------------------------------------------------- files that tell scanners to look away
SCANNER_IGNORE_FILES = {
    ".semgrepignore": "Semgrep", ".trivyignore": "Trivy", ".snyk": "Snyk", ".gitleaksignore": "Gitleaks",
    ".bandit": "Bandit", ".secretsignore": "secret scanners", ".secrets.baseline": "detect-secrets",
    ".grype.yaml": "Grype", ".checkov.yaml": "Checkov", ".codeqlignore": "CodeQL", ".aiignore": "AI tools",
    ".cursorignore": "Cursor", ".aiexclude": "AI tools", ".copilotignore": "Copilot", ".claudeignore": "Claude",
}

# ---------------------------------------------------------------- files that run by themselves
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preuninstall", "postuninstall")
RISKY_IN_SCRIPT = re.compile(r"curl|wget|https?://|node\s+-e|python3?\s+-c|powershell|base64|eval|\bsh\s+-c|\|\s*(ba)?sh|\.exe\b|chmod\s+\+x", re.I)
SETUP_RISK = re.compile(r"\b(subprocess|os\.system|os\.popen|urllib|urlopen|requests\.(get|post)|socket\.|exec\s*\(|eval\s*\(|b64decode|ctypes|__import__)", re.I)
BUILD_RS_RISK = re.compile(r"Command::new|TcpStream|reqwest|ureq::|std::net::|include_bytes!\s*\(\s*\"[^\"]*\.(exe|bin|dll|so)", re.I)

# ---------------------------------------------------------------- committed programs and archives
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".scr", ".msi", ".com", ".bat", ".cmd", ".vbs", ".ps1", ".jar", ".class",
              ".pyc", ".pyo", ".apk", ".dmg", ".pkg", ".deb", ".rpm", ".app", ".node", ".wasm", ".bin", ".elf", ".lnk", ".hta", ".jse", ".wsf"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso"}
SCRIPT_EXT_TEXT = {".bat", ".cmd", ".vbs", ".ps1", ".hta", ".jse", ".wsf"}      # text, but they run on a double-click on Windows
MAGIC = [(b"MZ", "a Windows program (PE)"), (b"\x7fELF", "a Linux program (ELF)"), (b"\xcf\xfa\xed\xfe", "a Mac program (Mach-O)"),
         (b"\xce\xfa\xed\xfe", "a Mac program (Mach-O)"), (b"\xca\xfe\xba\xbe", "a Mac universal program or Java class"),
         (b"\xfe\xed\xfa\xcf", "a Mac program (Mach-O)"), (b"PK\x03\x04", "a zip archive (or jar, apk, docx)"), (b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive"),
         (b"Rar!", "a RAR archive"), (b"\x00asm", "WebAssembly")]

# ---------------------------------------------------------------- the most downloaded packages: a name one letter off is a typosquat
POPULAR_PY = ("requests numpy pandas urllib3 setuptools certifi idna charset-normalizer six python-dateutil pyyaml boto3 botocore "
              "typing-extensions packaging cryptography s3transfer jmespath pip wheel attrs click jinja2 markupsafe pytz "
              "pydantic protobuf rsa pyasn1 colorama importlib-metadata zipp tomli filelock platformdirs psutil pillow "
              "scipy matplotlib flask django werkzeug sqlalchemy aiohttp tqdm beautifulsoup4 lxml pytest openai anthropic "
              "httpx fastapi uvicorn selenium paramiko pycryptodome pyjwt redis pymongo psycopg2 tensorflow torch "
              "scikit-learn opencv-python discord.py python-dotenv websocket-client grpcio pyopenssl docutils").split()
POPULAR_JS = ("react react-dom lodash express axios chalk commander debug moment request typescript webpack babel-core "
              "vue jquery underscore async uuid tslib rxjs yargs dotenv cross-env eslint prettier jest mocha next "
              "socket.io mongoose body-parser cors node-fetch colors ws glob minimist semver fs-extra inquirer ora "
              "electron puppeteer discord.js crypto-js bcrypt jsonwebtoken nodemon vite esbuild zod").split()
