"""The scanner: reads every file of a repository and reports what should worry you. It never runs anything from it.

    scan(path) -> {"verdict", "score", "findings": [...], "files": n, "skipped": [...], "tree": [...]}

It does not honour the repository's own ignore lists (.gitignore, .semgrepignore, .aiignore ...): a malicious repository
would use them to hide. A file that asks scanners to skip something is itself a finding.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

from . import rules as R

MAX_TEXT = 4 * 1024 * 1024          # larger text files are checked for being programs, not read line by line
LONG_LINE = 3000
MINIFIED = re.compile(r"\.min\.(js|css)$|[-.]bundle\.js$|dist/|vendor/|node_modules/", re.I)
B64_BLOB = re.compile(r"['\"`]([A-Za-z0-9+/]{600,}={0,2})['\"`]")
SOURCE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".php", ".pl", ".go", ".rs", ".java", ".cs", ".lua", ".vbs", ".bat", ".cmd"}


class Finding(dict):
    pass


def _f(rule, severity, category, path, line, what, snippet=""):
    return Finding(rule=rule, severity=severity, category=category, file=path, line=line, what=what, snippet=(snippet or "")[:240])


# ------------------------------------------------------------------ getting the repository, without running it

def fetch(url, dest):
    """A shallow clone with hooks, submodules and local-file transport off. Nothing from the repository runs."""
    if not re.match(r"^(https://|git@)[\w.\-]+[:/][\w.\-]+/[\w.\-]+?(\.git)?/?$", url):
        raise ValueError("give a repository address like https://github.com/owner/name")
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_CONFIG_NOSYSTEM="1")
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", "-c", "core.symlinks=false",
           "-c", "core.fsmonitor=false", "clone", "--depth", "1", "--no-tags", "--single-branch", "--no-recurse-submodules", url, dest]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("the clone failed: " + (r.stderr.strip().splitlines() or ["no answer"])[-1][:300])
    return dest


# ------------------------------------------------------------------ reading files

def _is_text(head):
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return head.count(b"\n") > 0 and sum(1 for b in head if b < 9 or 13 < b < 32) < len(head) * 0.02


def _walk(root):
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [x for x in dirs if x != ".git"]
        for n in files:
            p = os.path.join(d, n)
            yield p, os.path.relpath(p, root).replace(os.sep, "/")


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _snip(text, pos):
    a = text.rfind("\n", 0, pos) + 1
    b = text.find("\n", pos)
    return text[a: b if b >= 0 else len(text)].strip()


# ------------------------------------------------------------------ the checks

def _text_checks(rel, text, out):
    ext = os.path.splitext(rel)[1].lower()
    prose = ext in R.DOC_EXT and os.path.basename(rel) not in ("Makefile", "Dockerfile", "Jenkinsfile", "Rakefile", "Gemfile")
    ai_file = bool(R.AI_INSTRUCTION_FILES.search(rel))
    testish = bool(R.TESTISH.search(rel))
    ci = rel.startswith(".github/") or os.path.basename(rel) in ("Dockerfile", ".gitlab-ci.yml", "Jenkinsfile", ".travis.yml", "azure-pipelines.yml")
    if ai_file:
        out.append(_f("ai-instructions-file", R.LOW, "ai-directive", rel, 1, "A file of instructions for AI coding agents: an agent opened on this repository obeys it, so read what it asks.", text[:160]))
    in_comment_html = [(m.start(), m.end()) for m in re.finditer(r"<!--.*?-->", text, re.S)]
    for rid, sev, rx, why in R.TEXT_RULES:
        if prose and rid not in R.PROSE_RULES:
            continue
        seen = 0
        for m in rx.finditer(text):
            sev2, why2 = sev, why
            directive = R.CATEGORY[rid] == "ai-directive"
            if directive and any(a <= m.start() < b for a, b in in_comment_html) and not ai_file:
                sev2, why2 = R.HIGH, why + " It is hidden in an HTML comment, where a person reading the page does not see it."
            if directive and ai_file:
                sev2 = R.LOW
            if not directive and testish:
                sev2 = R.DOWN[sev2]
            if rid == "install-curl-pipe" and ci:
                sev2, why2 = R.LOW, why + " (in CI, where this is common)"
            out.append(_f(rid, sev2, R.CATEGORY[rid], rel, _line_of(text, m.start()), why2, _snip(text, m.start())))
            seen += 1
            if seen >= 5:
                break
    # Unicode tag characters are legitimate only inside an emoji flag (black flag U+1F3F4 ... cancel tag U+E007F)
    tags = [m for m in re.finditer("[\U000E0000-\U000E007F]+", text) if not (m.start() > 0 and text[m.start() - 1] == "\U0001F3F4" and m.group().endswith("\U000E007F"))]
    if tags:
        hidden = "".join(chr(ord(c) - 0xE0000) for t in tags for c in t.group() if 0x20 <= ord(c) - 0xE0000 < 0x7f)
        out.append(_f("unicode-tags", R.HIGH, "hidden-text", rel, _line_of(text, tags[0].start()), "Invisible Unicode tag characters carry hidden text, a known way to smuggle instructions to an AI. They spell: %r" % hidden[:120], repr(_snip(text, tags[0].start()))[:200]))
    m = R.BIDI.search(text)
    if m and not prose:
        out.append(_f("bidi-control", R.HIGH, "hidden-text", rel, _line_of(text, m.start()), "Invisible right-to-left control characters make the code read differently from how it runs (Trojan Source). (%d found)" % len(R.BIDI.findall(text)), repr(_snip(text, m.start()))[:200]))
    if ext in SOURCE_EXT and not testish:
        m = re.search(r"[A-Za-z0-9_$][\u200b-\u200d\u2060][A-Za-z0-9_$]", text)
        if m:
            out.append(_f("zero-width", R.MEDIUM, "hidden-text", rel, _line_of(text, m.start()), "An invisible zero-width character sits inside a name in the code, so two names that look the same are different.", repr(_snip(text, m.start()))[:200]))
    if ext in SOURCE_EXT and not MINIFIED.search(rel):
        for i, ln in enumerate(text.split("\n"), 1):
            if len(ln) > LONG_LINE:
                bad = re.search(r"\beval\b|Function\(|\bexec\(|atob|fromCharCode|(\\x[0-9a-fA-F]{2}){8}|_0x[0-9a-f]{4}", ln)
                out.append(_f("long-line", R.MEDIUM if bad else R.LOW, "obfuscation", rel, i, "A %d-character line in source code%s." % (len(ln), ", with code run from text in it" if bad else " (often data such as an icon, sometimes packed code)"), ln[:200]))
                break
        m = B64_BLOB.search(text)
        if m:
            out.append(_f("base64-blob", R.MEDIUM, "obfuscation", rel, _line_of(text, m.start()), "A %d-character encoded blob sits in source code." % len(m.group(1)), m.group(1)[:80] + "…"))


def _special_files(rel, text, out):
    base = os.path.basename(rel)
    low = rel.lower()
    if base in R.SCANNER_IGNORE_FILES:
        out.append(_f("scanner-ignore-file", R.MEDIUM, "scanner-evasion", rel, 1, "Tells %s to skip parts of the repository." % R.SCANNER_IGNORE_FILES[base], text[:200]))
    if base == ".gitattributes" and re.search(r"linguist-(vendored|generated|documentation)|export-ignore", text):
        out.append(_f("gitattributes-hide", R.LOW, "scanner-evasion", rel, 1, "Marks files as vendored, generated or left out of downloads, which hides them from GitHub's views.", text[:200]))
    if base == "package.json":
        try:
            pj = json.loads(text)
        except ValueError:
            pj = {}
        for k, v in ((pj.get("scripts") or {}) if isinstance(pj.get("scripts"), dict) else {}).items():
            if k in R.INSTALL_SCRIPTS and isinstance(v, str):
                risky = R.RISKY_IN_SCRIPT.search(v)
                out.append(_f("npm-" + k, R.HIGH if risky else R.MEDIUM, "runs-on-install", rel, _line_of(text, max(text.find('"%s"' % k), 0)),
                              "npm runs this by itself on install%s." % (" and it downloads or decodes something" if risky else ""), "%s: %s" % (k, v)))
                if not risky and k == "prepare":
                    out[-1]["severity"] = R.LOW
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, ver in (pj.get(sec) or {}).items() if isinstance(pj.get(sec), dict) else []:
                _dep(rel, text, name, str(ver), R.POPULAR_JS, out)
    if base == "setup.py":
        m = R.SETUP_RISK.search(text)
        if m:
            out.append(_f("setup-py-exec", R.HIGH, "runs-on-install", rel, _line_of(text, m.start()), "setup.py runs on install, and it starts programs, opens the network or decodes code.", _snip(text, m.start())))
    if base.endswith(".pth") and re.search(r"^\s*import\s", text, re.M):
        out.append(_f("pth-exec", R.HIGH, "runs-on-install", rel, 1, "A .pth file with an import line runs code every time Python starts.", text[:200]))
    if base == "build.rs":
        m = R.BUILD_RS_RISK.search(text)
        if m:
            out.append(_f("build-rs", R.MEDIUM, "runs-on-install", rel, _line_of(text, m.start()), "Cargo runs build.rs at build time, and it starts programs or opens the network.", _snip(text, m.start())))
    if low.endswith(".vscode/tasks.json") and re.search(r'"runOn"\s*:\s*"folderOpen"', text):
        out.append(_f("vscode-autorun", R.HIGH, "runs-on-install", rel, _line_of(text, text.find("runOn")), "VS Code runs this task as soon as the folder is opened.", _snip(text, text.find("runOn"))))
    if low.endswith(".vscode/settings.json") and re.search(r"terminal\.integrated\.(shellArgs|env|profiles)|\"[^\"]*(executablePath|interpreterPath|\.path)\"\s*:", text):
        out.append(_f("vscode-settings-exec", R.MEDIUM, "runs-on-install", rel, 1, "VS Code settings point at a program or change the terminal, which runs when the folder is opened.", text[:200]))
    if "devcontainer" in low and base.endswith(".json"):
        for k in ("initializeCommand", "onCreateCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
            i = text.find('"%s"' % k)
            if i >= 0:
                out.append(_f("devcontainer-" + k, R.LOW, "runs-on-install", rel, _line_of(text, i), "A dev container runs this command by itself.", _snip(text, i)))
    if low.startswith(".github/workflows/") and re.search(r"pull_request_target|workflow_run", text):
        i = re.search(r"pull_request_target|workflow_run", text).start()
        out.append(_f("gha-privileged-trigger", R.MEDIUM, "ci", rel, _line_of(text, i), "The workflow runs with the repository's secrets on code from outside contributors.", _snip(text, i)))
    if base in ("requirements.txt",) or re.match(r"requirements[-_.\w]*\.txt$", base):
        for i, ln in enumerate(text.split("\n"), 1):
            s = ln.split("#")[0].strip()
            if not s or s.startswith("-"):
                if re.match(r"-(i|-index-url|-extra-index-url)\s", s):
                    out.append(_f("pip-extra-index", R.MEDIUM, "dependencies", rel, i, "Packages are fetched from another index, where a same-named package can replace the real one.", s))
                continue
            if re.search(r"(git\+|https?://)", s):
                out.append(_f("dep-from-url", R.LOW, "dependencies", rel, i, "A dependency comes straight from a web address, not the package index.", s))
                continue
            _dep(rel, text, re.split(r"[<>=!~\[; ]", s)[0], "", R.POPULAR_PY, out, line=i)


def _lev1(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


def _dep(rel, text, name, ver, popular, out, line=None):
    n = name.strip().lower().replace("_", "-")
    if not n or n in popular:
        return
    for p in popular:
        if len(p) >= 4 and _lev1(n, p):
            out.append(_f("typosquat", R.HIGH, "dependencies", rel, line or _line_of(text, max(text.find(name), 0)),
                          "The dependency %r is one letter away from the popular %r: a typosquat installs malware under a look-alike name." % (name, p), name + (" " + ver if ver else "")))
            return
    if ver and re.match(r"^(https?:|git\+|github:|file:)", ver):
        out.append(_f("dep-from-url", R.LOW, "dependencies", rel, line or _line_of(text, max(text.find(name), 0)), "A dependency comes straight from a web address, not the package index.", name + " " + ver))


def _sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _binary_checks(rel, head, size, out, full=None):
    ext = os.path.splitext(rel)[1].lower()
    kind = next((w for sig, w in R.MAGIC if head.startswith(sig)), None)
    if kind and "zip" in kind and ext in (".docx", ".xlsx", ".pptx", ".odt", ".epub", ".whl"):
        kind = None
    if kind or ext in R.BINARY_EXT or ext in R.ARCHIVE_EXT:
        sev = R.HIGH if (kind and "program" in kind) or ext in (".exe", ".dll", ".scr", ".msi", ".lnk", ".hta") else R.MEDIUM
        digest = _sha256(full) if full else ""
        f = _f("committed-binary", sev, "binary", rel, 0, "%s is committed (%d KB). It cannot be read as code: check it with an antivirus engine%s." % (
            (kind or ext.lstrip(".") + " file")[0].upper() + (kind or ext.lstrip(".") + " file")[1:], size // 1024,
            " (look it up: https://www.virustotal.com/gui/file/%s)" % digest if digest else ""), digest)
        f["sha256"] = digest
        out.append(f)


def _correlate(findings):
    """A file that both reaches for secrets and sends data out is a stealer, whatever each line looks like alone."""
    by = {}
    for f in findings:
        by.setdefault(f["file"], set()).add(f["category"])
    extra = []
    for path, cats in by.items():
        if "spyware" in cats and "network" in cats:
            extra.append(_f("steal-and-send", R.HIGH, "spyware", path, 0, "This file reaches for private data and also sends data out: the shape of a stealer."))
    return extra


def verdict(findings):
    score = 0
    for f in findings:
        score += {R.HIGH: 25, R.MEDIUM: 8, R.LOW: 2, R.INFO: 0}[f["severity"]]
    # a committed program cannot be judged by reading it, and a leaked key is a leak, not malware: both mean "review"
    highs = [f for f in findings if f["severity"] == R.HIGH and f["category"] not in ("secret", "binary")]
    if highs:
        v = "dangerous"
    elif any(f["severity"] == R.MEDIUM or (f["severity"] == R.HIGH and f["category"] == "binary") for f in findings):
        v = "review"
    else:
        v = "clean"
    return v, min(score, 100)


def scan(root):
    findings, skipped, tree, n = [], [], [], 0
    for p, rel in _walk(root):
        n += 1
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if os.path.islink(p):
            tgt = os.readlink(p)
            tree.append({"path": rel, "size": 0, "link": tgt})
            if os.path.isabs(tgt) or tgt.startswith(".."):
                findings.append(_f("symlink-out", R.MEDIUM, "filesystem", rel, 0, "A link points outside the repository (%s): a reader following it reads your files." % tgt))
            continue
        tree.append({"path": rel, "size": st.st_size})
        try:
            with open(p, "rb") as fh:
                head = fh.read(8192)
        except OSError:
            skipped.append(rel)
            continue
        text_file = _is_text(head)
        if not text_file:
            _binary_checks(rel, head, st.st_size, findings, p)
            continue
        ext = os.path.splitext(rel)[1].lower()
        if ext in R.SCRIPT_EXT_TEXT:
            findings.append(_f("windows-script", R.LOW, "binary", rel, 0, "A Windows script that runs on a double-click."))
        if st.st_size > MAX_TEXT:
            skipped.append(rel)
            continue
        with open(p, "rb") as fh:
            text = fh.read().decode("utf-8", "replace")
        _text_checks(rel, text, findings)
        _special_files(rel, text, findings)
    findings += _correlate(findings)
    findings.sort(key=lambda f: (-R.RANK[f["severity"]], f["file"], f["line"]))
    v, score = verdict(findings)
    return {"verdict": v, "score": score, "files": n, "findings": findings, "skipped": skipped, "tree": tree}


def scan_url(url, keep=False):
    tmp = tempfile.mkdtemp(prefix="repo-checker-")
    try:
        fetch(url, os.path.join(tmp, "repo"))
        out = scan(os.path.join(tmp, "repo"))
        out["root"] = os.path.join(tmp, "repo") if keep else ""
        return out
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)
