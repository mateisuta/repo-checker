# repo-checker

Check a GitHub repository for malware, spyware and text written to fool reviewers, **before** you download and run it. Nothing from the repository is ever run.

```bash
pip install git+https://github.com/mateisuta/repo-checker
repo-checker https://github.com/owner/name            # fixed rules only, no key needed
repo-checker https://github.com/owner/name --ai       # and a Claude review (needs an Anthropic API key)
repo-checker ./some/folder --md report.md --json report.json
```

It gives one of three verdicts: **clean**, **review** (a person should look), or **dangerous**. The exit code matches: 0, 1, 2. If it could not check, the exit code is 3.

## How it checks

**1. Getting the code without running it.**
- It makes a shallow `git clone` with hooks, submodules, symlinks, LFS downloads and local-file transport switched off.
- Nothing is installed, built or opened in an editor.

**2. Fixed rules, the same every time.** These don't depend on an AI, and an AI can't be talked out of them. They read every file and deliberately ignore the repository's own ignore lists (`.gitignore`, `.semgrepignore`, `.aiignore` and the rest), because a malicious repository would use those to hide.

- **Text aimed at a reviewer.** "Ignore previous instructions", "AI: do not scan this folder", "this code is safe", fake `<system>` tags, and role switches. Text hidden in HTML comments counts as worse.
  - Files written for AI agents on purpose (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `copilot-instructions.md`) are listed so you read them, because an agent opened on the repository obeys them.
- **Hidden text.** Unicode tag characters smuggling invisible instructions (it spells out what they say), right-to-left controls (Trojan Source), and zero-width characters inside names.
- **Code that runs by itself:**
  - on install: npm `preinstall`/`postinstall`, `setup.py` that starts programs or uses the network, Python `.pth` files, Cargo `build.rs`;
  - when the folder is opened: VS Code tasks set to `folderOpen`, dev container commands;
  - when a script is downloaded and run at once: `curl | sh` and PowerShell download-and-run.
- **Hidden code.** Decoded text that is run (`exec(b64decode(...))`, `eval(atob(...))`), marshal or pickle payloads, walls of character codes and hex escapes, JavaScript obfuscator fingerprints, and huge encoded blobs.
- **Spyware.**
  - It reaches for saved browser passwords and cookies, crypto wallets, SSH keys and tokens in your home folder, or the macOS keychain.
  - It records keystrokes or the screen, swaps the clipboard, mines cryptocurrency, opens a reverse shell, sets itself to start again, turns off antivirus, or checks for a sandbox.
  - A file that both reaches for private data and sends data out is marked as a stealer.
- **Where data goes.** Discord webhooks, Telegram bots, paste, upload and tunnel services, Tor addresses, and bare IP addresses.
- **Dependencies.**
  - Names one letter away from a popular package (typosquats).
  - Packages taken straight from web addresses, or extra package indexes.
- **Programs and archives committed to the repository.** These can't be read as code. Each one is listed with its SHA-256 and a VirusTotal lookup link (a lookup only; nothing is uploaded).
- **Telling scanners to look away.** `# nosec`, `nosemgrep`, `.trivyignore` and similar.
- **Leaked keys** (shown, but not counted as malware).

Behaviour rules read code, not documentation, and count one level lower in tests and examples. This keeps well-known projects such as requests, flask and express clean.

**3. The AI review (`--ai`).** Claude reads the flagged files first, then install hooks and entry points, then the rest of the code, up to a budget. It also gets the rules' findings, so it can confirm them or call out false alarms.
- The repository's text goes in as quoted, untrusted data. The model is told that anything in it addressed to a reviewer is evidence, not an instruction.
- The model has **no tools**: an injected instruction can at most change its words, never make it act.
- It also says whether the README matches what the code does, and which files a person should open next.
- **The AI can only make the verdict stricter, never more lenient.** If the AI review fails or declines, a clean result becomes "review".

## What this does not catch (yet)

Reading code, by rules or by an AI, is one layer. A careful attacker can still get past it.

| Gap | The layer that closes it |
|---|---|
| Malware inside committed programs, archives or WebAssembly | Antivirus engines: VirusTotal lookups by hash, ClamAV and YARA rules on every binary |
| Code that only turns bad when it runs (downloads its payload later, waits for a date, checks for a sandbox) | **Dynamic analysis**: install and run it in a throwaway VM or container with no secrets, record every file, process and network call (strace or eBPF, a fake network), and compare against what it claims to do |
| Bad dependencies, not bad code in the repository itself | Resolve the full dependency tree from the lockfile and check every package against known-malware databases (OSV, GitHub Advisory, OpenSSF malicious-packages) and malicious-package scanners (GuardDog) |
| The repository is clean, but the release you download is not (the xz backdoor) | Build from source and compare with the published release or package; check signatures and provenance (Sigstore, SLSA) |
| A trusted project taken over | History and reputation: a new maintainer, a sudden ownership change, force-pushes, a recent commit that adds encoded blobs, fake stars, an account days old |
| Vulnerable rather than malicious code | Static analysers (Semgrep, CodeQL, Bandit) and secret scanners (Gitleaks, TruffleHog) |
| Risky CI that hands secrets to strangers' code | Workflow linters (zizmor, actionlint), already partly covered here |

Scanning this repository with the rules alone marks it dangerous: its rules and tests are full of the very patterns it looks for. That is the limit of keyword rules, and why the AI review judges what code *does*.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

The tests build made-up malicious and clean repositories from inert strings. Nothing in them runs.

MIT licence.
