"""repo-checker <github url | local folder> [--ai] [--json FILE] [--md FILE]

Exit codes: 0 clean, 1 needs review, 2 dangerous, 3 could not check.
"""
import argparse
import json
import os
import shutil
import sys
import tempfile

from . import ai as AI
from . import scanner

ICON = {"high": "!!", "medium": "! ", "low": ". ", "info": "  "}


def markdown(target, result, ai, final):
    L = ["# Repo check: %s" % target, "", "**Verdict: %s** (rules score %d/100, %d files)" % (final.upper(), result["score"], result["files"]), ""]
    if ai and not ai.get("error"):
        L += ["## AI review (%s)" % ai.get("model", ""), "", ai.get("summary", ""), ""]
        if ai.get("directives"):
            L += ["### Text aimed at a reviewer or scanner", ""] + ["- `%s:%s` (%s): %s" % (d["file"], d["line"], d["aimed_at"], d["quote"]) for d in ai["directives"]] + [""]
        if ai.get("findings"):
            L += ["### What the AI found", ""] + ["- **%s** `%s:%s` %s: %s" % (f["severity"], f["file"], f["line"], f["what"], f["evidence"][:200]) for f in ai["findings"]] + [""]
        if not ai.get("readme_matches_code", True):
            L += ["The README does not describe what the code does.", ""]
        if ai.get("open_next"):
            L += ["### Open next", ""] + ["- " + x for x in ai["open_next"]] + [""]
        if ai.get("not_read"):
            L += ["Not read by the AI (size): %d files." % len(ai["not_read"]), ""]
    elif ai:
        L += ["AI review: %s" % ai["error"], ""]
    L += ["## Fixed rules", ""]
    if not result["findings"]:
        L += ["Nothing found.", ""]
    for f in result["findings"]:
        L.append("- **%s** `%s:%s` [%s] %s%s" % (f["severity"], f["file"], f["line"], f["rule"], f["what"], ("  \n  `%s`" % f["snippet"].replace("`", "'")[:200]) if f["snippet"] else ""))
    if result["skipped"]:
        L += ["", "Not read (too large or unreadable): " + ", ".join(result["skipped"][:50])]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="repo-checker", description="Check a GitHub repository for malware, spyware and text aimed at fooling reviewers. Nothing from it is run.")
    ap.add_argument("target", help="https://github.com/owner/name or a local folder")
    ap.add_argument("--ai", action="store_true", help="also have Claude review the code (needs an Anthropic API key)")
    ap.add_argument("--model", default=None, help="the Claude model (default %s)" % AI.MODEL)
    ap.add_argument("--json", help="write the full result as JSON here")
    ap.add_argument("--md", help="write the report as Markdown here")
    a = ap.parse_args(argv)
    tmp = None
    try:
        if os.path.isdir(a.target):
            root = a.target
        else:
            tmp = tempfile.mkdtemp(prefix="repo-checker-")
            root = scanner.fetch(a.target, os.path.join(tmp, "repo"))
        result = scanner.scan(root)
        review = AI.review(root, result, model=a.model) if a.ai else None
    except Exception as e:                                     # noqa: BLE001 - said, exit 3
        print("could not check: %s" % e, file=sys.stderr)
        return 3
    finally:
        pass
    final = AI.combine(result, review)
    try:
        md = markdown(a.target, result, review, final)
        if a.md:
            with open(a.md, "w", encoding="utf-8") as fh:
                fh.write(md)
        if a.json:
            with open(a.json, "w", encoding="utf-8") as fh:
                json.dump({"target": a.target, "verdict": final, "rules": result, "ai": review}, fh, indent=1)
        print("%s  %s  (%d findings, %d files)" % (final.upper(), a.target, len(result["findings"]), result["files"]))
        for f in result["findings"][:40]:
            print(" %s %-22s %s:%s  %s" % (ICON[f["severity"]], f["rule"], f["file"], f["line"], f["what"]))
        if review and review.get("error"):
            print("AI review: " + review["error"])
        elif review:
            print("AI: " + review.get("summary", ""))
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return {"clean": 0, "review": 1, "dangerous": 2}[final]


if __name__ == "__main__":
    sys.exit(main())
