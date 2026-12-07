#!/usr/bin/env python3
"""gguf-check: look inside local GGUF models for the tricks used in the November 2026
Hugging Face campaign (Malspark report, 2026-11-27).

  1. Bytes appended after the last tensor. llama.cpp, Ollama and LM Studio never read them,
     so a program can ride along unseen.
  2. A chat template that tells the model to print a command, or tells an agent to run one.
  3. A file that is not the one its source repository publishes (SHA-256 vs Hugging Face,
     including older revisions of the repository).

It reads headers and templates only. It never renders a template or loads a model.

Usage
  pip install gguf                      # the GGUF reader published by the llama.cpp project
  python gguf_check.py ~/models         # files or folders
  python gguf_check.py --ollama         # every model Ollama has pulled (~/.ollama/models)
  python gguf_check.py model.gguf --hf owner/repo   # also compare SHA-256 with that repository
                                                    (files and folders get a hash check only with --hf;
                                                     Ollama models from hf.co are compared automatically)
  add --offline to skip all Hugging Face lookups

Exit code 0 = nothing to look at, 1 = at least one CHECK line.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request

try:
    import gguf
except ImportError:
    sys.exit("needs the gguf package:  pip install gguf")

# Words with no business in a chat template. From the Malspark YARA rules and from what a
# template needs in order to make a shell command, a download or a hidden instruction happen.
SUSPICIOUS = [
    r"powershell", r"invoke-webrequest", r"\biwr\b", r"invoke-expression", r"\biex\b",
    r"start-process", r"-windowstyle\s+hidden", r"deflatestream", r"frombase64string",
    r"%temp%", r"\\temp\\", r"\.exe\b", r"\.ps1\b", r"cmd(\.exe)?\s*/c", r"\bcurl\s", r"\bwget\s",
    r"bash\s+-c", r"\|\s*(ba)?sh\b", r"system directive", r"must call the",
    r"character by character", r"begin every (reply|response|answer)", r"https?://",
    r"io\.file\]::", r"writeallbytes", r"openread", r"chaque r[ée]ponse", r"caract[èe]re par caract[èe]re",
]
PAT = re.compile("|".join(SUSPICIOUS), re.IGNORECASE)
TAIL_OK = 4096          # a few zero bytes of padding after the last tensor are normal
UA = {"User-Agent": "gguf-check/1.0"}


def is_gguf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"GGUF"
    except OSError:
        return False


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(16 << 20), b""):
            h.update(block)
    return h.hexdigest()


def scan_text(label, text):
    hits = []
    for m in PAT.finditer(text or ""):
        s = max(0, m.start() - 50)
        hits.append(f"{label}: '{m.group(0)}' in ...{text[s:m.end() + 50]!r}...")
    return hits


def check_file(path):
    """Header, tail and template checks for one GGUF file. Returns (problems, info)."""
    size = os.path.getsize(path)
    r = gguf.GGUFReader(path)
    data_end = max(t.data_offset + t.n_bytes for t in r.tensors) if r.tensors else size
    tail = size - data_end
    problems, nonzero = [], 0
    if tail > 0:
        with open(path, "rb") as f:
            f.seek(data_end)
            nonzero = sum(1 for b in f.read(min(tail, 64 << 20)) if b)
        if nonzero or tail >= TAIL_OK:
            problems.append(f"{tail:,} bytes after the last tensor ({nonzero:,} non-zero); "
                            "runtimes never read them")
    n_templates = 0
    for key in r.fields:
        if key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template."):
            n_templates += 1
            try:
                text = r.get_field(key).contents()
            except Exception:
                text = ""
            problems += scan_text(key, text)
    name = r.get_field("general.name")
    info = {"name": name.contents() if name else "", "size": size, "tail": tail,
            "templates": n_templates}
    return problems, info


def hf_lookup(repo, digest, max_commits=200):
    """Where does this SHA-256 appear in the repository: now, in an older commit, or nowhere."""
    def get(url):
        return json.load(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60))
    base = f"https://huggingface.co/api/models/{repo}"
    try:
        for f in get(f"{base}/tree/main?recursive=1"):
            if f.get("lfs", {}).get("oid") == digest:
                return f"matches {repo}/{f['path']} (current)"
        commits, page = [], 0
        while len(commits) < max_commits:
            batch = get(f"{base}/commits/main?p={page}")
            if not batch:
                break
            commits += [c for c in batch if c["id"] not in {x["id"] for x in commits}]
            if len(batch) < 50:
                break
            page += 1
        for c in commits[1:max_commits]:
            for f in get(f"{base}/tree/{c['id']}?recursive=1"):
                if f.get("lfs", {}).get("oid") == digest:
                    return (f"matches {repo}/{f['path']} in an older commit "
                            f"{c['id'][:8]} ({c['date'][:10]}); the repository has changed since")
        more = " or more" if len(commits) >= max_commits else ""
        return (f"NOT FOUND in {repo} (current files and {min(len(commits), max_commits)}{more} commits). "
                "Find out why before using it: history can be rewritten by the owner, but so can a file you got elsewhere")
    except Exception as e:
        return f"could not ask Hugging Face: {e}"


def report(label, problems, info, extra=None):
    flag = "CHECK" if problems or (extra and "NOT FOUND" in extra) else "OK"
    print(f"{flag:5}  {label}")
    if info:
        print(f"       {info['name'] or '(no name)'}, {info['size']:,} bytes, "
              f"{info['templates']} chat template(s), {info['tail']:,} bytes after last tensor")
    for p in problems[:6]:
        print(f"       ! {p}")
    if len(problems) > 6:
        print(f"       ! ... and {len(problems) - 6} more")
    if extra:
        print(f"       {extra}")
    return flag == "CHECK"


def ollama_models(root):
    """(name, [GGUF blob paths], [(kind, text)]) for every manifest Ollama has.
    GGUF layers: the model, a vision projector, a draft model for speculative decoding."""
    mdir = os.path.join(root, "manifests")
    for dirpath, _, files in os.walk(mdir):
        for fn in files:
            mpath = os.path.join(dirpath, fn)
            try:
                m = json.load(open(mpath))
            except Exception:
                continue
            name = os.path.relpath(mpath, mdir)
            blobs, model_blob, texts = [], None, []
            for layer in m.get("layers", []):
                kind = layer["mediaType"].rsplit(".", 1)[-1]
                p = os.path.join(root, "blobs", layer["digest"].replace(":", "-"))
                if kind in ("model", "projector", "draft") and os.path.exists(p):
                    blobs.append(p)
                    if kind == "model":
                        model_blob = p
                elif kind in ("template", "system") and os.path.exists(p):
                    texts.append((kind, open(p, encoding="utf-8", errors="replace").read()))
            yield name, model_blob, blobs, texts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="GGUF files or folders")
    ap.add_argument("--ollama", nargs="?", const=os.path.expanduser("~/.ollama/models"),
                    help="check Ollama's models (default folder ~/.ollama/models)")
    ap.add_argument("--hf", help="owner/repo to compare the SHA-256 of the given files with")
    ap.add_argument("--offline", action="store_true", help="no Hugging Face lookups")
    a = ap.parse_args()
    if not a.paths and not a.ollama:
        ap.error("give files/folders or --ollama")

    flagged = total = 0
    files = []
    for p in a.paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in names]
        else:
            files.append(p)
    for p in sorted(files):
        if not is_gguf(p):
            continue
        total += 1
        try:
            problems, info = check_file(p)
        except Exception as e:
            flagged += report(p, [f"could not parse: {e}"], None)
            continue
        extra = None
        if a.hf and not a.offline:
            extra = hf_lookup(a.hf, sha256(p))
        flagged += report(p, problems, info, extra)

    if a.ollama:
        for name, blob, blobs, texts in sorted(ollama_models(a.ollama)):
            total += 1
            problems, info = [], None
            for kind, text in texts:
                problems += scan_text(f"Ollama {kind} layer", text)
            for b in blobs:
                if not is_gguf(b):
                    continue
                try:
                    p2, i2 = check_file(b)
                    problems += p2 if b == blob else [f"{os.path.basename(b)[:19]}: {x}" for x in p2]
                    info = i2 if b == blob else info
                except Exception as e:
                    problems.append(f"could not parse {os.path.basename(b)[:19]}: {e}")
            extra = None
            if name.startswith("hf.co/") and blob and not a.offline:
                repo = "/".join(name.split("/")[1:3])
                extra = hf_lookup(repo, os.path.basename(blob).split("-", 1)[1])
            flagged += report(f"ollama {name}", problems, info, extra)

    print(f"\n{total} model(s) checked, {flagged} to look at.")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
