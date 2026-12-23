#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
"""Upstream watch for the sources in third_party/sources.yml (docs/vendoring.md).

    third_party/upstream-watch.py [--days N] [NAME ...]

For each source (all by default):
  release    the newest release tag of `repo` against `version`. For a newer one: its
             tarball (the `url` with the new version) and its sha256, ready for
             sources.yml, and the patch series tried on that tarball.
  branches   the series tried on each branch in `watch` (upstream's development heads),
             to see early what the next release breaks. Informational.
  advisories GitHub security advisories of `repo` whose affected range includes
             `version`; one whose range cannot be read is listed when it was published
             in the last N days (default 14).

The series is applied in order, as fetch.sh does. Each patch is "clean", "offset"
(applies, but with offset or fuzz: refresh it), "upstream" (applies in reverse: fixed
upstream, drop it) or "FAILS" (later patches are still tried without it).

Exit status: 0 nothing to do; 1 attention: a newer release, the series failing on it,
or an advisory affecting the pinned version (branch results never set it); 2 usage, a
network error, or advisories that could not be read (the rest is still reported). In
GitHub Actions the findings are also annotations and a job summary.

Needs git, patch, network access. GITHUB_TOKEN, when set, is sent to the GitHub API
(rate limit). For tests: UPSTREAM_WATCH_SOURCES (another sources.yml),
UPSTREAM_WATCH_ADVISORIES (a directory with <owner>_<repo>.json instead of the API).
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"


def parse_sources(path):
    """The flat sources.yml format (as fetch.sh reads it): name: then '  key: value'."""
    sources, cur = {}, None
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if not line.startswith(" "):
                cur = sources.setdefault(line.rstrip(":").strip(), {})
            elif cur is not None and ":" in line:
                k, v = line.strip().split(":", 1)
                cur[k.strip()] = v.strip().strip('"')
    return sources


def vtuple(s):
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)", s.strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def tag_prefix(src):
    """The tag of the pinned version, from the url (…/download/<tag>/…), minus the version."""
    m = re.search(r"/download/([^/]+)/", src["url"])
    tag = m.group(1) if m else src["version"]
    return tag[: -len(src["version"])] if tag.endswith(src["version"]) else ""


def newest_release(src):
    """(version, tag) of the newest release tag: prefix + digits and dots only."""
    r = run(["git", "ls-remote", "--tags", "--refs", src["repo"]])
    if r.returncode != 0:
        raise RuntimeError(f"git ls-remote {src['repo']}: {r.stderr.strip()}")
    prefix = tag_prefix(src)
    best = None
    for line in r.stdout.splitlines():
        tag = line.split("refs/tags/", 1)[-1]
        if not tag.startswith(prefix):
            continue
        v = vtuple(tag[len(prefix):])
        if v and re.fullmatch(r"\d+(\.\d+){1,3}", tag[len(prefix):]) and (best is None or v > best[0]):
            best = (v, tag[len(prefix):])
    return best[1] if best else None


def series(src):
    if not src.get("patches"):
        return None, []
    path = os.path.join(ROOT, src["patches"])
    with open(path, encoding="utf-8") as f:
        names = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    return os.path.dirname(path), names


def try_series(tree, pdir, names):
    """Apply the series in order to tree; [(patch, state)]."""
    out = []
    for p in names:
        pf = os.path.join(pdir, p)
        dry = run(["patch", "-p1", "--dry-run", "--forward", "--batch", "-i", pf], cwd=tree)
        if dry.returncode == 0:
            run(["patch", "-p1", "--forward", "--batch", "-i", pf], cwd=tree)
            state = "offset" if re.search(r"with fuzz|offset", dry.stdout) else "clean"
        elif run(["patch", "-p1", "--dry-run", "-R", "--batch", "--force", "-i", pf], cwd=tree).returncode == 0:
            state = "upstream"
        else:
            state = "FAILS"
        out.append((p, state))
    return out


def fetch_release(src, version, work):
    """Download and unpack the release tarball for version: (tree, url, sha256)."""
    url = src["url"].replace(src["version"], version)
    data = urllib.request.urlopen(url, timeout=120).read()
    sha = hashlib.sha256(data).hexdigest()
    tgz = os.path.join(work, "release.tar.gz")
    with open(tgz, "wb") as f:
        f.write(data)
    tree = os.path.join(work, "release")
    os.mkdir(tree)
    with tarfile.open(tgz) as t:
        members = t.getmembers()
        for m in members:  # --strip-components=1, as fetch.sh unpacks
            m.name = m.name.split("/", 1)[1] if "/" in m.name else ""
        t.extractall(tree, members=[m for m in members if m.name], filter="data")
    return tree, url, sha


def clone_branch(src, branch, work):
    tree = os.path.join(work, "branch-" + branch.replace("/", "_"))
    r = run(["git", "clone", "-q", "--depth", "1", "--branch", branch, src["repo"], tree])
    if r.returncode != 0:
        raise RuntimeError(f"git clone {src['repo']} {branch}: {r.stderr.strip()}")
    head = run(["git", "log", "-1", "--format=%h %cs"], cwd=tree).stdout.strip()
    return tree, head


def in_range(version, rng):
    """True/False if version is in the advisory's range ('>= 3.0.0, < 3.35.1'), None if unreadable."""
    v = vtuple(version)
    if not rng or v is None:
        return None
    for part in rng.split(","):
        m = re.fullmatch(r"\s*(<=|>=|<|>|=)\s*v?([\d.]+)\s*", part)
        b = vtuple(m.group(2)) if m else None
        if b is None:
            return None
        op = m.group(1)
        if not {"<": v < b, "<=": v <= b, ">": v > b, ">=": v >= b, "=": v == b}[op]:
            return False
    return True


def patched_says(version, patched):
    """From patched_versions alone: affected when a fix of the same major line is newer."""
    v = vtuple(version)
    fixes = [vtuple(x) for x in re.split(r"[,\s]+", patched or "") if vtuple(x)]
    same = [f for f in fixes if f[0] == v[0]]
    return (min(same) > v) if same else None


def advisories(src, days):
    """[(ghsa, severity, summary, state)], state 'affected' or 'unclear'."""
    m = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", src["repo"])
    adir = os.environ.get("UPSTREAM_WATCH_ADVISORIES")
    if adir:
        owner, repo = (m.groups() if m else ("local", os.path.basename(src["repo"])))
        path = os.path.join(adir, f"{owner}_{repo}.json")
        items = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
    elif m:
        items, page = [], 1
        while True:
            req = urllib.request.Request(
                f"{API}/repos/{m.group(1)}/{m.group(2)}/security-advisories"
                f"?state=published&per_page=100&page={page}",
                headers={"Accept": "application/vnd.github+json"})
            if os.environ.get("GITHUB_TOKEN"):
                req.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
            batch = json.load(urllib.request.urlopen(req, timeout=60))
            items += batch
            if len(batch) < 100:
                break
            page += 1
    else:
        return []
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    found = []
    for a in items:
        verdicts = []
        for vul in a.get("vulnerabilities") or []:
            r = in_range(src["version"], vul.get("vulnerable_version_range"))
            if r is None:
                r = patched_says(src["version"], vul.get("patched_versions"))
            verdicts.append(r)
        if True in verdicts:
            state = "affected"
        elif not verdicts or None in verdicts:
            published = datetime.datetime.fromisoformat(a["published_at"].replace("Z", "+00:00"))
            if published < since:
                continue
            state = "unclear"
        else:
            continue
        found.append((a["ghsa_id"], a.get("severity") or "?", (a.get("summary") or "").strip(), state))
    return found


class Report:
    def __init__(self):
        self.attention = False
        self.incomplete = False
        self.md = []
        self.gha = os.environ.get("GITHUB_ACTIONS") == "true"

    def line(self, text, level=None, title=None):
        print(text)
        self.md.append(text)
        if level == "attention":
            self.attention = True
        if self.gha and level:
            kind = "error" if level == "attention" else "warning"
            msg = text.strip().replace("%", "%25").replace("\n", "%0A")
            print(f"::{kind} title={title or 'upstream watch'}::{msg}")

    def summary(self):
        path = os.environ.get("GITHUB_STEP_SUMMARY")
        if path:
            with open(path, "a", encoding="utf-8") as f:
                f.write("## Upstream watch\n\n```\n" + "\n".join(self.md) + "\n```\n")


def series_lines(rep, label, result, level, title):
    bad = [(p, s) for p, s in result if s != "clean"]
    if not bad:
        rep.line(f"  {label}: series applies cleanly ({len(result)} patches)")
        return
    for p, s in bad:
        note = {"offset": "applies with offset or fuzz: refresh",
                "upstream": "applies in reverse: fixed upstream, drop it",
                "FAILS": "does not apply"}[s]
        rep.line(f"  {label}: {p}: {note}", level if s == "FAILS" else "warning", title)
    rep.line(f"  {label}: {sum(s == 'clean' for _, s in result)}/{len(result)} clean")


def watch(name, src, days, rep, work):
    rep.line(f"== {name} {src['version']}  ({src['repo']})")
    pdir, names = series(src)
    newest = newest_release(src)
    if newest is None:
        rep.line(f"  release: no release tag found with prefix '{tag_prefix(src)}'", "warning", name)
    elif vtuple(newest) > vtuple(src["version"]):
        rep.line(f"  release: {newest} is out (pinned {src['version']})", "attention", f"{name} {newest}")
        try:
            tree, url, sha = fetch_release(src, newest, tempfile.mkdtemp(dir=work))
            rep.line(f"    url: {url}")
            rep.line(f"    sha256: {sha}")
            if names:
                series_lines(rep, newest, try_series(tree, pdir, names), "attention", f"{name} {newest}")
        except Exception as e:  # noqa: BLE001  the tag can exist before its tarball
            rep.line(f"    release tarball not available yet: {e}", "warning", f"{name} {newest}")
    else:
        rep.line(f"  release: {src['version']} is the newest")
    for branch in src.get("watch", "").split():
        if not names:
            break
        tree, head = clone_branch(src, branch, tempfile.mkdtemp(dir=work))
        series_lines(rep, f"{branch} ({head})", try_series(tree, pdir, names), "warning",
                     f"{name} {branch}")
    try:
        adv = advisories(src, days)
    except OSError as e:  # rate limit, network: the rest of the report still counts
        rep.line(f"  advisories: could not be read: {e}", "warning", f"{name} advisories")
        rep.incomplete = True
        return
    for ghsa, sev, summary, state in adv:
        if state == "affected":
            rep.line(f"  advisory: {ghsa} ({sev}) affects {src['version']}: {summary}",
                     "attention", f"{name} {ghsa}")
        else:
            rep.line(f"  advisory: {ghsa} ({sev}), new, range unclear, check: {summary}",
                     "warning", f"{name} {ghsa}")
    if not adv:
        rep.line(f"  advisories: none affecting {src['version']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("names", nargs="*")
    ap.add_argument("--days", type=int, default=14)
    args = ap.parse_args()
    sources = parse_sources(os.environ.get("UPSTREAM_WATCH_SOURCES")
                            or os.path.join(ROOT, "third_party", "sources.yml"))
    names = args.names or list(sources)
    unknown = [n for n in names if n not in sources]
    if unknown:
        print(f"upstream-watch: unknown source {', '.join(unknown)}", file=sys.stderr)
        return 2
    rep = Report()
    work = tempfile.mkdtemp(prefix="upstream-watch.")
    try:
        for n in names:
            missing = [k for k in ("version", "url", "repo") if not sources[n].get(k)]
            if missing:
                print(f"upstream-watch: {n} lacks {', '.join(missing)} in sources.yml", file=sys.stderr)
                return 2
            watch(n, sources[n], args.days, rep, work)
        if rep.attention:
            rep.line("attention: see above")
        elif rep.incomplete:
            rep.line("incomplete: see above (set GITHUB_TOKEN for the API rate limit)")
        else:
            rep.line("nothing to do")
        return 1 if rep.attention else 2 if rep.incomplete else 0
    except (RuntimeError, OSError) as e:
        print(f"upstream-watch: {e}", file=sys.stderr)
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)
        rep.summary()


if __name__ == "__main__":
    sys.exit(main())
