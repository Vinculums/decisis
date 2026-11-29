from __future__ import annotations

import argparse
import json
import re
import shutil
import statistics
import subprocess
import time
from pathlib import Path

HOLDOUT = Path(__file__).resolve().parents[1] / "holdout"
TODAY = "2026-11-25"


def timed(argv: list[str], cwd: Path, reps: int) -> tuple[float, str]:
    times, out = [], ""
    for _ in range(reps):
        started = time.perf_counter()
        out = subprocess.run(argv, cwd=cwd, capture_output=True, text=True).stdout
        times.append(time.perf_counter() - started)
    return statistics.median(times), out


def pid(name: str, version: str) -> str:
    return f"pkg:npm/{name}@{version}"


def decisis(a, repo: str, w: Path, live: bool) -> tuple[float, dict]:
    argv = [a.decisis, "audit", str(HOLDOUT / repo / "snapshot.json"), str(w / "package-lock.json"), "--repo", repo, "--today", TODAY]
    if not live:
        argv += ["--osv-cache", str(HOLDOUT / repo / "osv-cache.json")]
    sec, out = timed(argv, w, a.reps)
    found: dict = {}
    for f in json.loads(out)["findings"]:
        if f.get("status") == "affected":
            got = found.setdefault(f["package"], {"advisories": set(), "paths": []})
            got["advisories"].add(f["advisory"].removeprefix("adv:"))
            got["paths"].append([p for p in f.get("path") or [] if not str(p).startswith("adv:")])
    return sec, found


def osv_scanner(a, repo: str, w: Path) -> tuple[float, dict]:
    sec, out = timed([a.osv_scanner, "scan", "source", "--lockfile", "package-lock.json", "--format", "json"], w, a.reps)
    found = {}
    for res in json.loads(out)["results"]:
        for p in res["packages"]:
            ids = {i for v in p.get("vulnerabilities", []) for i in [v["id"], *v.get("aliases", [])]}
            found[pid(p["package"]["name"], p["package"]["version"])] = {"advisories": ids, "paths": []}
    return sec, found


def npm_audit(a, repo: str, w: Path) -> tuple[float, dict]:
    lock = json.loads((w / "package-lock.json").read_text())["packages"]
    sec, out = timed([a.npm, "audit", "--package-lock-only", "--json"], w, a.reps)
    found: dict = {}
    for name, v in json.loads(out).get("vulnerabilities", {}).items():
        ghsa = {m.group(0) for x in v["via"] if isinstance(x, dict) for m in [re.search(r"GHSA-[0-9a-z-]+", x.get("url", ""))] if m}
        for node in v.get("nodes", []) if ghsa else []:
            version = (lock.get(node) or {}).get("version")
            if version:
                found.setdefault(pid(name, version), {"advisories": set(), "paths": []})["advisories"] |= ghsa
    return sec, found


def score(found: dict, tasks: list[dict]) -> tuple[list[int], list[int]]:
    advisories, paths = [0, 0], [0, 0]
    for t in tasks:
        got = found.get(t["subject"], {"advisories": set(), "paths": []})
        for f in t["expected"]["findings"]:
            advisories[1] += 1
            advisories[0] += f["advisory"].removeprefix("adv:") in got["advisories"]
        want = [[p for p in ps if not p.startswith("adv:")] for ps in t["expected"].get("paths", [])]
        if want:
            paths[1] += 1
            paths[0] += any(p in want for p in got["paths"])
    return advisories, paths


def workdir(work: Path, repo: str) -> Path:
    w = work / repo
    w.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HOLDOUT / repo / "package-lock.json", w / "package-lock.json")
    root = json.loads((w / "package-lock.json").read_text())["packages"][""]
    keys = ("name", "version", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    (w / "package.json").write_text(json.dumps({k: root[k] for k in keys if k in root}, indent=1))
    return w


def main() -> None:
    ap = argparse.ArgumentParser(description="score decisis, osv-scanner and npm audit on the held-out audit tasks")
    ap.add_argument("--decisis", default="decisis")
    ap.add_argument("--osv-scanner", dest="osv_scanner", default="osv-scanner")
    ap.add_argument("--npm", default="npm")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--work", type=Path, default=Path("bench-tools"))
    a = ap.parse_args()
    tasks = [t for t in json.loads((HOLDOUT / "tasks.json").read_text())["tasks"] if t["kind"] == "audit"]
    rows = []
    sets: dict = {}
    for repo in sorted({t["repo"] for t in tasks}):
        w = workdir(a.work, repo)
        mine = [t for t in tasks if t["repo"] == repo]
        size = len([k for k in json.loads((w / "package-lock.json").read_text())["packages"] if k])
        for tool, run in (("decisis audit, OSV cache", lambda: decisis(a, repo, w, False)),
                          ("decisis audit, live OSV", lambda: decisis(a, repo, w, True)),
                          ("osv-scanner", lambda: osv_scanner(a, repo, w)), ("npm audit", lambda: npm_audit(a, repo, w))):
            sec, found = run()
            advisories, paths = score(found, mine)
            pairs = sorted((pkg, adv) for pkg, got in found.items() for adv in got["advisories"] if adv.startswith("GHSA-"))
            rows.append({"repo": repo, "packages": size, "tool": tool, "seconds": round(sec, 2), "advisories": advisories, "paths": paths,
                         "ghsa_pairs": len(pairs)})
            sets[(repo, tool)] = set(pairs)
            print(json.dumps(rows[-1]), flush=True)
    print("\n| Repository | Tool | Time | Expected advisories found | Expected path from the repository | Package and GHSA pairs reported |")
    print("|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['repo']} ({r['packages']:,} packages) | {r['tool']} | {r['seconds']} s | "
              f"{r['advisories'][0]}/{r['advisories'][1]} | {r['paths'][0]}/{r['paths'][1]} | {r['ghsa_pairs']} |")
    for repo in sorted({r["repo"] for r in rows}):
        base = sets[(repo, "decisis audit, live OSV")]
        for tool in ("osv-scanner", "npm audit"):
            other = sets[(repo, tool)]
            print(f"{repo}: {tool} reports {len(other - base)} pairs live decisis does not, and misses {len(base - other)}: "
                  f"{', '.join(f'{p} {a}' for p, a in sorted(other ^ base)[:8])}")


if __name__ == "__main__":
    main()
