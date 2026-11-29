from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import subprocess
import time
import urllib.request
from pathlib import Path

RAW = "https://raw.githubusercontent.com/{repo}/{tag}/{name}"
SETS = [
    ("cli-cli", "cli/cli", "v2.0.0", "go.mod", {"go.mod": "913e5aaeec92cf5a4ce14330a68d93a0c16f470c744fcb0784cc934444d72356",
                                                "go.sum": "7efb8f08c8235bb9e4a895e799dd8fa674f8c520df5f89eb0f5e6b37000c6909"}),
    ("hugo", "gohugoio/hugo", "v0.80.0", "go.mod", {"go.mod": "6cbd96055cc1e974a6c9d2f557aabd6e9945e81fd5c429d82b7ec8567fdda9fe",
                                                     "go.sum": "8fc7fed95bc6823401024d5e1d7da86911ea63591d7d34c43e3d30c9132c9651"}),
    ("poetry", "python-poetry/poetry", "1.1.0", "poetry.lock", {"poetry.lock": "dfd916bc59762a218d2924f5127d8b1c8b9a4438a1e5bcf26bc06ba70d3492fc"}),
    ("pydantic", "pydantic/pydantic", "v2.10.0", "uv.lock", {"uv.lock": "a313c11cfb2504c070f45411de3e3dd710ddb830760aed1851cbd492516a15ce"}),
    ("ripgrep", "BurntSushi/ripgrep", "12.1.1", "Cargo.lock", {"Cargo.lock": "3d352f4b7f04d18323f760a27ed8d91a3a2aa59c2e3b8b2162e86937020cd5e9"}),
]
ECOSYSTEM = {"golang": "Go", "pypi": "PyPI", "cargo": "crates.io"}


def fetch(work: Path, name: str, repo: str, tag: str, files: dict[str, str]) -> Path:
    d = work / name
    d.mkdir(parents=True, exist_ok=True)
    for fname, want in files.items():
        f = d / fname
        if not f.is_file():
            with urllib.request.urlopen(RAW.format(repo=repo, tag=tag, name=fname), timeout=60) as resp:
                f.write_bytes(resp.read())
        got = hashlib.sha256(f.read_bytes()).hexdigest()
        if got != want:
            raise SystemExit(f"{f} has SHA-256 {got}, not the pinned {want}")
    return d


def key(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower()) if ecosystem == "PyPI" else name


def timed(argv: list[str], reps: int) -> tuple[float, str]:
    times, out = [], ""
    for _ in range(reps):
        started = time.perf_counter()
        out = subprocess.run(argv, capture_output=True, text=True).stdout
        times.append(time.perf_counter() - started)
    return statistics.median(times), out


def decisis_pairs(out: str) -> set[tuple[str, str, str, str]]:
    pairs = set()
    for f in json.loads(out)["findings"]:
        if f["status"] == "affected":
            m = re.match(r"pkg:([^/]+)/(.+)@([^@]+)$", f["package"])
            eco = ECOSYSTEM[m.group(1)]
            pairs.add((eco, key(eco, m.group(2)), m.group(3), f["advisory"].removeprefix("adv:")))
    return pairs


def scanner_pairs(out: str) -> set[tuple[str, str, str, str]]:
    pairs = set()
    for res in json.loads(out)["results"]:
        for p in res["packages"]:
            eco = p["package"]["ecosystem"]
            for v in p.get("vulnerabilities", []):
                pairs.add((eco, key(eco, p["package"]["name"]), p["package"]["version"], v["id"]))
    return pairs


def main() -> None:
    ap = argparse.ArgumentParser(description="compare decisis audit and osv-scanner on Go, Python and Rust lockfiles")
    ap.add_argument("--decisis", default="decisis")
    ap.add_argument("--osv-scanner", dest="osv_scanner", default="osv-scanner")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--work", type=Path, default=Path("bench-eco"))
    a = ap.parse_args()
    a.work.mkdir(parents=True, exist_ok=True)
    empty = a.work / "empty.json"
    empty.write_text('{"meta": {}, "nodes": [], "edges": []}\n', encoding="utf-8")
    print("| Lockfile | decisis | osv-scanner | Pairs both report | Only osv-scanner | Only decisis |")
    print("|---|---|---|---|---|---|")
    notes = []
    for name, repo, tag, lock, files in SETS:
        d = fetch(a.work, name, repo, tag, files)
        dsec, dout = timed([a.decisis, "audit", str(empty), str(d / lock), "--repo", name, "--today", "2026-11-29"], a.reps)
        osec, oout = timed([a.osv_scanner, "scan", "source", "--lockfile", str(d / lock), "--format", "json"], a.reps)
        mine, theirs = decisis_pairs(dout), scanner_pairs(oout)
        print(f"| {name} {lock} ({repo} {tag}) | {len(mine)} pairs, {dsec:.1f} s | {len(theirs)} pairs, {osec:.1f} s | "
              f"{len(mine & theirs)} | {len(theirs - mine)} | {len(mine - theirs)} |")
        for pair in sorted((theirs - mine) | (mine - theirs)):
            notes.append(f"{name}: only {'osv-scanner' if pair in theirs else 'decisis'} reports {pair[1]} {pair[2]} {pair[3]}")
    print("\n" + "\n".join(notes))


if __name__ == "__main__":
    main()
