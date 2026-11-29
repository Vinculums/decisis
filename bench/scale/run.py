from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gen import generate

CAPS = ["--max-nodes", "1000000", "--max-edges", "5000000"]
COMMANDS = ("audit", "impact", "check", "paths")


def argv_of(decisis: str, cmd: str, d: Path) -> list[str]:
    if cmd == "paths":
        return [decisis, "paths", str(d / "composed.json"), "decision:d0", "pkg:npm/p0@1.0.0", "--hops", "4", *CAPS]
    if cmd == "impact":
        return [decisis, "impact", str(d / "composed.json"), "src/m3/f3.py", "--repo", "Synth", "--today", "2026-11-28", *CAPS]
    if cmd == "check":
        return [decisis, "check", str(d / "composed.json"), "--repo-dir", str(d / "repo"), "--changed", "src/m1/f1.py",
                "--reviewers", "@x", "--repo", "Synth", "--today", "2026-11-28", *CAPS]
    return [decisis, "audit", str(d / "vinc.json"), str(d / "package-lock.json"), "--repo", "Synth",
            "--osv-cache", str(d / "osv-cache.json"), "--today", "2026-11-28", *CAPS]


def once(argv: list[str], cwd: Path) -> tuple[float, int, int]:
    started = time.perf_counter()
    proc = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, status, usage = os.wait4(proc.pid, 0)
    return time.perf_counter() - started, usage.ru_maxrss, os.waitstatus_to_exitcode(status)


def main() -> None:
    ap = argparse.ArgumentParser(description="time audit, impact, check and paths on synthetic graphs of growing size")
    ap.add_argument("--decisis", default="decisis", help="the decisis command to time (default: decisis on PATH)")
    ap.add_argument("--sizes", default="1000,10000,50000,100000", help="graph sizes in nodes, comma separated")
    ap.add_argument("--reps", type=int, default=3, help="runs per command below 50,000 nodes; larger graphs run once")
    ap.add_argument("--work", type=Path, default=Path("bench-scale"), help="where the generated inputs go")
    a = ap.parse_args()
    rows = []
    for n in (int(s) for s in a.sizes.split(",")):
        d = a.work / f"n{n}"
        if not (d / "composed.json").is_file():
            generate(d, n)
        for cmd in COMMANDS:
            runs = [once(argv_of(a.decisis, cmd, d), d) for _ in range(a.reps if n < 50_000 else 1)]
            row = {"nodes": n, "command": cmd, "seconds": round(statistics.median(r[0] for r in runs), 2),
                   "peak_mb": round(max(r[1] for r in runs) / 1024), "exit": sorted({r[2] for r in runs}), "runs": len(runs)}
            rows.append(row)
            print(json.dumps(row), flush=True)
    print("\n| Graph | " + " | ".join(f"`{c}`" for c in COMMANDS) + " |")
    print("|---|" + "---|" * len(COMMANDS))
    for n in sorted({r["nodes"] for r in rows}):
        cells = [next(f"{r['seconds']} s, {r['peak_mb']} MB" for r in rows if r["nodes"] == n and r["command"] == c) for c in COMMANDS]
        print(f"| {n:,} nodes | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
