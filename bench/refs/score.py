from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from decisis import init
from decisis.impact import code_path

HERE = Path(__file__).resolve().parent


def words(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def clean(path: str) -> str:
    path = path[2:] if path.startswith("./") else path
    return path.rstrip("/")


def ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def score(clone: Path, mapping: dict) -> dict:
    head = subprocess.run(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != mapping["commit"]:
        raise SystemExit(f"{clone} is at {head}, the mapping pins {mapping['commit']}")
    repo = mapping["repo"]
    snap = init.build(clone, repo, adr_dir=mapping["adr_dir"], suggest_refs=True)
    suggested, sentences = set(), {}
    for n in snap["nodes"]:
        props = n["props"]
        if n["kind"] != "decision" or props.get("code_ref_source") != "suggested":
            continue
        text = words((clone / props["source_file"]).read_text(encoding="utf-8"))
        for e in props["code_ref_evidence"]:
            if words(e["sentence"]) not in text:
                raise SystemExit(f"{props['source_file']}: the evidence sentence is not in the ADR: {e['sentence']!r}")
            pair = (props["source_file"], clean(code_path(e["code_ref"], repo)))
            suggested.add(pair)
            sentences[pair] = e["sentence"]
    mapped = {(adr, clean(r["path"])) for adr, rows in mapping["decisions"].items() for r in rows}
    found = suggested & mapped
    return {"repo": repo, "repository": mapping["repository"], "commit": mapping["commit"],
            "suggested": len(suggested), "mapped": len(mapped), "matched": len(found),
            "precision": ratio(len(found), len(suggested)), "recall": ratio(len(found), len(mapped)),
            "not_in_mapping": [{"adr": a, "path": p, "sentence": sentences[(a, p)]} for a, p in sorted(suggested - mapped)],
            "not_suggested": [{"adr": a, "path": p, "in_repository": (clone / p).exists()} for a, p in sorted(mapped - suggested)]}


def table(result: dict) -> str:
    rows = ["| Repository | Suggested | Mapped | Matched | Precision | Recall |", "|---|---|---|---|---|---|"]
    for r in [*result["repositories"], result["total"]]:
        shown = [("n/a" if r[k] is None else f"{r[k]:.3f}") for k in ("precision", "recall")]
        rows.append(f"| {r['repo']} | {r['suggested']} | {r['mapped']} | {r['matched']} | {shown[0]} | {shown[1]} |")
    return "\n".join(rows) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="score init --suggest-refs against the second held-out set of ADR path mappings")
    ap.add_argument("clones", type=Path, help="a directory with one clone per mapping, named like the mapping's directory")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    repos = [score(a.clones / d.name, json.loads((d / "mapping.json").read_text(encoding="utf-8")))
             for d in sorted(p for p in HERE.iterdir() if (p / "mapping.json").is_file())]
    total = {k: sum(r[k] for r in repos) for k in ("suggested", "mapped", "matched")}
    total = {"repo": "total", **total, "precision": ratio(total["matched"], total["suggested"]), "recall": ratio(total["matched"], total["mapped"])}
    result = {"tool": "decisis init --suggest-refs", "repositories": repos, "total": total}
    if a.out:
        a.out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    sys.stdout.write(table(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
