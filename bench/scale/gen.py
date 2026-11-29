from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from decisis import audit, external, inventory
from decisis import checkout as co

REPO = "Synth"
WORDS = ["cache", "export", "paging", "billing", "auth", "retry", "timeout", "lockfile", "advisory", "review"]


def advisory(vid: str, name: str, severity: str) -> dict:
    return {"id": vid, "summary": f"Synthetic: {name} parses input unsafely ({vid})", "published": "2026-10-01T00:00:00Z",
            "modified": "2026-10-01T00:00:00Z", "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": "npm", "name": name},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "99.0.0"}]}]}]}


def lockfile(layers: list[list[str]], deps: dict[str, list[str]], dev: set[str]) -> dict:
    packages = {"": {"name": "synth-app", "version": "1.0.0", "dependencies": {n: "1.0.0" for n in layers[0] if n not in dev},
                     "devDependencies": {n: "1.0.0" for n in layers[0] if n in dev}}}
    for layer in layers:
        for n in layer:
            entry: dict = {"version": "1.0.0"}
            if n in dev:
                entry["dev"] = True
            if deps.get(n):
                entry["dependencies"] = {d: "1.0.0" for d in deps[n]}
            packages[f"node_modules/{n}"] = entry
    return {"name": "synth-app", "version": "1.0.0", "lockfileVersion": 3, "requires": True, "packages": packages}


def osv_cache(names: list[str], affected: set[str]) -> dict:
    severity = {n: "HIGH" if int("".join(c for c in n if c.isdigit()) or 0) % 2 else "MODERATE" for n in affected}
    return {"fetched_at": "2026-11-18T00:00:00Z",
            "queries": {f"pkg:npm/{n}@1.0.0": ([f"SYN-{n}"] if n in affected else []) for n in names},
            "vulns": {f"SYN-{n}": advisory(f"SYN-{n}", n, severity[n]) for n in sorted(affected)}}


def snapshot(n_decisions: int, n_concepts: int, n_records: int, chain: int, rng: random.Random) -> dict:
    nodes = [{"id": "concept:synth-app", "kind": "concept", "title": "Synth app manifest", "domain": "synth/app",
              "props": {"code_ref": f"{REPO}:package.json"}}]
    edges = []
    for c in range(n_concepts):
        nodes.append({"id": f"concept:c{c}", "kind": "concept", "title": f"Module {c} storage page handler", "domain": f"synth/m{c % 50}",
                      "props": {"code_ref": f"{REPO}:src/m{c % 200}/f{c}.py",
                                "summary": f"component {c} handles paging and export for area {c % 37}"}})
    for d in range(n_decisions):
        props: dict = {"statement": f"Decision {d}: {WORDS[d % 10]} must {WORDS[(d * 7) % 10]} within budget {d % 13}", "decided_by": "owner"}
        if d % 25 == 0:
            props["rule"] = {"advisory_severity_at_least": "HIGH", "dependencies": "shipped"}
        elif d % 25 == 1:
            props["rule"] = {"review_required": {"paths": [f"src/m{d % 200}/**"], "reviewers": ["@org/team"]}}
        nodes.append({"id": f"decision:d{d}", "kind": "decision", "title": f"Decision {d} on {WORDS[d % 10]}", "domain": f"synth/m{d % 50}",
                      "props": props})
        target = "concept:synth-app" if d % 25 == 0 else f"concept:c{rng.randrange(n_concepts)}" if n_concepts else "concept:synth-app"
        edges.append({"source": f"decision:d{d}", "target": target, "type": "ABOUT", "evidence": "synthetic"})
        if chain and d % chain != 0 and (d - 1) % 25 not in (0, 1):
            edges.append({"source": f"decision:d{d}", "target": f"decision:d{d - 1}", "type": "SUPERSEDES", "evidence": "synthetic"})
    for r in range(n_records):
        nodes.append({"id": f"record:r{r}", "kind": "record", "title": f"Postmortem {r}: {WORDS[r % 10]} outage", "domain": "synth/ops",
                      "props": {"body": f"incident {r} where {WORDS[(r * 3) % 10]} failed"}})
        edges.append({"source": f"record:r{r}", "target": f"concept:c{rng.randrange(n_concepts)}" if n_concepts else "concept:synth-app",
                      "type": "ABOUT", "evidence": "synthetic"})
    return {"meta": {"seeds": ["concept:synth-app"], "space": "synthetic", "extracted_at": "2026-11-18T00:00:00Z"}, "nodes": nodes, "edges": edges}


def dependencies(n: int, rng: random.Random) -> tuple[list[list[str]], dict[str, list[str]], set[str], list[str], set[str]]:
    total = int(n * 0.6)
    depth = 8
    first = min(50, max(5, total // 20))
    sizes = [first] + [(total - first) // (depth - 1)] * (depth - 1)
    sizes[-1] += total - sum(sizes)
    layers, k = [], 0
    for s in sizes:
        layers.append([f"p{k + i}" for i in range(s)])
        k += s
    dev: set[str] = set()
    for layer in layers:
        dev.update(layer[int(len(layer) * 0.9):])
    deps = {}
    for li in range(depth - 1):
        nxt = layers[li + 1]
        shipped, devs = nxt[: int(len(nxt) * 0.9)] or nxt, nxt[int(len(nxt) * 0.9):] or nxt
        for name in layers[li]:
            pool = devs if name in dev else shipped
            deps[name] = sorted(set(rng.choice(pool) for _ in range(3)))
    names = [x for layer in layers for x in layer]
    return layers, deps, dev, names, set(rng.sample(names, max(3, int(total * 0.03))))


def generate(out: Path, n: int) -> dict:
    rng = random.Random(n * 31)
    out.mkdir(parents=True, exist_ok=True)
    layers, deps, dev, names, affected = dependencies(n, rng)
    snap = snapshot(int(n * 0.15), int(n * 0.15), int(n * 0.08), 20, rng)
    (out / "vinc.json").write_text(json.dumps(snap))
    (out / "package-lock.json").write_text(json.dumps(lockfile(layers, deps, dev)))
    (out / "osv-cache.json").write_text(json.dumps(osv_cache(names, affected)))
    for c in range(5):
        f = out / "repo" / "src" / f"m{c}" / f"f{c}.py"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"import os\nVALUE = {c}\n")
    advisories = external.cached_advisories(external.read_osv_cache((out / "osv-cache.json").read_text()))
    text, siblings = inventory.load(out / "package-lock.json")
    graph = audit.compose(co.load((out / "vinc.json").read_text()), text, REPO, advisories, "package-lock.json", siblings, None)
    (out / "composed.json").write_text(json.dumps({"meta": {"seeds": ["repo:Synth"], "space": "synthetic", "extracted_at": "2026-11-18T00:00:00Z"},
                                                   "nodes": graph.nodes, "edges": graph.edges}))
    return {"out": str(out), "snapshot_nodes": len(snap["nodes"]), "packages": len(names), "advisories": len(affected),
            "composed_nodes": len(graph.nodes), "composed_edges": len(graph.edges)}


def main() -> None:
    ap = argparse.ArgumentParser(description="write a synthetic snapshot, npm lockfile, OSV cache and composed audit graph")
    ap.add_argument("out", type=Path)
    ap.add_argument("nodes", type=int, help="about how many nodes the composed graph has")
    a = ap.parse_args()
    print(json.dumps(generate(a.out, a.nodes)))


if __name__ == "__main__":
    main()
