from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import uuid
from pathlib import Path

from ._vault import Manifest, VaultCodec
from ._vault.manifest import Learned
from .sandbox import (RESERVED_PROPS, Limits, LoadMismatch, Subgraph, _flat, _label, check_ids, check_size,
                      finalize_vault, prop_ids, unloadable)

SAFE = re.compile(r"[^A-Za-z0-9._-]+")
MAX_NAME = 80
MARKER = ".decisis-vault"
MANIFEST_PATH = ".cypherlite/manifest.json"
FILE_KEY = "decisis_file"
NOTE_KEY = "decisis_note"
OWN_KEYS = (FILE_KEY, NOTE_KEY)


def safe_name(nid: str, taken: set[str]) -> str:
    tail = nid.split(":", 1)[1] if ":" in nid else nid
    stem = SAFE.sub("-", tail).strip("-._")
    if not stem:
        stem = "node"
    if len(stem) > MAX_NAME:
        stem = stem[:MAX_NAME].rstrip("-._") or "node"
    digest = hashlib.sha256(nid.encode("utf-8")).hexdigest()[:8]
    candidate = stem if stem.lower() not in ("index", "log") else f"{stem}-{digest}"
    if candidate.lower() in taken:
        candidate = f"{stem[:MAX_NAME - 9].rstrip('-._') or 'node'}-{digest}"
    n = 2
    while candidate.lower() in taken:
        candidate = f"{stem[:MAX_NAME - 12].rstrip('-._') or 'node'}-{digest}-{n}"
        n += 1
    taken.add(candidate.lower())
    return candidate


def body_of(node: dict) -> str:
    props = node.get("props") or {}
    parts = []
    title = node.get("title") or ""
    if title:
        parts.append(f"# {title}")
    for key in ("statement", "advisory_summary", "summary", "body"):
        val = props.get(key)
        if isinstance(val, str) and val.strip() and val.strip() != title:
            parts.append(val.strip())
    return "\n\n".join(parts)


def is_vault(out_dir: Path) -> bool:
    mark = out_dir / MARKER
    if mark.is_symlink() or not mark.is_file():
        return False
    try:
        return json.loads(mark.read_text(encoding="utf-8")).get("written_by") == "decisis"
    except (OSError, ValueError, AttributeError):
        return False


def within(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip(os.sep) + os.sep)


def check_target(out_dir: Path, force: bool = False, inputs: tuple[Path, ...] = ()) -> None:
    if out_dir.is_symlink():
        raise ValueError(f"vault output refuses a symbolic link: {out_dir}")
    if out_dir.exists() and not out_dir.is_dir():
        raise ValueError(f"vault output exists and is not a directory: {out_dir}")
    where = os.path.realpath(out_dir)
    if Path(where).parent == Path(where):
        raise ValueError(f"vault output {out_dir} is the filesystem root; choose a new directory for the vault")
    for src in inputs:
        if within(os.path.realpath(src), where):
            raise ValueError(f"vault output {out_dir} holds {src}, an input of this run; choose a new directory for the vault")
    if within(os.path.realpath(os.getcwd()), where):
        raise ValueError(f"vault output {out_dir} is the current directory or above it; choose a new directory for the vault")
    if within(os.path.realpath(Path.home()), where):
        raise ValueError(f"vault output {out_dir} is your home directory or above it; choose a new directory for the vault")
    if out_dir.is_dir() and any(out_dir.iterdir()):
        if not force:
            raise ValueError(f"vault directory {out_dir} already exists and is not empty; pass --force to replace a vault decisis wrote")
        if not is_vault(out_dir):
            raise ValueError(f"vault directory {out_dir} has no {MARKER} file, so decisis did not write it; "
                             "--force replaces only a vault decisis wrote, and this directory was left as it is")


def check_graph(graph: Subgraph) -> None:
    check_ids(graph)
    found = unloadable(graph, prop_ids(graph))
    if found:
        raise LoadMismatch("the snapshot cannot be exported as a vault: " + "; ".join(found) + "; nothing was written")
    own = sorted({k for n in graph.nodes for k in (n.get("props") or {}) if k in OWN_KEYS})
    if own:
        raise ValueError(f"node props {', '.join(own)} are the vault's own keys (the note's file name and text); "
                         "rename them in the snapshot; nothing was written")


def _rows(graph: Subgraph) -> dict[str, list[dict]]:
    by_label: dict[str, list[dict]] = {}
    taken: dict[str, set[str]] = {}
    for n in graph.nodes:
        label = _label(n["kind"])
        flat = {k: v for k, v in _flat(n.get("props")).items() if k not in RESERVED_PROPS and k != "id"}
        by_label.setdefault(label, []).append({
            "id": n["id"], "title": n.get("title") or "", "domain": n.get("domain") or "",
            "props": {**flat, FILE_KEY: safe_name(str(n["id"]), taken.setdefault(label, set())), NOTE_KEY: body_of(n)}})
    return by_label


def _encode(graph: Subgraph, by_label: dict[str, list[dict]]) -> tuple[dict[str, bytes], Manifest]:
    nodes = [
        {"id": row["id"], "type": label, "title": row["title"], "domain": row["domain"], **row["props"]}
        for label, rows in sorted(by_label.items())
        for row in rows
    ]
    edges = [
        {"from": e["source"], "to": e["target"], "type": _label(e["type"]), "evidence": e.get("evidence") or ""}
        for e in graph.edges
    ]
    manifest_in = Manifest(
        learned=Learned(keys=dict.fromkeys(sorted(by_label), FILE_KEY)),
        bodies={"default": [NOTE_KEY], "per_label": {}},
    )
    return VaultCodec().encode(nodes, edges, [], manifest_in=manifest_in, manifest_path=MANIFEST_PATH)


def _write(graph: Subgraph, stage: Path, by_label: dict[str, list[dict]]) -> dict:
    files, _ = _encode(graph, by_label)
    for rel, data in files.items():
        path = stage / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    got = finalize_vault(stage, graph)
    (stage / MARKER).write_text(json.dumps({"written_by": "decisis", "note": "decisis export-vault --force may replace this directory"})
                                + "\n", encoding="utf-8")
    return got


def _swap(stage: Path, out_dir: Path) -> None:
    if not out_dir.exists():
        os.rename(stage, out_dir)
        return
    old = out_dir.parent / f".{out_dir.name}.decisis-old-{uuid.uuid4().hex}"
    os.rename(out_dir, old)
    try:
        os.rename(stage, out_dir)
    except BaseException:
        os.rename(old, out_dir)
        raise
    shutil.rmtree(old)


def export(graph: Subgraph, out_dir: Path, force: bool = False, limits: Limits | None = None,
           inputs: tuple[Path, ...] = ()) -> dict:
    check_size(graph, limits or Limits.resolve())
    check_target(out_dir, force, inputs)
    check_graph(graph)
    by_label = _rows(graph)
    shown = str(out_dir)
    out_dir = Path(os.path.abspath(out_dir))
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = out_dir.parent / f".{out_dir.name}.decisis-new-{uuid.uuid4().hex}"
    try:
        got = _write(graph, stage, by_label)
        check_target(out_dir, force, inputs)
        _swap(stage, out_dir)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    md_files = sorted(p.relative_to(out_dir).as_posix() for p in out_dir.rglob("*.md"))
    return {"out": shown, "codec": "markdown", "nodes": got["nodes"], "edges": got["edges"],
            "markdown_files": len(md_files)}
