from __future__ import annotations

import hashlib
import json
import re

from .name import is_device_name

__origin__ = "Vinc, Apache-2.0 with the rest of this directory; reads the vault format api/export.py wrote before this codec"

MARKER = "vinc-export.json"
_RELATION = re.compile(r"- (\S+) -> \[\[(.+?)\]\](?: — (.*))?\Z")
_FENCE_OPEN = "\n```json\n"
_FENCE_CLOSE = "\n```\n"


def looks_legacy(files: dict[str, bytes]) -> bool:
    return MARKER in files or any(p.startswith(("nodes/", "documents/")) for p in files)


def _front(text: str) -> tuple[dict, str]:
    if not text.startswith("---\n"):
        raise ValueError("no front matter")
    end = text.find("\n---\n", 3)
    if end < 0:
        raise ValueError("front matter is not closed")
    front = {}
    for line in text[4:end].split("\n"):
        key, _, value = line.partition(": ")
        front[key] = json.loads(value)
    return front, text[end + 5:]


def _node(text: str) -> tuple[dict, list[tuple[str, str, str]]]:
    front, rest = _front(text)
    node = {k: v for k, v in front.items() if k != "kind"}
    node["type"] = front.get("kind")
    start = rest.find(_FENCE_OPEN)
    stop = rest.find(_FENCE_CLOSE, start + len(_FENCE_OPEN)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise ValueError("no props block")
    node["props"] = json.loads(rest[start + len(_FENCE_OPEN):stop])
    relations: list[list[str]] = []
    for line in rest[stop + len(_FENCE_CLOSE):].split("\n"):
        match = _RELATION.match(line)
        if match:
            relations.append([match.group(1), match.group(2), match.group(3) or ""])
        elif relations and line:
            relations[-1][2] += "\n" + line
    return node, [tuple(r) for r in relations]


def decode_legacy(files: dict[str, bytes]) -> tuple[dict, dict]:
    graph: dict = {"nodes": [], "edges": [], "docs": []}
    report: dict = {"legacy": True, "skipped": [], "dangling": [], "views": [], "folded": []}
    for path in sorted(files):
        try:
            text = files[path].decode("utf-8")
            if path.startswith("nodes/") and path.endswith(".md"):
                node, relations = _node(text)
                graph["nodes"].append(node)
                graph["edges"].extend({"from": node["id"], "to": to, "type": kind, "evidence": evidence}
                                      for kind, to, evidence in relations)
            elif path.startswith("documents/") and path.endswith(".md"):
                front, body = _front(text)
                graph["docs"].append({**front, "text": body})
        except (UnicodeDecodeError, ValueError, KeyError) as exc:
            report["skipped"].append({"path": path, "reason": str(exc)})
    ids = {n["id"] for n in graph["nodes"]}
    report["dangling"] = [{"from": e["from"], "target": e["to"]} for e in graph["edges"] if e["to"] not in ids]
    return graph, report


_OLD_STEM_MAX = 96


def _old_name(raw: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip(". -") or "item"
    if is_device_name(name):
        name = "_" + name
    if len(name) > _OLD_STEM_MAX:
        name = name[:_OLD_STEM_MAX - 9].rstrip(". -") + "-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return name


def _old_stem(raw: str, used: set[str]) -> str:
    stem = _old_name(raw.split(":", 1)[-1])
    if stem.casefold() in used:
        stem = _old_name(stem + "-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8])
    used.add(stem.casefold())
    return stem


def old_stems(nodes: list[dict], doc_ids: list[str]) -> dict[str, str]:
    stems: dict[str, str] = {}
    folders: dict[str, str] = {}
    used: dict[str, set[str]] = {}
    for node in sorted(nodes, key=lambda n: n["id"].encode("utf-8")):
        kind = _old_name(node.get("type") or "node")
        folder = folders.setdefault(kind.casefold(), kind)
        stems[node["id"]] = _old_stem(node["id"], used.setdefault(folder.casefold(), set()))
    taken: set[str] = set()
    for doc_id in sorted(doc_ids, key=lambda d: d.encode("utf-8")):
        stems["\0" + doc_id] = _old_stem(doc_id, taken)
    return stems
