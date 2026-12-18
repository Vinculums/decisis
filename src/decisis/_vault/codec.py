from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from . import legacy
from .doc import LinkEntry, NodeDoc, is_reserved_view_file_name, parse_node_doc, render_node_doc
from .link import full
from .manifest import (MANIFEST, RELATE_MANIFESTS, Learned, Manifest, changed_files, file_stat,
                       parse_manifest, validate_manifest_path)
from .name import VaultError, fold_case, sanitize_label, vault_error
from .notes import LinkIndex

__origin__ = "Vinc, Apache-2.0 with the rest of this directory; maps the Vinc graph onto the Relate vault grammar"

DOC_LABEL = "Document"
NODE_KEY = "id"
DOC_KEY = "doc_id"
TEXT_KEY = "text"
MIRROR_PREFIX = "concept:doc."
MIRROR_KEY = "mirror"
PAD_KEY = "body_whitespace"
DEFAULT_KIND = "note"
ALIASES_KEY = "aliases"
STEM_MAX = 96
_EDGE_ENDS = ("from", "to", "type")


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass
class VaultGraph:
    nodes: list = field(default_factory=list)
    edges: list = field(default_factory=list)
    docs: list = field(default_factory=list)

    def canonical(self) -> tuple:
        return (sorted(_canon(n) for n in self.nodes), sorted({_canon(e) for e in self.edges}),
                sorted(_canon(d) for d in self.docs))


@dataclass
class Decoded:
    graph: VaultGraph
    manifest: Manifest
    report: dict
    raw: dict = field(default_factory=dict)
    changed: list = field(default_factory=list)
    paths: dict = field(default_factory=dict)


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def default_bodies() -> dict:
    return {"default": ["body"], "per_label": {DOC_LABEL: [TEXT_KEY]}}


class _Names:
    def __init__(self):
        self.folders: dict[str, str] = {fold_case(DOC_LABEL): DOC_LABEL}
        self.used: dict[str, set[str]] = {}

    def folder(self, kind: str) -> str:
        name = sanitize_label(kind)
        if fold_case(name) == fold_case(DOC_LABEL):
            name += "_"
        return self.folders.setdefault(fold_case(name), name)

    def stem(self, folder: str, raw: str, ident: str) -> str:
        try:
            stem = sanitize_label(raw)
        except VaultError:
            stem = "item-" + _short_hash(ident)
        if len(stem) > STEM_MAX:
            stem = stem[:STEM_MAX - 9].rstrip(". ") + "-" + _short_hash(ident)
        taken = self.used.setdefault(fold_case(folder), set())
        if fold_case(stem) in taken:
            stem = sanitize_label(stem + "-" + _short_hash(ident))
        taken.add(fold_case(stem))
        return stem


class VaultCodec:
    def encode(self, nodes: list[dict], edges: list[dict], docs: list[dict],
               manifest_in: Manifest | None = None, raw: dict[str, bytes] | None = None,
               legacy_aliases: bool = False, manifest_path: str = MANIFEST) -> tuple[dict[str, bytes], Manifest]:
        validate_manifest_path(manifest_path)
        base = manifest_in or Manifest(bodies=default_bodies())
        manifest = Manifest(learned=Learned(folded_keys=list(base.learned.folded_keys)),
                            bodies=base.bodies, embeddings=dict(base.embeddings))
        names = _Names()
        by_doc = {d[DOC_KEY]: d for d in docs}
        mirrors = {n[NODE_KEY]: n for n in nodes
                   if n[NODE_KEY].startswith(MIRROR_PREFIX) and n[NODE_KEY][len(MIRROR_PREFIX):] in by_doc}
        where: dict[str, tuple[str, str]] = {}
        planned: list[tuple[str, NodeDoc]] = []
        for doc_id in sorted(by_doc, key=lambda d: d.encode("utf-8")):
            ident = MIRROR_PREFIX + doc_id
            where[ident] = (DOC_LABEL, names.stem(DOC_LABEL, doc_id.split(":", 1)[-1], doc_id))
            planned.append((ident, self._doc_note(by_doc[doc_id], mirrors.get(ident))))
        manifest.learned.keys[DOC_LABEL] = base.learned.keys.get(DOC_LABEL, DOC_KEY)
        for node in sorted((n for n in nodes if n[NODE_KEY] not in mirrors),
                           key=lambda n: n[NODE_KEY].encode("utf-8")):
            ident, kind = node[NODE_KEY], node.get("type")
            if not isinstance(kind, str) or not kind:
                raise vault_error(f"node '{ident}' has no kind")
            if ident in where:
                raise vault_error(f"node '{ident}' appears twice")
            folder = names.folder(kind)
            key = base.learned.keys.get(folder, NODE_KEY)
            manifest.learned.keys[folder] = key
            custom = node.get(key) if key != NODE_KEY else None
            stem_source = custom if isinstance(custom, str) else ident.split(":", 1)[-1]
            where[ident] = (folder, names.stem(folder, stem_source, ident))
            planned.append((ident, NodeDoc(primary_label=kind,
                                           properties={k: v for k, v in node.items() if k != "type"})))
        notes = dict(planned)
        if legacy_aliases:
            self._add_aliases(notes, where, nodes, list(by_doc))
        rel_types = set()
        for edge in edges:
            if edge.get("from") not in where or edge.get("to") not in where:
                continue
            if not isinstance(edge.get("type"), str) or not edge["type"]:
                raise vault_error(f"an edge from '{edge['from']}' has no type")
            rel_types.add(edge["type"])
            entry = LinkEntry(full(*where[edge["to"]]), {k: v for k, v in edge.items() if k not in _EDGE_ENDS})
            notes[edge["from"]].links.setdefault(edge["type"], []).append(entry)
        manifest.learned.rel_types = sorted(rel_types)
        files: dict[str, bytes] = {}
        for ident, note in planned:
            folder, stem = where[ident]
            text = render_node_doc(note, rel_types, manifest.body_props(folder))
            files[f"{folder}/{stem}.md"] = text.encode("utf-8")
        if manifest_path in files:
            raise vault_error(f"manifest path '{manifest_path}' collides with a note")
        for path, data in sorted((raw or {}).items()):
            if path in files or path == manifest_path:
                raise vault_error(f"raw file '{path}' collides with a note")
            files[path] = data
            manifest.learned.raw_files.append(path)
        manifest.files = {path: file_stat(data) for path, data in files.items()}
        files[manifest_path] = manifest.to_json()
        return files, manifest

    @staticmethod
    def _add_aliases(notes: dict, where: dict, nodes: list[dict], doc_ids: list[str]) -> None:
        old = legacy.old_stems(nodes, doc_ids)
        for ident, note in notes.items():
            stem = old.get("\0" + ident[len(MIRROR_PREFIX):]) if note.primary_label == DOC_LABEL else old.get(ident)
            if stem and fold_case(stem) != fold_case(where[ident][1]) and ALIASES_KEY not in note.properties:
                note.properties[ALIASES_KEY] = [stem]

    @staticmethod
    def _drop_aliases(graph: VaultGraph) -> None:
        old = legacy.old_stems([n for n in graph.nodes if isinstance(n.get(NODE_KEY), str)],
                               [d[DOC_KEY] for d in graph.docs if isinstance(d.get(DOC_KEY), str)])
        for item, key in [(n, n.get(NODE_KEY)) for n in graph.nodes] + \
                [(d, "\0" + str(d.get(DOC_KEY))) for d in graph.docs]:
            if key in old and item.get(ALIASES_KEY) == [old[key]]:
                del item[ALIASES_KEY]

    @staticmethod
    def _doc_note(doc: dict, mirror: dict | None) -> NodeDoc:
        for reserved in (MIRROR_KEY, PAD_KEY):
            if reserved in doc:
                raise vault_error(f"document '{doc[DOC_KEY]}' has a field named '{reserved}', which the vault uses")
        props = dict(doc)
        text = props.get(TEXT_KEY)
        if isinstance(text, str) and text.strip() and text != text.strip():
            core = text.strip()
            start = text.index(core)
            props[TEXT_KEY] = core
            props[PAD_KEY] = [text[:start], text[start + len(core):]]
        if mirror is not None:
            props[MIRROR_KEY] = {k: v for k, v in mirror.items() if k != NODE_KEY}
        return NodeDoc(primary_label=DOC_LABEL, properties=props)

    def decode(self, files: dict[str, bytes], manifest: Manifest | None = None,
               manifest_path: str | None = None) -> Decoded:
        if manifest_path is not None:
            validate_manifest_path(manifest_path)
        previous = manifest
        active_manifest = manifest_path or MANIFEST
        if manifest is None:
            if manifest_path is not None:
                manifest = parse_manifest(files[manifest_path]) if manifest_path in files \
                    else Manifest(bodies=default_bodies())
            elif MANIFEST in files:
                manifest = parse_manifest(files[MANIFEST])
            else:
                found = next((p for p in RELATE_MANIFESTS if p in files), None)
                if found is None and legacy.looks_legacy(files):
                    graph, report = legacy.decode_legacy(files)
                    return Decoded(VaultGraph(**graph), Manifest(bodies=default_bodies()), report,
                                   changed=sorted(files))
                manifest = parse_manifest(files[found]) if found else Manifest(bodies=default_bodies())
                if found is not None:
                    active_manifest = found
        report: dict = {"skipped": [], "dangling": [], "views": [], "folded": []}
        raw: dict[str, bytes] = {}
        rel_types = set(manifest.learned.rel_types)
        notes: list[tuple[str, str, str, NodeDoc]] = []
        seen: set[tuple[str, str]] = set()
        for path in sorted(files):
            if path == active_manifest or (manifest_path is None and (path == MANIFEST or path in RELATE_MANIFESTS)):
                continue
            parts = path.split("/")
            if any(p.startswith(".") for p in parts) or not path.lower().endswith(".md"):
                raw[path] = files[path]
                continue
            if is_reserved_view_file_name(parts[-1]):
                report["views"].append(path)
                continue
            label = parts[0] if len(parts) > 1 else ""
            key = "/".join(parts[1:] if label else parts)[:-3]
            if (fold_case(label), fold_case(key)) in seen:
                report["folded"].append(path)
                continue
            seen.add((fold_case(label), fold_case(key)))
            try:
                text = files[path].decode("utf-8-sig")
                notes.append((path, label, key, parse_node_doc(label, path, text, rel_types,
                                                               manifest.body_props(label))))
            except (UnicodeDecodeError, VaultError) as exc:
                report["skipped"].append({"path": path, "reason": str(exc)})
        graph, ids = VaultGraph(), {}
        for path, label, key, note in notes:
            props = dict(note.properties)
            if label == DOC_LABEL and isinstance(props.get(DOC_KEY), str):
                ids[path] = MIRROR_PREFIX + props[DOC_KEY]
                mirror, pad = props.pop(MIRROR_KEY, None), props.pop(PAD_KEY, None)
                if isinstance(pad, list) and len(pad) == 2 and isinstance(props.get(TEXT_KEY), str):
                    props[TEXT_KEY] = str(pad[0]) + props[TEXT_KEY] + str(pad[1])
                graph.docs.append(props)
                if isinstance(mirror, dict):
                    graph.nodes.append({**mirror, NODE_KEY: ids[path]})
                continue
            ident = props.get(NODE_KEY)
            if not isinstance(ident, str):
                ident = f"{DEFAULT_KIND}:{path[:-3]}"
                props[NODE_KEY] = ident
            ids[path] = ident
            props["type"] = props.get("type", label or DEFAULT_KIND)
            if note.extra_labels:
                props.setdefault("labels", note.extra_labels)
            graph.nodes.append(props)
        index = LinkIndex((path, _aliases(note)) for path, _label, _key, note in notes)
        for path, _label, _key, note in notes:
            for rel_type, entries in note.links.items():
                for entry in entries:
                    target = entry.target
                    hit = index.resolve(target.key if target.short else f"{target.label}/{target.key}", path)
                    if hit is None:
                        report["dangling"].append({"from": path, "target": str(entry.target)})
                        continue
                    graph.edges.append({**entry.properties, "from": ids[path], "to": ids[hit], "type": rel_type})
        self._drop_aliases(graph)
        out = Manifest(learned=Learned(keys=dict(manifest.learned.keys), rel_types=sorted(rel_types),
                                       raw_files=sorted(raw),
                                       folded_keys=sorted(set(manifest.learned.folded_keys) | set(report["folded"]))),
                       bodies=manifest.bodies, embeddings=dict(manifest.embeddings),
                       files={p: file_stat(d) for p, d in files.items() if p != active_manifest})
        changed = changed_files(files, previous if previous is not None else manifest, manifest_path=active_manifest)
        return Decoded(graph, out, report, raw, changed, {ident: path for path, ident in ids.items()})


def _aliases(note: NodeDoc) -> list:
    value = note.properties.get(ALIASES_KEY)
    return value if isinstance(value, list) else []
