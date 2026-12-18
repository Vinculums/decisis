from __future__ import annotations

import json
from dataclasses import dataclass, field

from .body import parse_body_properties, render_body_properties, representable_as_body
from .link import LinkTarget, parse_link, render_wikilink
from .name import VaultError, fold_case, vault_error
from .yaml import emit_yaml_entries, join_frontmatter, parse_yaml_value, split_frontmatter

__origin__ = ("relate-markdown/src/doc.rs from Relate (github.com/relatedb/relate) at commit "
              "53431c3df282014dbbaf4b02eb9cbedb86013f1e, Apache-2.0; ported to Python and changed by Vinc")

KEY_TYPE = "type"
KEY_TYPE_PROPERTY = "type_property"
KEY_LABELS = "labels"
KEY_LABELS_PROPERTY = "labels_property"
KEY_TARGET = "target"
RESERVED_VIEWS = ("index.md", "log.md")
_RESERVED = {KEY_TYPE, KEY_TYPE_PROPERTY, KEY_LABELS, KEY_LABELS_PROPERTY}


def is_reserved_view_file_name(name: str) -> bool:
    return name.lower() in RESERVED_VIEWS


def canonical_props_json(properties: dict) -> str:
    return json.dumps(properties, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass
class LinkEntry:
    target: LinkTarget
    properties: dict = field(default_factory=dict)

    def identity(self) -> tuple:
        return (self.target.order(), canonical_props_json(self.properties))


def sorted_dedup(entries: list[LinkEntry]) -> list[LinkEntry]:
    seen: dict = {}
    for entry in entries:
        seen.setdefault(entry.identity(), entry)
    return [seen[k] for k in sorted(seen)]


@dataclass
class NodeDoc:
    primary_label: str
    extra_labels: list[str] = field(default_factory=list)
    properties: dict = field(default_factory=dict)
    links: dict = field(default_factory=dict)


def validate_body_properties(props: list[str]) -> None:
    seen = set()
    for name in props:
        if not name:
            raise vault_error("a body property name is empty")
        if any(ch.isspace() for ch in name):
            raise vault_error(f"body property name {name!r} is not a single word")
        if fold_case(name) in seen:
            raise vault_error(f"body property '{name}' appears twice in the list (case-insensitively)")
        seen.add(fold_case(name))
        if name in _RESERVED:
            raise vault_error(f"body property '{name}' is reserved by the markdown vault frontmatter")


def _check_body_grammar(rel_types, body_props: list[str]) -> None:
    validate_body_properties(body_props)
    for name in rel_types:
        if name in _RESERVED:
            raise vault_error(f"relationship type '{name}' is reserved by the markdown vault frontmatter")
        if name in body_props:
            raise vault_error(f"relationship type '{name}' is a body property of this label")


def parse_node_doc(label: str, file: str, text: str, rel_types, body_props: list[str]) -> NodeDoc:
    front, body_text = split_frontmatter(text)
    root = parse_yaml_value(front) if front is not None else {}
    _check_body_grammar(rel_types, body_props)
    if not isinstance(root, dict):
        raise vault_error(f"{file}: frontmatter must be a mapping")
    doc = NodeDoc(primary_label=label)
    for key, value in root.items():
        if key in rel_types:
            doc.links[key] = _parse_link_list(key, value, file)
        elif key == KEY_TYPE:
            if value != label or not isinstance(value, str):
                _insert(doc, KEY_TYPE, value, file)
        elif key == KEY_TYPE_PROPERTY:
            _insert(doc, KEY_TYPE, value, file)
        elif key == KEY_LABELS:
            doc.extra_labels = _parse_extra_labels(value, label, file)
        elif key == KEY_LABELS_PROPERTY:
            _insert(doc, KEY_LABELS, value, file)
        else:
            _insert(doc, key, value, file)
    for name, value in parse_body_properties(body_text, body_props, file):
        _insert(doc, name, value, file)
    return doc


def _insert(doc: NodeDoc, key: str, value, file: str) -> None:
    if key in doc.properties:
        raise vault_error(f"{file}: property '{key}' arrives twice (frontmatter and body, or a mirror-key collision)")
    doc.properties[key] = value


def _parse_extra_labels(value, primary: str, file: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise vault_error(f"{file}: labels must be a list of strings")
    if any(not v for v in value):
        raise vault_error(f"{file}: the labels list holds an empty label entry")
    return sorted({v for v in value if v != primary})


def _parse_link_list(key: str, value, file: str) -> list[LinkEntry]:
    if not isinstance(value, list):
        raise vault_error(f"{file}: relationship key '{key}' must be a list")
    entries = []
    for item in value:
        if isinstance(item, str):
            target = parse_link(item)
            if target is None:
                raise vault_error(f"{file}: relationship key '{key}' has a malformed target '{item}'")
            entries.append(LinkEntry(target))
        elif isinstance(item, dict):
            raw = item.get(KEY_TARGET)
            target = parse_link(raw) if isinstance(raw, str) else None
            if target is None:
                raise vault_error(f"{file}: relationship key '{key}' has a map entry without a parseable "
                                  f"'{KEY_TARGET}' wikilink")
            entries.append(LinkEntry(target, {k: v for k, v in item.items() if k != KEY_TARGET}))
        else:
            raise vault_error(f"{file}: relationship key '{key}' has a non-link entry")
    return sorted_dedup(entries)


def render_node_doc(doc: NodeDoc, rel_types, body_props: list[str]) -> str:
    _check_body_grammar(rel_types, body_props)
    entries: list[tuple[str, object]] = [(KEY_TYPE, doc.primary_label)]
    for source, mirror in ((KEY_TYPE, KEY_TYPE_PROPERTY), (KEY_LABELS, KEY_LABELS_PROPERTY)):
        if source in doc.properties:
            if mirror in doc.properties:
                raise vault_error(f"properties '{source}' and '{mirror}' both exist; the '{mirror}' mirror key "
                                  "cannot carry both")
            entries.append((mirror, doc.properties[source]))
    if doc.extra_labels:
        entries.append((KEY_LABELS, list(doc.extra_labels)))
    body = [(name, doc.properties[name]) for name in body_props
            if representable_as_body(doc.properties.get(name))]
    try:
        body_text = render_body_properties(body_props, body)
    except VaultError:
        body, body_text = [], ""
    body_names = {name for name, _ in body}
    for key in sorted(doc.properties):
        if key in rel_types:
            raise vault_error(f"property '{key}' collides with a relationship type of the same name")
        if key in (KEY_TYPE, KEY_LABELS):
            continue
        if key in (KEY_TYPE_PROPERTY, KEY_LABELS_PROPERTY):
            raise vault_error(f"property '{key}' is reserved by the markdown vault frontmatter")
        if key not in body_names:
            entries.append((key, doc.properties[key]))
    for rel_type in sorted(doc.links):
        if rel_type not in rel_types:
            raise vault_error(f"link key '{rel_type}' is not a relationship type in the vocabulary")
        items = []
        for entry in sorted_dedup(doc.links[rel_type]):
            if KEY_TARGET in entry.properties:
                raise vault_error(f"relationship property '{KEY_TARGET}' collides with the link entry's target key")
            link = render_wikilink(entry.target)
            items.append({**entry.properties, KEY_TARGET: link} if entry.properties else link)
        entries.append((rel_type, items))
    return join_frontmatter(emit_yaml_entries(entries), body_text)
