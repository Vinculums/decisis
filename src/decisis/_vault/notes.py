from __future__ import annotations

from pathlib import PurePosixPath

from .name import VaultError, compose
from .yaml import parse_yaml_value, split_frontmatter

__origin__ = ("Vinc, Apache-2.0 with the rest of this directory; reads hand-written notes and resolves "
              "wikilinks by path, stem and alias, after relate-markdown/src/link.rs")


def read_front(text: str) -> tuple[dict, str, str | None]:
    front, body = split_frontmatter(text)
    if front is None:
        return {}, body, None
    try:
        root = parse_yaml_value(front)
    except VaultError as exc:
        return {}, body, str(exc)
    if root is None:
        return {}, body, None
    if not isinstance(root, dict):
        return {}, body, "frontmatter must be a mapping"
    return root, body, None


def scalar_text(value) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, (int, float, str)):
        return str(value)
    return None


def link_strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, list) and len(item) == 1 and isinstance(item[0], str):
            out.append(f"[[{item[0]}]]")
    return out


def fold_case(value: str) -> str:
    return compose(value).casefold()


def _parent(path: str) -> str:
    return PurePosixPath(path).parent.as_posix()


class LinkIndex:
    def __init__(self, entries):
        self.by_path: dict[str, str] = {}
        self.by_stem: dict[str, list[str]] = {}
        self.by_alias: dict[str, list[str]] = {}
        self.exact: dict[str, list[str]] = {}
        self.exact_alias: dict[str, list[str]] = {}
        for path, aliases in entries:
            key = path[:-3] if path.lower().endswith(".md") else path
            self.by_path[fold_case(key)] = path
            self.by_stem.setdefault(fold_case(key.rsplit("/", 1)[-1]), []).append(path)
            self.exact.setdefault(compose(key.rsplit("/", 1)[-1]), []).append(path)
            for alias in aliases:
                if isinstance(alias, str) and alias.strip():
                    self.by_alias.setdefault(fold_case(alias.strip()), []).append(path)
                    self.exact_alias.setdefault(compose(alias.strip()), []).append(path)

    def resolve(self, target: str, source: str = "") -> str | None:
        key = target.strip()
        if key.lower().endswith(".md"):
            key = key[:-3]
        written = compose(key).rsplit("/", 1)[-1]
        key = fold_case(key)
        if not key:
            return None
        if "/" in key:
            hit = self.by_path.get(key.lstrip("/"))
            if hit:
                return hit
            ends = [p for k, p in self.by_path.items() if k.endswith("/" + key)]
            if ends:
                return sorted(ends, key=lambda p: (len(p), p))[0]
            key = key.rsplit("/", 1)[-1]
        cands = (self.exact.get(written) or self.exact_alias.get(written) or self.by_stem.get(key)
                 or self.by_alias.get(key) or [])
        if not cands:
            return None
        folder = _parent(source)
        return sorted(cands, key=lambda p: (_parent(p) != folder, len(p), p))[0]
