from __future__ import annotations

from dataclasses import dataclass

from .name import VaultError

__origin__ = ("relate-markdown/src/link.rs from Relate (github.com/relatedb/relate) at commit "
              "53431c3df282014dbbaf4b02eb9cbedb86013f1e, Apache-2.0; ported to Python and changed by Vinc")


@dataclass(frozen=True)
class LinkTarget:
    key: str
    label: str | None = None

    @property
    def short(self) -> bool:
        return self.label is None

    def order(self) -> tuple:
        return (self.short, self.label or "", self.key)

    def __str__(self) -> str:
        return f"[[{self.key}]]" if self.short else f"[[{self.label}/{self.key}]]"


def full(label: str, key: str) -> LinkTarget:
    return LinkTarget(key=key, label=label)


def parse_link(raw: str) -> LinkTarget | None:
    trimmed = raw.strip()
    if not (trimmed.startswith("[[") and trimmed.endswith("]]")) or len(trimmed) < 4:
        return None
    inner = trimmed[2:-2]
    target = inner.split("|", 1)[0].strip()
    if not target:
        return None
    if "/" in target:
        label, key = target.split("/", 1)
        if not label or any(not part for part in key.split("/")):
            return None
        return full(label, key)
    return LinkTarget(key=target)


def render_wikilink(target: LinkTarget) -> str:
    if target.short:
        raise VaultError(f"the short-form wikilink [[{target.key}]] cannot be written; resolve it first")
    return str(target)
