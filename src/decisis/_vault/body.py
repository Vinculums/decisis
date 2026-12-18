from __future__ import annotations

from .name import VaultError, fold_case

__origin__ = ("relate-markdown/src/body.rs from Relate (github.com/relatedb/relate) at commit "
              "53431c3df282014dbbaf4b02eb9cbedb86013f1e, Apache-2.0; ported to Python and changed by Vinc")

BODY_KEY = "body"
ATX_PREFIX = "## "


def body_error(message: str) -> VaultError:
    return VaultError(f"markdown vault body: {message}")


def _reject_nul(text: str) -> None:
    if "\0" in text:
        raise body_error("NUL byte in body text")


def representable_as_body(text) -> bool:
    return isinstance(text, str) and bool(text) and text == text.strip()


def parse_body(text: str) -> str:
    _reject_nul(text)
    return text.strip()


def render_body(body: str) -> str:
    _reject_nul(body)
    if not body:
        return ""
    if not representable_as_body(body):
        raise body_error("body text carries leading or trailing whitespace the next open would normalize away")
    return f"\n{body}\n"


def _marker_heading(line: str, props: list[str]):
    stripped = line.rstrip()
    if not stripped.startswith(ATX_PREFIX):
        return None
    heading = stripped[len(ATX_PREFIX):]
    parts = heading.split(None, 1)
    marker = parts[0] if parts else ""
    rest = parts[1].strip() if len(parts) > 1 else ""
    for index, name in enumerate(props):
        if fold_case(name) == fold_case(marker):
            return index, rest
    return None


def _opens_bare_slot(index: int, segments: list) -> bool:
    return index != 0 or segments[0] is None or not segments[0].strip()


def parse_body_properties(text: str, props: list[str], file: str) -> list[tuple[str, str]]:
    _reject_nul(text)
    if not props:
        return []
    segments: list = [None] * len(props)
    current = 0
    for line in text.split("\n"):
        found = _marker_heading(line, props)
        if found is not None and _opens_bare_slot(found[0], segments):
            index, trailing = found
            if index != 0 and segments[index] is not None:
                raise body_error(f"{file}: body section '{props[index]}' appears twice")
            if segments[index] is None:
                segments[index] = ""
            current = index
            if trailing:
                segments[index] += ATX_PREFIX + trailing + "\n"
            continue
        segments[current] = (segments[current] or "") + line + "\n"
    values = []
    for index, name in enumerate(props):
        parsed = parse_body(segments[index] or "")
        if representable_as_body(parsed):
            values.append((name, parsed))
    return values


def render_body_properties(props: list[str], values: list[tuple[str, str]]) -> str:
    text = ""
    for name, value in values:
        if name not in props:
            raise body_error(f"body property '{name}' is not in the configured list")
        if props and props[0] == name:
            text += value
        else:
            if text:
                text += "\n\n"
            text += ATX_PREFIX + name + "\n\n" + value
    rendered = render_body(text)
    reparsed = parse_body_properties(rendered, props, "")
    if reparsed != list(values):
        raise body_error("a body property contains a heading the next open would re-split")
    return rendered
