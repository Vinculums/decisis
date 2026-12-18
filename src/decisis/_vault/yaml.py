from __future__ import annotations

import json
import math
import re

from .name import VaultError, is_c0_del

__origin__ = ("relate-markdown/src/yaml.rs from Relate (github.com/relatedb/relate) at commit "
              "53431c3df282014dbbaf4b02eb9cbedb86013f1e, Apache-2.0; ported to Python and changed by Vinc: "
              "the reader is a block YAML subset parser written for Python in place of saphyr-parser")

MAX_YAML_DEPTH = 128
BLOCK_SCALAR_THRESHOLD = 80
_PLAIN_FIRST = set("!&*[]{}#|>@`\"'%,-?: ")
_INTEGER = re.compile(r"[+-]?[0-9]+\Z")
_FLOAT = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?"
                    r"|inf|infinity|nan)\Z", re.I)
_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v",
            "f": "\f", "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\",
            "N": "\x85", "_": "\xa0", "L": " ", "P": " "}
_HEX = {"x": 2, "u": 4, "U": 8}


def yaml_error(message: str) -> VaultError:
    return VaultError(f"markdown frontmatter: {message}")


def sort_all(value):
    if isinstance(value, dict):
        return {k: sort_all(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [sort_all(v) for v in value]
    return value


def resolve_plain(raw: str):
    if raw in ("", "~", "null", "Null", "NULL"):
        return None
    if raw in ("true", "True", "TRUE"):
        return True
    if raw in ("false", "False", "FALSE"):
        return False
    if _INTEGER.match(raw):
        number = int(raw)
        if not -(2 ** 63) <= number < 2 ** 63:
            raise yaml_error(f"integer '{raw}' is outside the 64-bit signed range")
        return number
    if _FLOAT.match(raw):
        number = float(raw)
        if math.isfinite(number):
            return number
        if any(ch.isdigit() for ch in raw):
            raise yaml_error(f"number '{raw}' is outside the finite 64-bit float range")
    return raw


def split_frontmatter(text: str) -> tuple[str | None, str]:
    if text.startswith("---\n"):
        rest = text[4:]
    elif text.startswith("---\r\n"):
        rest = text[5:]
    else:
        return None, text
    offset = 0
    for line in rest.splitlines(keepends=True):
        if line.rstrip("\r\n") == "---":
            return rest[:offset], rest[offset + len(line):]
        offset += len(line)
    return None, text


def join_frontmatter(yaml: str, body: str) -> str:
    return "---\n" + yaml + "---\n" + body


def emit_yaml_entries(entries: list[tuple[str, object]]) -> str:
    out: list[str] = []
    _emit_mapping([(k, sort_all(v)) for k, v in entries], 0, out)
    return "".join(out)


def _nested(value) -> str:
    if isinstance(value, dict) and value:
        return "map"
    if isinstance(value, list) and value:
        return "seq"
    return "flow"


def _emit_mapping(entries, indent: int, out: list[str]) -> None:
    pad = " " * indent
    for key, value in entries:
        out.append(pad + _emit_key(key))
        shape = _nested(value)
        if shape == "map":
            out.append(":\n")
            _emit_mapping(list(value.items()), indent + 2, out)
        elif shape == "seq":
            out.append(":\n")
            _emit_sequence(value, indent + 2, out)
        else:
            out.append(": ")
            _write_scalar(out, _emit_scalar(value), indent + 2)


def _emit_sequence(items, indent: int, out: list[str]) -> None:
    pad = " " * indent
    for item in items:
        out.append(pad + "- ")
        shape = _nested(item)
        if shape == "flow":
            _write_scalar(out, _emit_scalar(item), indent + 2)
            continue
        block: list[str] = []
        if shape == "map":
            _emit_mapping(list(item.items()), indent + 2, block)
        else:
            _emit_sequence(item, indent + 2, block)
        out.append("".join(block)[indent + 2:].lstrip(" "))


def _write_scalar(out: list[str], scalar: str, indent: int) -> None:
    if "\n" not in scalar:
        out.append(scalar + "\n")
        return
    first, rest = scalar.split("\n", 1)
    out.append(first + "\n")
    pad = " " * indent
    for line in rest.split("\n"):
        out.append(pad + line + "\n" if line else "\n")


def _emit_scalar(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise yaml_error(f"number {value} is not finite")
        return repr(value)
    if isinstance(value, str):
        return _emit_string(value)
    if isinstance(value, dict):
        return "{}"
    if isinstance(value, list):
        return "[]"
    raise yaml_error(f"value of type {type(value).__name__} cannot be written")


def _emit_key(text: str) -> str:
    return text if _is_plain_safe(text) else _double_quoted(text)


def _emit_string(text: str) -> str:
    if _is_plain_safe(text):
        return text
    return _block_scalar(text) or _double_quoted(text)


def _block_scalar(text: str) -> str | None:
    if len(text.encode("utf-8")) < BLOCK_SCALAR_THRESHOLD:
        return None
    if text.endswith("\n") or not text.strip():
        return None
    if any(is_c0_del(ch) and ch not in "\n\t" for ch in text):
        return None
    for line in text.splitlines():
        if line[:1] in (" ", "\t") or line[-1:] in (" ", "\t"):
            return None
    if " " in text or " " in text or "\x85" in text:
        return None
    return "|-\n" + text


def _is_plain_safe(text: str) -> bool:
    if not text or text[0] in _PLAIN_FIRST:
        return False
    if text[-1] in ":\t ":
        return False
    if any(is_c0_del(ch) for ch in text) or any(ch in text for ch in "\x85  ﻿"):
        return False
    if ": " in text or " #" in text:
        return False
    try:
        return isinstance(resolve_plain(text), str)
    except VaultError:
        return False


def _double_quoted(text: str) -> str:
    out = ['"']
    for ch in text:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif is_c0_del(ch) or ch in "\x85  ﻿":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def parse_yaml_value(text: str):
    parser = _Parser(text)
    value = parser.document()
    return sort_all(value)


class _Parser:
    def __init__(self, text: str):
        if "\t" in "".join(line[:len(line) - len(line.lstrip(" \t"))] for line in text.split("\n")):
            raise yaml_error("tab characters in indentation are not supported")
        self.lines = [line.rstrip("\r") for line in text.split("\n")]
        self.i = 0

    def document(self):
        self._skip_blank()
        if self.i < len(self.lines) and self.lines[self.i].strip() == "---":
            self.i += 1
        self._skip_blank()
        if self.i >= len(self.lines):
            return {}
        value = self._block(self._indent(self.lines[self.i]), 0)
        self._skip_blank()
        if self.i < len(self.lines):
            if self.lines[self.i].strip() == "---":
                raise yaml_error("expected a single YAML document")
            raise yaml_error(f"line {self.i + 1}: unexpected content")
        return value

    @staticmethod
    def _indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def _skip_blank(self) -> None:
        while self.i < len(self.lines):
            stripped = self.lines[self.i].strip()
            if stripped and not stripped.startswith("#"):
                return
            self.i += 1

    def _block(self, indent: int, depth: int):
        if depth > MAX_YAML_DEPTH:
            raise yaml_error(f"nesting deeper than {MAX_YAML_DEPTH} levels")
        content = self.lines[self.i][indent:]
        if content == "-" or content.startswith("- "):
            return self._sequence(indent, depth)
        if _split_key(content) is not None:
            return self._mapping(indent, depth)
        self.i += 1
        return self._inline(content, depth)

    def _sequence(self, indent: int, depth: int) -> list:
        items = []
        while True:
            self._skip_blank()
            if self.i >= len(self.lines):
                return items
            line = self.lines[self.i]
            ind = self._indent(line)
            content = line[ind:]
            if ind != indent or not (content == "-" or content.startswith("- ")):
                if ind > indent:
                    raise yaml_error(f"line {self.i + 1}: bad indentation in a sequence")
                return items
            rest = content[1:]
            column = indent + 1 + len(rest) - len(rest.lstrip(" "))
            rest = rest.strip()
            if not rest or rest.startswith("#"):
                self.i += 1
                items.append(self._nested(indent, depth, allow_same=False))
            elif _is_block_header(rest):
                self.i += 1
                items.append(self._block_scalar(rest, indent))
            elif rest.startswith("- ") or rest == "-" or _split_key(rest) is not None:
                self.lines[self.i] = " " * column + rest
                items.append(self._block(column, depth + 1))
            else:
                self.i += 1
                items.append(self._inline(rest, depth))

    def _mapping(self, indent: int, depth: int) -> dict:
        entries: dict = {}
        while True:
            self._skip_blank()
            if self.i >= len(self.lines):
                return entries
            line = self.lines[self.i]
            ind = self._indent(line)
            if ind < indent:
                return entries
            if ind > indent:
                raise yaml_error(f"line {self.i + 1}: bad indentation in a mapping")
            split = _split_key(line[ind:])
            if split is None:
                if line[ind:].startswith("- "):
                    return entries
                raise yaml_error(f"line {self.i + 1}: expected a 'key: value' line")
            key, rest = split
            if key in entries:
                raise yaml_error(f"duplicate mapping key '{key}'")
            self.i += 1
            if not rest or rest.startswith("#"):
                entries[key] = self._nested(indent, depth, allow_same=True)
            elif _is_block_header(rest):
                entries[key] = self._block_scalar(rest, indent)
            else:
                entries[key] = self._inline(rest, depth)

    def _nested(self, indent: int, depth: int, *, allow_same: bool):
        self._skip_blank()
        if self.i >= len(self.lines):
            return None
        line = self.lines[self.i]
        ind = self._indent(line)
        content = line[ind:]
        if ind > indent:
            return self._block(ind, depth + 1)
        if allow_same and ind == indent and (content == "-" or content.startswith("- ")):
            return self._sequence(indent, depth + 1)
        return None

    def _block_scalar(self, header: str, parent: int) -> str:
        head = header.split(" #", 1)[0].strip()
        style, chomp, explicit = head[0], "clip", None
        for ch in head[1:]:
            if ch == "-":
                chomp = "strip"
            elif ch == "+":
                chomp = "keep"
            elif ch.isdigit() and ch != "0":
                explicit = int(ch)
            else:
                raise yaml_error(f"line {self.i}: bad block scalar header '{head}'")
        raw: list[str] = []
        block_indent = parent + explicit if explicit else None
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if not line.strip():
                raw.append("")
                self.i += 1
                continue
            ind = self._indent(line)
            if block_indent is None:
                if ind <= parent:
                    break
                block_indent = ind
            if ind < block_indent:
                break
            raw.append(line[block_indent:])
            self.i += 1
        if self.i >= len(self.lines) and raw and raw[-1] == "" and self.lines[-1] == "":
            raw.pop()
        trailing = 0
        while raw and raw[-1] == "":
            raw.pop()
            trailing += 1
        body = "\n".join(raw) if style == "|" else _fold(raw)
        if not raw:
            return "\n" * trailing if chomp == "keep" else ""
        if chomp == "strip":
            return body
        if chomp == "keep":
            return body + "\n" * (trailing + 1)
        return body + "\n"

    def _inline(self, text: str, depth: int):
        text = text.strip()
        if text[:1] in ("&", "*", "!"):
            raise yaml_error("anchors, aliases and explicit YAML tags are not supported")
        if text[:1] in ('"', "'"):
            value, end = _quoted(text, 0)
            if text[end:].strip() and not text[end:].strip().startswith("#"):
                raise yaml_error(f"line {self.i}: text after a quoted scalar")
            self._no_continuation()
            return value
        if text[:1] in ("[", "{"):
            value, end = _Flow(text, depth).parse(0)
            if text[end:].strip() and not text[end:].strip().startswith("#"):
                raise yaml_error(f"line {self.i}: text after a flow collection")
            return value
        plain = re.split(r"\s#", text, maxsplit=1)[0].strip()
        self._no_continuation()
        return resolve_plain(plain)

    def _no_continuation(self) -> None:
        if self.i < len(self.lines):
            line = self.lines[self.i]
            prev = self.lines[self.i - 1]
            if line.strip() and self._indent(line) > self._indent(prev) and not prev.lstrip().startswith("- "):
                raise yaml_error(f"line {self.i + 1}: multi-line scalars are not supported")


def _fold(lines: list[str]) -> str:
    out = ""
    for k, line in enumerate(lines):
        if k == 0:
            out = line
        elif line == "" or line[:1] == " " or lines[k - 1][:1] == " " or lines[k - 1] == "":
            out += "\n" + line
        else:
            out += " " + line
    return out


def _is_block_header(rest: str) -> bool:
    return re.match(r"[|>][-+1-9]*(\s+#.*)?\Z", rest) is not None


def _split_key(content: str) -> tuple[str, str] | None:
    if content[:1] in ('"', "'"):
        try:
            key, end = _quoted(content, 0)
        except VaultError:
            return None
        rest = content[end:]
        if rest.startswith(":") and (len(rest) == 1 or rest[1] == " "):
            return key, rest[1:].strip()
        return None
    if content[:1] in ("-", "[", "{", "#", "&", "*", "!", "|", ">", "?") and not re.match(r"-[^ ]", content):
        return None
    match = re.match(r"(.*?):(?: (.*)|)\Z", content)
    if not match or not match.group(1).strip() or " #" in match.group(1):
        return None
    key = resolve_plain(match.group(1).strip())
    if not isinstance(key, str):
        key = match.group(1).strip()
    return key, (match.group(2) or "").strip()


def _quoted(text: str, start: int) -> tuple[str, int]:
    quote = text[start]
    out: list[str] = []
    i = start + 1
    while i < len(text):
        ch = text[i]
        if quote == "'":
            if ch == "'":
                if text[i + 1:i + 2] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out), i + 1
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            return "".join(out), i + 1
        if ch == "\\":
            code = text[i + 1:i + 2]
            if code in _HEX:
                digits = text[i + 2:i + 2 + _HEX[code]]
                if len(digits) != _HEX[code] or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                    raise yaml_error(f"bad escape '\\{code}{digits}'")
                out.append(chr(int(digits, 16)))
                i += 2 + _HEX[code]
                continue
            if code not in _ESCAPES:
                raise yaml_error(f"unknown escape '\\{code}'")
            out.append(_ESCAPES[code])
            i += 2
            continue
        out.append(ch)
        i += 1
    raise yaml_error("unterminated quoted scalar")


class _Flow:
    def __init__(self, text: str, depth: int):
        self.text = text
        self.depth = depth

    def _ws(self, i: int) -> int:
        while i < len(self.text) and self.text[i] == " ":
            i += 1
        return i

    def parse(self, i: int, depth: int = 0):
        if self.depth + depth > MAX_YAML_DEPTH:
            raise yaml_error(f"nesting deeper than {MAX_YAML_DEPTH} levels")
        opener = self.text[i]
        closer = "]" if opener == "[" else "}"
        items: list = []
        entries: dict = {}
        i = self._ws(i + 1)
        while True:
            if i >= len(self.text):
                raise yaml_error("unterminated flow collection")
            if self.text[i] == closer:
                return (items if opener == "[" else entries), i + 1
            value, i = self._item(i, depth)
            i = self._ws(i)
            if opener == "{":
                if self.text[i:i + 1] != ":":
                    raise yaml_error("flow mapping entry without ':'")
                if not isinstance(value, str):
                    raise yaml_error(f"mapping keys must be strings, found {json.dumps(value)}")
                if value in entries:
                    raise yaml_error(f"duplicate mapping key '{value}'")
                inner, i = self._item(self._ws(i + 1), depth)
                entries[value] = inner
                i = self._ws(i)
            else:
                items.append(value)
            if self.text[i:i + 1] == ",":
                i = self._ws(i + 1)
            elif self.text[i:i + 1] != closer:
                raise yaml_error("expected ',' in a flow collection")

    def _item(self, i: int, depth: int):
        ch = self.text[i:i + 1]
        if ch in ("[", "{"):
            return self.parse(i, depth + 1)
        if ch in ('"', "'"):
            return _quoted(self.text, i)
        if ch in ("&", "*", "!"):
            raise yaml_error("anchors, aliases and explicit YAML tags are not supported")
        end = i
        while end < len(self.text) and self.text[end] not in ",]}" and not (
                self.text[end] == ":" and self.text[end + 1:end + 2] in (" ", ",", "]", "}", "")):
            end += 1
        return resolve_plain(self.text[i:end].strip()), end
