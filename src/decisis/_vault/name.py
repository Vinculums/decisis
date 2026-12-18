from __future__ import annotations

import unicodedata

__origin__ = ("relate-markdown/src/name.rs and lib.rs from Relate (github.com/relatedb/relate) at commit "
              "53431c3df282014dbbaf4b02eb9cbedb86013f1e, Apache-2.0; ported to Python and changed by Vinc")

REPLACEMENT = "_"
_ILLEGAL = set('[]#^|/\\:*?"<>')
_DEVICES = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10))}


class VaultError(ValueError):
    pass


def vault_error(message: str) -> VaultError:
    return VaultError(f"markdown vault: {message}")


def is_c0_del(ch: str) -> bool:
    return ord(ch) < 0x20 or ord(ch) == 0x7F


def compose(raw: str) -> str:
    return unicodedata.normalize("NFC", raw)


def fold_case(value: str) -> str:
    return compose(value.lower())


def _is_illegal(ch: str) -> bool:
    return ch in _ILLEGAL or is_c0_del(ch)


def is_device_name(name: str) -> bool:
    return name.split(".", 1)[0].rstrip(" ").upper() in _DEVICES


def sanitize_label(raw: str) -> str:
    out = "".join(REPLACEMENT if _is_illegal(ch) else ch for ch in raw)
    trimmed = out.rstrip(". ")
    if not trimmed:
        raise vault_error(f"name '{raw}' has no representable characters")
    if trimmed.startswith(".") or is_device_name(trimmed):
        trimmed = REPLACEMENT + trimmed
    return compose(trimmed)

