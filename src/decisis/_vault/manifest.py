from __future__ import annotations

import json
import zlib
from dataclasses import dataclass, field

from .name import vault_error

__origin__ = ("relate-storage/src/codec/markdown/manifest.rs from Relate (github.com/relatedb/relate) at commit "
              "53431c3df282014dbbaf4b02eb9cbedb86013f1e, Apache-2.0; ported to Python and changed by Vinc: "
              "only the learned schema, body lists, embeddings and file stats are kept")

MANIFEST = ".vinc/manifest.json"
RELATE_MANIFESTS = (".relate/manifest.json", ".cypherlite/manifest.json")
FORMAT = 1


def crc(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


@dataclass
class Learned:
    keys: dict = field(default_factory=dict)
    rel_types: list = field(default_factory=list)
    raw_files: list = field(default_factory=list)
    folded_keys: list = field(default_factory=list)


@dataclass
class Manifest:
    learned: Learned = field(default_factory=Learned)
    bodies: dict = field(default_factory=lambda: {"default": ["body"], "per_label": {}})
    embeddings: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)

    def body_props(self, label: str) -> list[str]:
        return list(self.bodies.get("per_label", {}).get(label, self.bodies.get("default", ["body"])))

    def to_json(self) -> bytes:
        data = {"codec": "markdown", "format": FORMAT,
                "learned": {"keys": dict(sorted(self.learned.keys.items())),
                            "rel_types": sorted(set(self.learned.rel_types)),
                            "raw_files": sorted(set(self.learned.raw_files)),
                            "folded_keys": sorted(set(self.learned.folded_keys))},
                "bodies": self.bodies, "embeddings": self.embeddings,
                "files": {k: self.files[k] for k in sorted(self.files)}}
        return (json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def validate_manifest_path(manifest_path: str) -> str:
    if not isinstance(manifest_path, str) or not manifest_path:
        raise vault_error("manifest_path must be a non-empty relative POSIX path")
    if manifest_path.startswith("/") or "\\" in manifest_path or "\x00" in manifest_path:
        raise vault_error(f"invalid manifest_path '{manifest_path}'")
    if any(part in ("", ".", "..") for part in manifest_path.split("/")):
        raise vault_error(f"invalid manifest_path '{manifest_path}'")
    return manifest_path


def file_stat(data: bytes) -> dict:
    return {"len": len(data), "crc": crc(data)}


def parse_manifest(data: bytes) -> Manifest:
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise vault_error(f"sidecar manifest does not parse: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("codec") != "markdown":
        raise vault_error("sidecar manifest names no codec or a codec other than markdown")
    learned = raw.get("learned") or {}
    bodies = raw.get("bodies") or {"default": ["body"], "per_label": {}}
    files = {path: {"len": int(stat["len"]), "crc": int(stat["crc"])}
             for path, stat in (raw.get("files") or {}).items()}
    return Manifest(learned=Learned(keys=dict(learned.get("keys") or {}),
                                    rel_types=list(learned.get("rel_types") or []),
                                    raw_files=list(learned.get("raw_files") or []),
                                    folded_keys=list(learned.get("folded_keys") or [])),
                    bodies={"default": list(bodies.get("default") or ["body"]),
                            "per_label": dict(bodies.get("per_label") or {})},
                    embeddings=dict(raw.get("embeddings") or {}), files=files)


def changed_files(files: dict[str, bytes], manifest: Manifest | None,
                  manifest_path: str = MANIFEST) -> list[str]:
    validate_manifest_path(manifest_path)
    known = manifest.files if manifest else {}
    paths = {p for p in files if p != manifest_path} | set(known)
    return sorted(p for p in paths if p not in files or known.get(p) != file_stat(files[p]))
