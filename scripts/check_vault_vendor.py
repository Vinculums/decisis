#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR_DIR = Path("src/decisis/_vault")
MANIFEST_FILE = Path("scripts/vault_vendor.json")


def _files(base: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for p in sorted(base.rglob("*")):
        if "__pycache__" in p.parts or not p.is_file():
            continue
        out[p.relative_to(base).as_posix()] = p
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_manifest(root: Path) -> tuple[dict, list[str]]:
    mpath = root / MANIFEST_FILE
    vdir = root / VENDOR_DIR
    if not mpath.is_file():
        return {}, [f"missing manifest: {mpath}"]
    if not vdir.is_dir():
        return {}, [f"missing vendored directory: {vdir}"]
    meta = json.loads(mpath.read_text(encoding="utf-8"))
    expected = dict(meta.get("files") or {})
    actual = _files(vdir)
    errors: list[str] = []
    for name in sorted(set(expected) - set(actual)):
        errors.append(f"missing vendored file: {name}")
    for name in sorted(set(actual) - set(expected)):
        errors.append(f"unexpected vendored file: {name}")
    for name in sorted(set(expected) & set(actual)):
        digest = _sha256(actual[name])
        if digest != expected[name]:
            errors.append(f"checksum mismatch for {name}: expected {expected[name]}, got {digest}")
    return meta, errors


def check_upstream(root: Path, meta: dict, vinc_src: Path) -> list[str]:
    vdir = root / VENDOR_DIR
    source_rel = meta.get("source") or "store/vault"
    commit = meta.get("commit") or ""
    upstream_dir = vinc_src / source_rel
    if not upstream_dir.is_dir():
        return [f"upstream vault directory not found: {upstream_dir}"]
    errors: list[str] = []
    if commit:
        res = subprocess.run(
            ["git", "-C", str(vinc_src), "cat-file", "-e", f"{commit}^{{commit}}"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            errors.append(f"upstream repository does not contain pinned commit {commit}")
    actual = _files(vdir)
    upstream = _files(upstream_dir)
    for name in sorted(set(upstream) - set(actual)):
        errors.append(f"missing file from upstream {source_rel}: {name}")
    for name in sorted(set(actual) - set(upstream)):
        errors.append(f"extra file not in upstream {source_rel}: {name}")
    for name in sorted(set(actual) & set(upstream)):
        if actual[name].read_bytes() != upstream[name].read_bytes():
            errors.append(f"byte mismatch against upstream {source_rel}/{name}")
    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify vendored decisis._vault checksums and optional upstream match")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--vinc-src", default=os.environ.get("VINC_SRC", ""))
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    meta, errors = check_manifest(root)
    if args.vinc_src:
        errors.extend(check_upstream(root, meta, Path(args.vinc_src).expanduser().resolve()))
    if errors:
        for err in errors:
            print(f"[check_vault_vendor] FAIL: {err}", file=sys.stderr)
        return 1
    commit = meta.get("commit", "unknown")
    count = len(meta.get("files") or {})
    suffix = f", matched upstream {args.vinc_src}" if args.vinc_src else ""
    print(f"[check_vault_vendor] PASS: {count} files match pinned commit {commit}{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
