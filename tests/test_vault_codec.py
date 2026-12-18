from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import zlib
from pathlib import Path

import pytest
import relate

from decisis import _vault, checkout as co, sandbox as sb, vault

ROOT = Path(__file__).resolve().parents[1]
SHOP_SNAPSHOT = ROOT / "fixtures" / "check" / "vinc.json"
GOLDEN_VAULT = ROOT / "tests" / "golden" / "vault_decisis"
VIEWS = {"index.md", "log.md", "Concept/index.md", "Decision/index.md", "Record/index.md"}


def _note_files(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*.md"))
        if p.relative_to(root).as_posix() not in VIEWS
    }


def _load_vendor_checker():
    spec = importlib.util.spec_from_file_location("check_vault_vendor", ROOT / "scripts" / "check_vault_vendor.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


def test_export_matches_golden_vault_notes_byte_for_byte(tmp_path):
    graph = co.load(SHOP_SNAPSHOT.read_text(encoding="utf-8"))
    out = tmp_path / "vault"
    result = vault.export(graph, out)
    assert result["nodes"] == 8 and result["edges"] == 6
    assert (out / vault.MARKER).is_file()
    expected = _note_files(GOLDEN_VAULT)
    actual = _note_files(out)
    assert set(actual) == set(expected)
    assert actual == expected


def test_encode_manifest_tracks_schema_and_note_crcs():
    graph = co.load(SHOP_SNAPSHOT.read_text(encoding="utf-8"))
    files, manifest = vault._encode(graph, vault._rows(graph))
    assert vault.MANIFEST_PATH in files
    assert vault.MANIFEST_PATH not in manifest.files
    data = json.loads(files[vault.MANIFEST_PATH].decode("utf-8"))
    assert data["codec"] == "markdown"
    assert data["format"] == 1
    assert data["bodies"] == {"default": [vault.NOTE_KEY], "per_label": {}}
    assert data["learned"] == {
        "keys": {
            "Concept": vault.FILE_KEY,
            "Decision": vault.FILE_KEY,
            "Document": "doc_id",
            "Record": vault.FILE_KEY,
        },
        "rel_types": ["ABOUT", "RELATED_TO", "SUPERSEDES"],
        "raw_files": [],
        "folded_keys": [],
    }
    expected_notes = _note_files(GOLDEN_VAULT)
    encoded_notes = {k: v for k, v in files.items() if k.endswith(".md")}
    assert encoded_notes == expected_notes
    for rel, raw in encoded_notes.items():
        assert data["files"][rel] == {"len": len(raw), "crc": zlib.crc32(raw) & 0xFFFFFFFF}


def test_exported_vault_opens_with_relate_read_only_and_enforces_schema(tmp_path):
    graph = co.load(SHOP_SNAPSHOT.read_text(encoding="utf-8"))
    out = tmp_path / "vault"
    vault.export(graph, out)
    con = relate.connect(str(out), read_only=True)
    try:
        assert con.execute("MATCH (n) RETURN count(n) AS c").single()["c"] == 8
        assert con.execute("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"] == 6
        db_node = dict(con.execute(
            "MATCH (n:Concept {id: 'concept:shop-db'}) RETURN n.id AS id, n.title AS title, n.domain AS domain, n.code_ref AS code_ref"
        ).single())
        assert db_node == {
            "id": "concept:shop-db",
            "title": "Shop database layer",
            "domain": "shop/db",
            "code_ref": ["src/shop/db/", "web/src/db/"],
        }
        edges = [dict(r) for r in con.execute(
            "MATCH (a)-[r]->(b) RETURN a.id AS s, type(r) AS t, b.id AS b, r.evidence AS ev ORDER BY s, t, b"
        ).fetchall()]
        assert len(edges) == 6
        assert any(e["t"] == "SUPERSEDES" and e["ev"] == "the team replaced a single reviewer" for e in edges)
        constraints = [dict(r) for r in con.execute("SHOW CONSTRAINTS").fetchall()]
        labels = {c["labelsOrTypes"][0] for c in constraints if c["type"] == "NODE_PROPERTY_UNIQUENESS"}
        assert {"Concept", "Decision", "Record"} <= labels
        gtype = con.execute("SHOW CURRENT GRAPH TYPE").single()["specification"]
        assert "Concept" in gtype and "Decision" in gtype and "Record" in gtype
    finally:
        con.close()


def test_vendored_vault_includes_license_and_notice():
    vault_pkg = Path(_vault.__file__).resolve().parent
    assert (vault_pkg / "LICENSE").is_file()
    assert (vault_pkg / "NOTICE").is_file()


def test_export_empty_graph_round_trips(tmp_path):
    out = tmp_path / "empty"
    result = vault.export(sb.Subgraph([], []), out)
    assert result["nodes"] == 0 and result["edges"] == 0
    assert (out / vault.MARKER).is_file()
    con = relate.connect(str(out), read_only=True)
    try:
        assert con.execute("MATCH (n) RETURN count(n) AS c").single()["c"] == 0
        assert con.execute("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"] == 0
    finally:
        con.close()


def test_check_vault_vendor_catches_modified_missing_and_extra_files(tmp_path):
    checker = _load_vendor_checker()
    fake = tmp_path / "repo"
    shutil.copytree(ROOT / "src" / "decisis" / "_vault", fake / "src" / "decisis" / "_vault")
    (fake / "scripts").mkdir(parents=True)
    shutil.copy2(ROOT / "scripts" / "vault_vendor.json", fake / "scripts" / "vault_vendor.json")
    assert checker.main(["--root", str(fake)]) == 0

    target = fake / "src" / "decisis" / "_vault" / "name.py"
    original = target.read_bytes()
    target.write_bytes(original + b"\n")
    assert checker.main(["--root", str(fake)]) == 1
    target.write_bytes(original)

    extra = fake / "src" / "decisis" / "_vault" / "extra.py"
    extra.write_text("x = 1\n", encoding="utf-8")
    assert checker.main(["--root", str(fake)]) == 1
    extra.unlink()

    target.unlink()
    assert checker.main(["--root", str(fake)]) == 1
