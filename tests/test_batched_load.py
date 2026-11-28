from __future__ import annotations

import pytest

from decisis import sandbox as sb
from decisis import vault
from decisis.sandbox import Limits, sandbox

WAL_RECORD = 64 * 2**20


def wide(n: int, size: int) -> sb.Subgraph:
    text = "x" * size
    nodes = [{"id": f"concept:c{i}", "kind": "concept", "title": f"C{i}", "props": {"note": text}} for i in range(n)]
    edges = [{"source": f"concept:c{i}", "target": f"concept:c{i + 1}", "type": "NEXT", "evidence": text[:200]} for i in range(n - 1)]
    return sb.Subgraph(nodes, edges)


def test_rows_are_cut_into_batches_under_the_byte_cap():
    rows = [{"id": i, "pad": "y" * 100} for i in range(50)]
    batches = list(sb._batches(rows, 1000))
    assert [r for b in batches for r in b] == rows
    assert len(batches) > 1 and all(b for b in batches)
    assert list(sb._batches([{"big": "z" * 5000}], 1000)) == [[{"big": "z" * 5000}]]
    assert sb.BATCH_BYTES * 2 <= WAL_RECORD


def test_a_graph_larger_than_one_wal_record_loads(tmp_path):
    graph = wide(20_000, 4_000)
    with sandbox(tmp_path, Limits(max_nodes=1_000_000, max_edges=5_000_000)) as box:
        assert box.load(graph) == {"nodes": 20_000, "edges": 19_999}
        assert box.query("MATCH (n:Concept {id: 'concept:c19999'})<-[:NEXT]-(m) RETURN m.id AS id") == [{"id": "concept:c19998"}]


def test_small_batches_load_the_same_graph(tmp_path, monkeypatch):
    graph = wide(300, 50)
    monkeypatch.setattr(sb, "BATCH_BYTES", 2_000)
    with sandbox(tmp_path) as box:
        assert box.load(graph) == {"nodes": 300, "edges": 299}
        assert box.query("MATCH ()-[r:NEXT]->() RETURN count(r) AS c") == [{"c": 299}]


def test_a_vault_larger_than_one_wal_record_exports(tmp_path):
    out = tmp_path / "v"
    result = vault.export(wide(1_000, 80_000), out)
    assert result["nodes"] == 1_000 and result["edges"] == 999
