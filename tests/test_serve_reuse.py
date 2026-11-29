from __future__ import annotations

import json
import threading
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("mcp")
pytest.importorskip("jsonschema")

from decisis import sandbox as sb
from decisis import serve

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"
AUDIT = FIX / "audit"
CHECK = FIX / "check"

CALLS = [
    ("paths", {"source": "concept:demo-app", "target": "decision:no-high-advisories-in-shipped-dependencies"}),
    ("query", {"cypher": "MATCH (d:Decision) RETURN d.id AS id ORDER BY id"}),
    ("search", {"query": "advisories"}),
    ("impact", {"code_paths": ["package.json"], "repo": "Demo"}),
    ("audit", {"lockfile": "demo-lockfile.json", "repo": "Demo"}),
]


@pytest.fixture
def loads(monkeypatch):
    seen: list[int] = []
    real = sb.Sandbox.load

    def counting(self, graph, *a, **k):
        seen.append(len(graph.nodes))
        return real(self, graph, *a, **k)
    monkeypatch.setattr(sb.Sandbox, "load", counting)
    return seen


def plain(snapshot=AUDIT / "vinc.json", root=AUDIT, cache=AUDIT / "osv-cache.json"):
    return serve.load_tools(snapshot, root, cache, False)


def reusing(tmp_path, **kw):
    t = plain(**kw)
    scratch = tmp_path / "scratch"
    scratch.mkdir(exist_ok=True)
    return replace(t, scratch=scratch, boxes=sb.Boxes(scratch))


def held_dirs(scratch: Path) -> list[Path]:
    return [p for p in scratch.iterdir() if p.name.startswith(sb.TASK_PREFIX)]


@pytest.mark.parametrize("name,args", CALLS)
def test_a_second_call_reuses_the_loaded_graph_and_answers_the_same(tmp_path, loads, name, args):
    expected = plain().call(name, {**args, "detail": "full"})
    loads.clear()
    t = reusing(tmp_path)
    first = t.call(name, {**args, "detail": "full"})
    second = t.call(name, {**args, "detail": "full"})
    assert first == expected and second == expected
    assert len(loads) == 1
    assert len(held_dirs(t.scratch)) == 1


def test_check_reuses_the_impact_graph(tmp_path, loads):
    t = reusing(tmp_path, snapshot=CHECK / "vinc.json", root=CHECK / "repo", cache=None)
    args = {"changed": ["src/payments/charge.py"], "reviewers": ["@alice"], "detail": "full"}
    expected = plain(snapshot=CHECK / "vinc.json", root=CHECK / "repo", cache=None).call("check", args)
    loads.clear()
    assert t.call("check", args) == expected
    assert t.call("impact", {"code_paths": ["src/payments/charge.py"], "detail": "full"})["loaded"] == expected["loaded"]
    assert len(loads) == 1


def test_each_repository_and_lockfile_gets_its_own_graph(tmp_path, loads):
    t = reusing(tmp_path)
    t.call("impact", {"code_paths": ["package.json"], "repo": "Demo"})
    t.call("impact", {"code_paths": ["package.json"], "repo": "Other"})
    t.call("impact", {"code_paths": ["package.json"], "repo": "Demo"})
    assert len(loads) == 2


def test_audit_with_live_advisories_is_not_reused(tmp_path, loads, monkeypatch):
    cache = json.loads((AUDIT / "osv-cache.json").read_text(encoding="utf-8"))
    fetched: list[int] = []

    def live(self):
        def fetch(packages):
            fetched.append(len(packages))
            return serve.external.fetch_advisories(packages, opener=serve.external.cache_opener(cache))
        return fetch
    monkeypatch.setattr(serve.Tools, "advisories", live)
    t = replace(reusing(tmp_path), osv_cache=None, allow_network=True)
    args = {"lockfile": "demo-lockfile.json", "repo": "Demo"}
    assert t.call("audit", args) == t.call("audit", args)
    assert len(loads) == 2 and len(fetched) == 2


def test_the_store_keeps_at_most_its_size_and_drops_the_oldest(tmp_path):
    store = sb.Boxes(tmp_path, size=2)
    graph = sb.Subgraph([{"id": "concept:a", "kind": "concept", "title": "A", "props": {}}], [])
    for key in ("a", "b", "c"):
        with store.use(key, lambda: graph):
            pass
    assert sorted(store.keys()) == ["b", "c"] and len(held_dirs(tmp_path)) == 2
    store.close()
    assert held_dirs(tmp_path) == []


def test_a_graph_in_use_is_removed_only_when_its_call_ends(tmp_path):
    store = sb.Boxes(tmp_path, size=1)
    graph = sb.Subgraph([{"id": "concept:a", "kind": "concept", "title": "A", "props": {}}], [])
    with store.use("a", lambda: graph) as (box, counts, _):
        with store.use("b", lambda: graph):
            pass
        assert box.dir.exists() and box.query("MATCH (n) RETURN count(n) AS c") == [{"c": 1}]
        store.close()
        assert box.dir.exists()
    assert not box.dir.exists() and held_dirs(tmp_path) == []


def test_concurrent_calls_load_one_graph(tmp_path, loads):
    t = reusing(tmp_path)
    errors: list[BaseException] = []

    def ask():
        try:
            t.call("impact", {"code_paths": ["package.json"], "repo": "Demo"})
        except BaseException as e:
            errors.append(e)
    threads = [threading.Thread(target=ask) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert errors == [] and len(loads) == 1


def test_a_reloaded_snapshot_drops_the_old_graphs(tmp_path, loads):
    path = tmp_path / "snapshot.json"
    path.write_bytes((AUDIT / "vinc.json").read_bytes())
    live = serve.Live(reusing(tmp_path, snapshot=path))
    tools, _, _ = live.current()
    tools.call("query", {"cypher": "MATCH (n) RETURN count(n) AS c"})
    assert len(held_dirs(tools.scratch)) == 1
    data = json.loads(path.read_text(encoding="utf-8"))
    data["nodes"].append({"id": "concept:extra", "kind": "concept", "title": "Extra", "props": {}})
    path.write_text(json.dumps(data), encoding="utf-8")
    import os
    st = path.stat()
    os.utime(path, ns=(st.st_mtime_ns + 2_000_000_000,) * 2)
    fresh, reloaded, _ = live.current()
    assert reloaded and fresh.boxes is not tools.boxes
    assert held_dirs(tools.scratch) == []
    rows = fresh.call("query", {"cypher": "MATCH (n) RETURN count(n) AS c", "detail": "full"})["rows"]
    assert rows == [{"c": len(data["nodes"])}] and len(loads) == 2
