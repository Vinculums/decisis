from __future__ import annotations

import json
import subprocess
import sys

import pytest

from decisis import cli
from decisis import sandbox as sb
from decisis.sandbox import Limits, MemoryLimit, sandbox

CHAINS = ("MATCH p = (newer:Decision)-[:SUPERSEDES]->+(old:Decision) "
          "RETURN newer.id AS newer, old.id AS old, length(p) AS hops, [n IN nodes(p) | n.id] AS chain")
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the memory cap is set with setrlimit on Linux")


def chain(n: int) -> sb.Subgraph:
    nodes = [{"id": f"decision:d{i}", "kind": "decision", "title": f"D{i}", "props": {}} for i in range(n)]
    edges = [{"source": f"decision:d{i + 1}", "target": f"decision:d{i}", "type": "SUPERSEDES"} for i in range(n - 1)]
    return sb.Subgraph(nodes, edges)


def test_the_memory_cap_defaults_and_can_be_raised_up_to_a_ceiling():
    assert Limits.resolve(env={}).max_memory == sb.MAX_MEMORY == 4
    assert Limits.resolve(env={"DECISIS_MAX_MEMORY": "8"}).max_memory == 8
    assert Limits.resolve(max_memory=2, env={"DECISIS_MAX_MEMORY": "8"}).max_memory == 2
    for value in ("0", str(sb.CEILING_MEMORY + 1), "lots"):
        with pytest.raises(ValueError, match="DECISIS_MAX_MEMORY"):
            Limits.resolve(env={"DECISIS_MAX_MEMORY": value})


@linux_only
def test_the_worker_runs_under_the_memory_cap_without_core_files():
    probe = ("import resource, sys; from decisis.sandbox import _cap; _cap(3); "
             "print(resource.getrlimit(resource.RLIMIT_AS)[0], resource.getrlimit(resource.RLIMIT_CORE)[0])")
    out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True).stdout.split()
    assert out == [str(3 * 2**30), "0"]


@linux_only
def test_a_query_over_the_memory_cap_stops_the_worker_and_not_the_machine(tmp_path):
    with sandbox(tmp_path, Limits(max_memory=1)) as box:
        box.load(chain(250))
        with pytest.raises(MemoryLimit, match="memory limit of 1 GiB"):
            box.query(CHAINS)
        assert box.query("MATCH (n) RETURN count(n) AS c") == [{"c": 250}]
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("decisis-")]


@linux_only
def test_the_cli_reports_the_memory_cap_and_exits_1(tmp_path, capsys):
    snap = tmp_path / "chain.json"
    g = chain(250)
    snap.write_text(json.dumps({"meta": {}, "nodes": g.nodes, "edges": g.edges}), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cli.main(["query", str(snap), CHAINS, "--max-memory", "1"])
    err = capsys.readouterr().err
    assert exc.value.code == 1 and "--max-memory" in err and "Traceback" not in err


def test_an_ordinary_query_runs_under_the_default_cap(tmp_path):
    with sandbox(tmp_path) as box:
        box.load(chain(20))
        assert len(box.query(CHAINS)) == 190
