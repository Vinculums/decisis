from __future__ import annotations

from pathlib import Path

from decisis import inventory

ROOT = Path(__file__).resolve().parents[1]

SUM = """example.com/a v1.2.0 h1:aaa=
example.com/a v1.2.0/go.mod h1:aam=
example.com/b v0.9.0 h1:b09=
example.com/b v0.9.0/go.mod h1:b0m=
example.com/b v1.0.0 h1:b10=
example.com/b v1.0.0/go.mod h1:b1m=
example.com/c v0.1.0/go.mod h1:ccm=
example.com/old v1.0.0/go.mod h1:oom=
example.com/old v1.0.0 h1:ooo=
example.com/new v2.0.0 h1:nnn=
example.com/new v2.0.0/go.mod h1:nnm=
"""


def mod(go: str | None) -> str:
    head = f"module example.com/m\n\n{'go ' + go + chr(10) if go else ''}\n"
    return head + "require (\n\texample.com/a v1.2.0\n\texample.com/old v1.0.0\n)\n\nreplace example.com/old => example.com/new v2.0.0\n"


def packages(go: str | None) -> tuple[dict[str, str], list[str], list[str]]:
    nodes, edges = inventory.read(mod(go), "go.mod", "Demo", {"go.sum": SUM})
    pkgs = {n["props"]["name"]: n["props"]["version"] for n in nodes if n["kind"] == "Package"}
    repo = next(n for n in nodes if n["id"] == "repo:Demo")
    return pkgs, [e["evidence"] for e in edges], repo["props"].get("inventory_notes") or []


def test_a_go_mod_before_go_1_17_adds_the_modules_go_sum_holds_the_source_of():
    pkgs, evidence, notes = packages("1.16")
    assert pkgs == {"example.com/a": "1.2.0", "example.com/new": "2.0.0", "example.com/b": "1.0.0"}
    assert any("example.com/b v1.0.0" in e and "go.sum" in e for e in evidence)
    assert any("go 1.16" in n and "go.sum" in n for n in notes)


def test_a_go_mod_without_a_go_directive_is_read_the_same_way():
    pkgs, _, notes = packages(None)
    assert "example.com/b" in pkgs and notes


def test_a_go_mod_from_go_1_17_on_lists_every_module_and_go_sum_adds_none():
    for go in ("1.17", "1.22", "1.21.5"):
        pkgs, _, notes = packages(go)
        assert pkgs == {"example.com/a": "1.2.0", "example.com/new": "2.0.0"} and not any("go.sum" in n for n in notes)


def test_the_cli_go_mod_before_1_17_reads_every_module_with_a_source_hash():
    d = ROOT / "bench" / "eco" / "cli-cli"
    nodes, _ = inventory.read((d / "go.mod").read_text(encoding="utf-8"), "go.mod", "cli", {"go.sum": (d / "go.sum").read_text(encoding="utf-8")})
    names = {n["props"]["name"]: n["props"]["version"] for n in nodes if n["kind"] == "Package"}
    assert len(names) == 68 and names["github.com/microcosm-cc/bluemonday"] == "1.0.6"


def test_an_unreadable_go_sum_version_does_not_stop_the_read():
    text = SUM + "example.com/odd vX.weird h1:odd=\nexample.com/odd v1.0.0 h1:od1=\n"
    nodes, _ = inventory.read(mod("1.16"), "go.mod", "Demo", {"go.sum": text})
    assert {n["props"]["version"] for n in nodes if n["kind"] == "Package" and n["props"]["name"] == "example.com/odd"} == {"1.0.0"}
