from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from test_audit import no_network
from decisis import cli, demo

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"
OLD = "decision:shop-docs-adr-0001-the-ui-does-not-import-the-database"
NEW = "decision:shop-docs-adr-0002-screens-may-read-the-database-read-models"


def demo_lines(capsys, *args) -> tuple[int, list[str]]:
    code = cli.main(["demo", *args])
    return code, capsys.readouterr().out.splitlines()


def test_the_default_demo_shows_an_adr_violation_with_file_and_line(capsys, no_network):
    start = time.monotonic()
    code, lines = demo_lines(capsys)
    assert time.monotonic() - start < 2
    assert code == 0
    hit = [line for line in lines if "VIOLATION" in line]
    assert hit == [f"   VIOLATION src/shop/ui/orders.py:1  {OLD}"]
    assert "   1 violation; check exits 1." in lines


def test_the_default_demo_then_retires_the_adr_and_the_same_change_passes(capsys, no_network):
    _, lines = demo_lines(capsys)
    after = lines[lines.index("4. The same change, checked again"):]
    assert f"   {OLD} is retired, superseded by {NEW}; it is no longer enforced." in after
    assert "   0 violations; check exits 0." in after
    assert not any("VIOLATION" in line for line in after)


def test_the_first_screen_of_the_default_demo_has_no_store_space_checkout_or_vinc(capsys, no_network, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _, lines = demo_lines(capsys)
    first = "\n".join(lines[:25]).lower()
    for word in ("decision store", "space", "checkout", "vinc"):
        assert word not in first
    assert list(tmp_path.iterdir()) == []


def test_demo_audit_keeps_the_dependency_audit_walkthrough(capsys, no_network, tmp_path):
    shm = tmp_path / "shm"
    shm.mkdir()
    printed: list[str] = []
    demo.run(tmp_path / "direct", FIX, sandbox_root=shm, emit=printed.append)
    code, lines = demo_lines(capsys, "--audit", "--out", str(tmp_path / "cli"))
    assert code == 0
    assert lines[0] == printed[0] and lines[0].startswith("decisis demo: a dependency audit on synthetic data")
    assert "1. Decision graph" in lines
    steps = lambda out: [s["title"] for s in json.loads((out / "transcript.json").read_text(encoding="utf-8"))["steps"]]
    assert steps(tmp_path / "cli") == steps(tmp_path / "direct")


def test_audit_only_flags_need_audit(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["demo", "--yes"])
    assert e.value.code == 2
    assert "--audit" in capsys.readouterr().err


def write_adr(root: Path) -> None:
    (root / "docs" / "adr").mkdir(parents=True)
    (root / "docs" / "adr" / "0001-one.md").write_text(demo.SHOP_FILES[demo.OLD_ADR], encoding="utf-8")


def test_init_without_out_writes_the_default_snapshot_and_prints_its_path(tmp_path, capsys):
    write_adr(tmp_path)
    assert cli.main(["init", "--repo-dir", str(tmp_path), "--repo", "Shop"]) == 0
    dest = tmp_path / ".decisis" / "snapshot.json"
    assert json.loads(capsys.readouterr().out)["out"] == str(dest)
    assert len(json.loads(dest.read_text(encoding="utf-8"))["nodes"]) == 1


def test_init_does_not_replace_the_default_snapshot_without_force(tmp_path, capsys):
    write_adr(tmp_path)
    dest = tmp_path / ".decisis" / "snapshot.json"
    dest.parent.mkdir()
    dest.write_text("keep", encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        cli.main(["init", "--repo-dir", str(tmp_path)])
    assert e.value.code != 0
    assert str(dest) in capsys.readouterr().err
    assert dest.read_text(encoding="utf-8") == "keep"
    assert cli.main(["init", "--repo-dir", str(tmp_path), "--force"]) == 0
    assert json.loads(dest.read_text(encoding="utf-8"))["nodes"]


def test_init_out_still_writes_and_replaces_the_named_file(tmp_path, capsys):
    write_adr(tmp_path)
    out = tmp_path / "snap.json"
    out.write_text("old", encoding="utf-8")
    assert cli.main(["init", "--repo-dir", str(tmp_path), "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["nodes"]
    assert not (tmp_path / ".decisis").exists()


@pytest.fixture
def snap(tmp_path) -> Path:
    write_adr(tmp_path)
    (tmp_path / "src" / "shop" / "ui").mkdir(parents=True)
    (tmp_path / "src" / "shop" / "ui" / "x.py").write_text("import os\n", encoding="utf-8")
    out = tmp_path / "s.json"
    assert cli.main(["init", "--repo-dir", str(tmp_path), "--repo", "Shop", "--out", str(out)]) == 0
    return out


def commands(snap: Path) -> dict[str, list[str]]:
    lock = str(FIX / "audit" / "demo-lockfile.json")
    return {
        "init": ["init", "--repo-dir", str(snap.parent), "--out", str(snap.parent / "again.json")],
        "impact": ["impact", str(snap), "src/shop/ui/x.py"],
        "check": ["check", str(snap), "--repo-dir", str(snap.parent), "--changed", "src/shop/ui/x.py"],
        "audit": ["audit", str(snap), lock, "--repo", "Shop", "--osv-cache", str(FIX / "audit" / "osv-cache.json")],
        "search": ["search", str(snap), "database"],
    }


@pytest.mark.parametrize("cmd", ["init", "impact", "check", "audit", "search"])
def test_the_format_is_json_when_stdout_is_not_a_terminal(cmd, snap, capsys, monkeypatch, no_network):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    capsys.readouterr()
    cli.main(commands(snap)[cmd])
    json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("cmd,first", [("init", "Wrote "), ("impact", None), ("check", "1 changed file(s)"),
                                       ("audit", None), ("search", None)])
def test_the_format_is_a_human_view_on_a_terminal(cmd, first, snap, capsys, monkeypatch, no_network):
    capsys.readouterr()
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    cli.main(commands(snap)[cmd])
    out = capsys.readouterr().out
    with pytest.raises(ValueError):
        json.loads(out)
    assert cli.TERMINAL_VIEW[cmd] in ("text", "mermaid")
    if first:
        assert out.startswith(first)
    if cmd == "audit":
        assert "mermaid" in out


@pytest.mark.parametrize("cmd", ["impact", "check", "search"])
def test_an_explicit_format_wins_on_a_terminal(cmd, snap, capsys, monkeypatch, no_network):
    capsys.readouterr()
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    cli.main([*commands(snap)[cmd], "--format", "json"])
    json.loads(capsys.readouterr().out)


def test_the_demo_runs_as_a_command(tmp_path):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(Path(cli.__file__).parents[1]), os.environ.get("PYTHONPATH", "")])}
    done = subprocess.run([sys.executable, "-m", "decisis.cli", "demo"], cwd=tmp_path, capture_output=True, text=True, timeout=60, env=env)
    assert done.returncode == 0 and "it is no longer enforced." in done.stdout
