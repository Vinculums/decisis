from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path

import pytest

from decisis import cli, external

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "fixtures" / "audit"


def packages(n: int) -> list[dict]:
    return [{"id": f"pkg:npm/p{i}@1.0.0", "kind": "Package", "title": f"p{i}",
             "props": {"ecosystem": "npm", "name": f"p{i}", "version": "1.0.0"}} for i in range(n)]


def record(vid: str) -> dict:
    return {"id": vid, "summary": vid, "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": vid[5:]}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}


class Flaky:
    def __init__(self, failures: dict[str, list[int]]):
        self.failures = {k: list(v) for k, v in failures.items()}
        self.calls: dict[str, int] = {}

    def __call__(self, req, timeout=None):
        key = "batch" if req.full_url == external.OSV_BATCH else req.full_url.rsplit("/", 1)[1]
        self.calls[key] = self.calls.get(key, 0) + 1
        codes = self.failures.get(key) or []
        if codes:
            code = codes.pop(0)
            raise urllib.error.HTTPError(req.full_url, code, "busy", {"Retry-After": "0"}, io.BytesIO(b""))
        if key == "batch":
            queries = json.loads(req.data)["queries"]
            return io.BytesIO(json.dumps({"results": [{"vulns": [{"id": f"GHSA-{q['package']['name']}"}]} for q in queries]}).encode())
        return io.BytesIO(json.dumps(record(key)).encode())


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    waited: list[float] = []
    monkeypatch.setattr(external, "_sleep", waited.append)
    return waited


def test_busy_and_server_errors_are_retried(no_wait):
    flaky = Flaky({"batch": [429], "GHSA-p1": [503, 502]})
    nodes, _ = external.fetch_advisories(packages(3), opener=flaky)
    assert [n["id"] for n in nodes] == ["adv:GHSA-p0", "adv:GHSA-p1", "adv:GHSA-p2"]
    assert flaky.calls["batch"] == 2 and flaky.calls["GHSA-p1"] == 3 and len(no_wait) == 3


def test_retries_stop_after_the_limit_with_the_network_error():
    flaky = Flaky({"GHSA-p0": [503] * (external.RETRIES + 1)})
    with pytest.raises(external.NetworkFailed, match="503"):
        external.fetch_advisories(packages(1), opener=flaky)
    assert flaky.calls["GHSA-p0"] == external.RETRIES + 1


def test_a_client_error_is_not_retried():
    flaky = Flaky({"GHSA-p0": [404]})
    with pytest.raises(external.NetworkFailed, match="404"):
        external.fetch_advisories(packages(1), opener=flaky)
    assert flaky.calls["GHSA-p0"] == 1


def test_retry_after_is_followed_up_to_a_cap(no_wait):
    class Late(Flaky):
        def __call__(self, req, timeout=None):
            if self.calls.get("GHSA-p0", 0) == 0 and req.full_url != external.OSV_BATCH:
                self.calls["GHSA-p0"] = 1
                raise urllib.error.HTTPError(req.full_url, 429, "slow down", {"Retry-After": "600"}, io.BytesIO(b""))
            return super().__call__(req, timeout)
    external.fetch_advisories(packages(1), opener=Late({}))
    assert no_wait == [external.MAX_WAIT]


def test_a_live_run_can_be_saved_and_replayed_offline():
    saved: dict = {}
    nodes, edges = external.fetch_advisories(packages(4), opener=Flaky({}), fetched_at="2026-11-29T00:00:00Z", saved=saved)
    cache = external.read_osv_cache(json.dumps(saved))
    again = external.cached_advisories(cache)(packages(4))
    assert again == (nodes, edges)
    assert sorted(cache["queries"]) == [f"pkg:npm/p{i}@1.0.0" for i in range(4)]


def test_audit_saves_the_live_advisories_it_fetched(tmp_path, capsys, monkeypatch):
    cache = json.loads((AUDIT / "osv-cache.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(external.urllib.request, "urlopen", external.cache_opener(cache))
    saved = tmp_path / "osv.json"
    args = ["audit", str(AUDIT / "vinc.json"), str(AUDIT / "demo-lockfile.json"), "--repo", "Demo", "--today", "2026-11-25"]
    assert cli.main([*args, "--save-osv-cache", str(saved)]) == 0
    live = json.loads(capsys.readouterr().out)
    assert cli.main([*args, "--osv-cache", str(saved)]) == 0
    replayed = json.loads(capsys.readouterr().out)
    strip = lambda r: [{k: v for k, v in f.items() if k != "fetched_at"} for f in r["findings"]]
    assert strip(replayed) == strip(live) and live["findings"]
    with pytest.raises(SystemExit) as exc:
        cli.main([*args, "--save-osv-cache", str(saved)])
    assert exc.value.code == 2 and "already exists" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        cli.main([*args, "--osv-cache", str(saved), "--save-osv-cache", str(tmp_path / "other.json")])
    assert exc.value.code == 2 and "--osv-cache" in capsys.readouterr().err


def test_a_refused_connection_is_not_retried(no_wait):
    def refused(req, timeout=None):
        raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
    with pytest.raises(external.NetworkFailed, match="refused"):
        external.fetch_advisories(packages(1), opener=refused)
    assert no_wait == []


def test_a_reset_connection_is_retried(no_wait):
    state = {"n": 0}
    inner = Flaky({})

    def reset_once(req, timeout=None):
        state["n"] += 1
        if state["n"] == 1:
            raise urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer"))
        return inner(req, timeout)
    nodes, _ = external.fetch_advisories(packages(1), opener=reset_once)
    assert [n["id"] for n in nodes] == ["adv:GHSA-p0"] and no_wait == [external.BACKOFF[0]]


def test_saving_never_follows_a_planted_temporary_symlink(tmp_path, capsys, monkeypatch):
    cache = json.loads((AUDIT / "osv-cache.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(external.urllib.request, "urlopen", external.cache_opener(cache))
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    (tmp_path / ".saved.json.part").symlink_to(victim)
    saved = tmp_path / "saved.json"
    args = ["audit", str(AUDIT / "vinc.json"), str(AUDIT / "demo-lockfile.json"), "--repo", "Demo", "--today", "2026-11-25"]
    assert cli.main([*args, "--save-osv-cache", str(saved)]) == 0
    capsys.readouterr()
    assert victim.read_text(encoding="utf-8") == "keep"
    assert saved.is_file() and not saved.is_symlink() and json.loads(saved.read_text(encoding="utf-8"))["vulns"]
    assert sorted(p.name for p in tmp_path.iterdir()) == [".saved.json.part", "saved.json", "victim.txt"]


def test_a_saved_file_that_appears_during_the_run_is_not_replaced(tmp_path):
    dest = tmp_path / "saved.json"
    dest.write_text("theirs", encoding="utf-8")
    with pytest.raises(ValueError, match="already exists"):
        cli.write_new(dest, "mine", force=False, flag="--save-osv-cache")
    assert dest.read_text(encoding="utf-8") == "theirs" and sorted(p.name for p in tmp_path.iterdir()) == ["saved.json"]
    cli.write_new(dest, "mine", force=True, flag="--save-osv-cache")
    assert dest.read_text(encoding="utf-8") == "mine" and sorted(p.name for p in tmp_path.iterdir()) == ["saved.json"]
