from __future__ import annotations

import io
import json
import threading
import time

import pytest

from decisis import external


def packages(n: int) -> list[dict]:
    return [{"id": f"pkg:npm/p{i}@1.0.0", "kind": "Package", "title": f"p{i}",
             "props": {"ecosystem": "npm", "name": f"p{i}", "version": "1.0.0"}} for i in range(n)]


class SlowOSV:
    def __init__(self, delay: float, fail: str | None = None):
        self.delay, self.fail = delay, fail
        self.lock = threading.Lock()
        self.active = self.peak = 0
        self.gets: list[str] = []

    def __call__(self, req, timeout=None):
        if req.full_url == external.OSV_BATCH:
            queries = json.loads(req.data)["queries"]
            return io.BytesIO(json.dumps({"results": [{"vulns": [{"id": f"GHSA-{q['package']['name']}"}]} for q in queries]}).encode())
        vid = req.full_url.rsplit("/", 1)[1]
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.gets.append(vid)
        try:
            time.sleep(self.delay)
            if vid == self.fail:
                raise OSError("connection reset")
            return io.BytesIO(json.dumps({"id": vid, "summary": vid, "database_specific": {"severity": "HIGH"},
                                          "affected": [{"package": {"ecosystem": "npm", "name": vid[5:]},
                                                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}).encode())
        finally:
            with self.lock:
                self.active -= 1


def test_advisory_records_are_fetched_in_parallel_with_the_same_result():
    slow = SlowOSV(0.2)
    started = time.perf_counter()
    nodes, edges = external.fetch_advisories(packages(40), opener=slow, fetched_at="2026-11-29T00:00:00Z")
    spent = time.perf_counter() - started
    assert sorted(slow.gets) == sorted(f"GHSA-p{i}" for i in range(40)) and len(slow.gets) == 40
    assert 1 < slow.peak <= external.FETCH_WORKERS
    assert spent < 40 * 0.2 / 2
    assert [n["id"] for n in nodes] == sorted(f"adv:GHSA-p{i}" for i in range(40))
    assert len(edges) == 40 and all(n["props"]["severity"] == "HIGH" for n in nodes)


def test_a_failed_record_fetch_stops_the_run_with_the_network_error():
    with pytest.raises(external.NetworkFailed, match="GHSA-p7"):
        external.fetch_advisories(packages(20), opener=SlowOSV(0.01, fail="GHSA-p7"))


def test_records_already_in_the_cache_are_not_fetched_again():
    slow = SlowOSV(0.0)
    cache = {}
    external.fetch_advisories(packages(5), opener=slow, cache=cache)
    first = len(slow.gets)
    external.fetch_advisories(packages(5), opener=slow, cache=cache)
    assert first == 5 and len(slow.gets) == 5


def test_traffic_records_each_host_once_from_many_threads():
    traffic = external.Traffic()
    seen = traffic.wrap(lambda req, timeout=None: None)
    req = type("R", (), {"full_url": "https://api.osv.dev/v1/vulns/x"})()
    threads = [threading.Thread(target=seen, args=(req,)) for _ in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert traffic.hosts == ["api.osv.dev"]
