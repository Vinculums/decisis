from __future__ import annotations

import functools
import io
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

from . import cvss
from .inventory.npm import parse_npm_lock
from .inventory.shape import digest, now, package_id

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
OSV_NAMES = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
BATCH = 500
NAME_ONLY = ("GitHub Actions",)
MAX_EXPORT = 64 * 1024 * 1024
MAX_RECORD = 4 * 1024 * 1024
MAX_RECORDS = 100_000
FETCH_WORKERS = 32
RETRIES = 3
BACKOFF = (0.5, 1.0, 2.0)
MAX_WAIT = 10.0
_sleep = time.sleep


class NetworkRefused(RuntimeError):
    pass


class NetworkFailed(RuntimeError):
    pass


class Traffic:
    def __init__(self) -> None:
        self.hosts: list[str] = []
        self._lock = threading.Lock()

    def saw(self, host: str) -> None:
        with self._lock:
            if host and host not in self.hosts:
                self.hosts.append(host)

    def wrap(self, opener):
        def recording(req, timeout=None):
            self.saw(urllib.parse.urlsplit(req.full_url).hostname or "")
            return opener(req, timeout=timeout)
        return recording


def _wait(e: OSError, attempt: int) -> float | None:
    pause = BACKOFF[min(attempt, len(BACKOFF) - 1)]
    if isinstance(e, urllib.error.HTTPError):
        if e.code != 429 and not 500 <= e.code < 600:
            return None
        given = (e.headers or {}).get("Retry-After")
        try:
            return min(max(float(given), 0.0), MAX_WAIT) if given is not None else pause
        except ValueError:
            return pause
    cause = e.reason if isinstance(e, urllib.error.URLError) else e
    return pause if isinstance(cause, (TimeoutError, ConnectionResetError, ConnectionAbortedError)) else None


def _reason(e: OSError) -> str:
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code} {e.reason}"
    return str(getattr(e, "reason", None) or e)


def _open(req: urllib.request.Request, opener) -> dict:
    for attempt in range(RETRIES + 1):
        try:
            with opener(req, timeout=60) as resp:
                return json.loads(resp.read())
        except OSError as e:
            wait = _wait(e, attempt)
            if wait is None or attempt == RETRIES:
                tried = f" after {attempt + 1} tries" if attempt else ""
                raise NetworkFailed(f"could not reach OSV at {req.full_url} ({_reason(e)}){tried}; to run without the network, "
                                    "pass --osv-cache FILE (fixtures/audit/osv-cache.json covers the demo lockfile)") from None
            _sleep(wait)
    raise NetworkFailed(f"could not reach OSV at {req.full_url}")


def _post(url: str, payload: dict, opener) -> dict:
    return _open(urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}), opener)


def _get(url: str, opener) -> dict:
    return _open(urllib.request.Request(url), opener)


def _download(url: str, opener, cap: int) -> bytes:
    try:
        with opener(urllib.request.Request(url), timeout=60) as resp:
            data = resp.read(cap + 1)
    except OSError as e:
        raise NetworkFailed(f"could not reach OSV at {url} ({getattr(e, 'reason', None) or e}); to run without the network, "
                            "pass --osv-cache FILE") from None
    if len(data) > cap:
        raise NetworkFailed(f"{url} is larger than {cap} bytes; refused")
    return data


def stored_names(data: bytes, ecosystem: str, source: str) -> list[str]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        members = archive.infolist()
    except zipfile.BadZipFile:
        raise NetworkFailed(f"{source} is not a zip archive") from None
    if len(members) > MAX_RECORDS:
        raise NetworkFailed(f"{source} holds more than {MAX_RECORDS} records; refused")
    names = set()
    for member in members:
        try:
            with archive.open(member) as f:
                body = f.read(MAX_RECORD + 1)
        except (zipfile.BadZipFile, NotImplementedError, EOFError) as e:
            raise NetworkFailed(f"{member.filename} in {source} cannot be read ({e})") from None
        if len(body) > MAX_RECORD:
            raise NetworkFailed(f"{member.filename} in {source} is larger than {MAX_RECORD} bytes; refused")
        try:
            record = json.loads(body)
        except ValueError:
            raise NetworkFailed(f"{member.filename} in {source} is not JSON") from None
        for a in (record.get("affected") or []) if isinstance(record, dict) else []:
            package = (a.get("package") or {}) if isinstance(a, dict) else {}
            if package.get("ecosystem") == ecosystem and isinstance(package.get("name"), str):
                names.add(package["name"])
    return sorted(names)


def name_index(ecosystem: str, names: dict | None, opener) -> tuple[dict[str, list[str]], str]:
    if names is not None:
        entry = names.get(ecosystem)
        if entry is None:
            raise NetworkRefused(f"the OSV cache has no {ecosystem} package names, and a cached run does not use the network")
        stored, fetched = entry["names"], entry["fetched_at"]
    else:
        url = OSV_NAMES.format(ecosystem=urllib.parse.quote(ecosystem))
        stored, fetched = stored_names(_download(url, opener, MAX_EXPORT), ecosystem, url), now()
    index: dict[str, list[str]] = {}
    for name in stored:
        index.setdefault(name.lower(), []).append(name)
    return index, fetched


def _names_entry(entry) -> bool:
    return isinstance(entry, dict) and isinstance(entry.get("fetched_at"), str) and isinstance(entry.get("names"), list) \
        and all(isinstance(n, str) for n in entry["names"])


def _check_vuln(vid: str, v, where: str) -> dict:
    if not isinstance(v, dict):
        raise ValueError(f"{where} record {vid} must be an object")
    db = v.get("database_specific")
    if db is not None and not isinstance(db, dict):
        raise ValueError(f"{where} record {vid} database_specific must be an object")
    aliases = v.get("aliases")
    if aliases is not None and (not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases)):
        raise ValueError(f"{where} record {vid} aliases must be a list of strings")
    sev = v.get("severity")
    if sev is not None and (not isinstance(sev, list) or not all(isinstance(s, dict) for s in sev)):
        raise ValueError(f"{where} record {vid} severity must be a list of objects")
    affected = v.get("affected")
    if affected is not None:
        if not isinstance(affected, list) or not all(isinstance(a, dict) for a in affected):
            raise ValueError(f"{where} record {vid} affected must be a list of objects")
        for a in affected:
            pkg = a.get("package")
            if pkg is not None and not isinstance(pkg, dict):
                raise ValueError(f"{where} record {vid} affected package must be an object")
            ranges = a.get("ranges")
            if ranges is not None:
                if not isinstance(ranges, list) or not all(isinstance(r, dict) for r in ranges):
                    raise ValueError(f"{where} record {vid} affected ranges must be a list of objects")
                for r in ranges:
                    events = r.get("events")
                    if events is not None and (not isinstance(events, list) or not all(isinstance(ev, dict) for ev in events)):
                        raise ValueError(f"{where} record {vid} range events must be a list of objects")
    return v


def read_osv_cache(text: str) -> dict:
    cache = json.loads(text)
    if not isinstance(cache, dict) or not isinstance(cache.get("queries"), dict) or not isinstance(cache.get("vulns"), dict) \
            or not isinstance(cache.get("fetched_at"), str):
        raise ValueError("an OSV cache needs fetched_at, queries (package id to advisory ids) and vulns (advisory id to record)")
    for pid, vids in cache["queries"].items():
        if not isinstance(pid, str) or not isinstance(vids, list) or not all(isinstance(v, str) for v in vids):
            raise ValueError(f"an OSV cache's queries[{pid!r}] must be a list of advisory ids")
    for vid, record in cache["vulns"].items():
        if not isinstance(vid, str):
            raise ValueError("an OSV cache's vulns keys must be advisory ids")
        _check_vuln(vid, record, "OSV cache")
    names = cache.get("names", {})
    if not isinstance(names, dict) or not all(_names_entry(e) for e in names.values()):
        raise ValueError("an OSV cache's names map each ecosystem to {fetched_at, names}, the package names OSV stores")
    return cache


def cache_opener(cache: dict):
    vuln_prefix = OSV_VULN.format(id="")

    def opener(req, timeout=None):
        url = req.full_url
        if url == OSV_BATCH and req.data:
            results = []
            for q in json.loads(req.data)["queries"]:
                pid = query_id(q)
                if pid not in cache["queries"]:
                    raise NetworkRefused(f"{pid} is not in the OSV cache, and a cached run does not use the network")
                results.append({"vulns": [{"id": v} for v in cache["queries"][pid]]})
            return io.BytesIO(json.dumps({"results": results}).encode())
        vid = url[len(vuln_prefix):] if url.startswith(vuln_prefix) else None
        if vid in cache["vulns"]:
            return io.BytesIO(json.dumps(cache["vulns"][vid]).encode())
        raise NetworkRefused(f"{url} is not in the OSV cache, and a cached run does not use the network")

    return opener


def pinned_at(advisories) -> str | None:
    keywords = getattr(advisories, "keywords", None) or {}
    return keywords.get("fetched_at") if keywords.get("opener") is not None else None


def live_advisories(traffic: Traffic, saved: dict | None = None):
    return functools.partial(fetch_advisories, opener=traffic.wrap(urllib.request.urlopen), saved=saved)


def cached_advisories(cache: dict):
    return functools.partial(fetch_advisories, opener=cache_opener(cache), cache=dict(cache["vulns"]), fetched_at=cache["fetched_at"],
                             names=cache.get("names", {}))


def query_id(q: dict) -> str:
    pid = package_id(q["package"]["ecosystem"], q["package"]["name"], q.get("version", ""))
    return pid if "version" in q else pid.removesuffix("@")


def osv_queries(props: dict, index: dict[str, list[str]] | None = None) -> list[dict]:
    if props["ecosystem"] not in NAME_ONLY:
        return [{"package": {"ecosystem": props["ecosystem"], "name": props["name"]}, "version": props["version"]}]
    return [{"package": {"ecosystem": props["ecosystem"], "name": name}} for name in (index or {}).get(props["name"].lower(), [])]


def index_note(props: dict, index: dict[str, list[str]], fetched: str) -> str:
    stored = index.get(props["name"].lower(), [])
    head = f"checked against OSV's {props['ecosystem']} package names of {fetched}: "
    return head + (f"asked OSV for {', '.join(stored)}" if stored else "not listed, so OSV holds no advisory for it")


def queryable(node: dict) -> bool:
    props = node.get("props") or {}
    return node.get("kind") == "Package" and bool(props.get("ecosystem")) and bool(props.get("version")) and not props.get("unresolved")


def fetch_advisories(packages: list[dict], opener=urllib.request.urlopen, cache: dict | None = None,
                     fetched_at: str | None = None, names: dict | None = None, saved: dict | None = None) -> tuple[list[dict], list[dict]]:
    cache = cache if cache is not None else {}
    pkgs = [p for p in packages if queryable(p)]
    indexes = {eco: name_index(eco, names, opener) for eco in sorted({p["props"]["ecosystem"] for p in pkgs} & set(NAME_ONLY))}
    for p in pkgs:
        if p["props"]["ecosystem"] in indexes:
            p["props"]["osv_index"] = index_note(p["props"], *indexes[p["props"]["ecosystem"]])
    hits: dict[str, list[str]] = {p["id"]: [] for p in pkgs}
    answered: dict[str, list[str]] = {}
    asks = [(p["id"], q) for p in pkgs for q in osv_queries(p["props"], indexes.get(p["props"]["ecosystem"], (None,))[0])]
    for i in range(0, len(asks), BATCH):
        chunk = asks[i:i + BATCH]
        reply = _post(OSV_BATCH, {"queries": [q for _, q in chunk]}, opener)
        results = reply.get("results", []) if isinstance(reply, dict) else []
        if not isinstance(results, list):
            raise NetworkFailed("OSV querybatch returned a non-list results field")
        for (pid, q), r in zip(chunk, results):
            answered.setdefault(query_id(q), [])
            if not isinstance(r, dict):
                continue
            vulns = r.get("vulns") or []
            if not isinstance(vulns, list):
                continue
            answered[query_id(q)] += [v["id"] for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str)
                                      and v["id"] not in answered[query_id(q)]]
            hits[pid] += [v["id"] for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"] not in hits[pid]]
    fetched = fetched_at or now()
    nodes = []
    vids = sorted({v for vs in hits.values() for v in vs})
    missing = [vid for vid in vids if vid not in cache]
    if missing:
        with ThreadPoolExecutor(max_workers=min(FETCH_WORKERS, len(missing))) as pool:
            for vid, record in zip(missing, pool.map(lambda vid: _get(OSV_VULN.format(id=vid), opener), missing)):
                cache[vid] = record
    for vid in vids:
        _check_vuln(vid, cache[vid], "OSV")
    if saved is not None:
        saved.update({"fetched_at": fetched, "queries": answered, "vulns": {vid: cache[vid] for vid in vids},
                       "names": {eco: {"fetched_at": stamp, "names": sorted({n for ns in index.values() for n in ns})}
                                 for eco, (index, stamp) in indexes.items()}})
    for vid in vids:
        v = cache[vid]
        sev, source = severity_of(vid, v, cache)
        nodes.append({"id": f"adv:{vid}", "kind": "Advisory", "title": v.get("summary") or vid,
                      "props": {"osv_id": vid, "severity": sev, **({"severity_source": source} if source else {}), "aliases": v.get("aliases") or [], "published": v.get("published") or "",
                                "affected_json": json.dumps(v.get("affected") or [], sort_keys=True),
                                "source_system": "osv", "source_ref": vid, "source_url": f"https://osv.dev/vulnerability/{vid}",
                                "fetched_at": fetched, "content_hash": digest(v)}})
    asked = {p["id"]: "name as OSV stores it; decisis compares the version" if p["props"]["ecosystem"] in NAME_ONLY else "name and version" for p in pkgs}
    edges = [{"source": pid, "target": f"adv:{vid}", "type": "AFFECTED_BY", "evidence": f"OSV returned {vid} for this {asked[pid]}"}
             for pid, vids in sorted(hits.items()) for vid in vids]
    return nodes, edges


def _own_severity(v: dict) -> str:
    if not isinstance(v, dict):
        return ""
    db = v.get("database_specific")
    return str(db.get("severity") or "").upper() if isinstance(db, dict) else ""


def ghsa_aliases(vid: str, v: dict, records: dict) -> list[str]:
    aliases = v.get("aliases") if isinstance(v, dict) else None
    named = {a for a in (aliases or []) if isinstance(a, str) and a.startswith("GHSA-")}
    back = {k for k, r in records.items() if isinstance(k, str) and k.startswith("GHSA-") and isinstance(r, dict)
            and isinstance(r.get("aliases"), list) and vid in r["aliases"]}
    return sorted(named | back)


def severity_of(vid: str, v: dict, records: dict) -> tuple[str, str]:
    if _own_severity(v):
        return _own_severity(v), ""
    alias = next((a for a in ghsa_aliases(vid, v, records) if _own_severity(records.get(a) or {})), None)
    if alias:
        return _own_severity(records[alias]), f"GHSA alias {alias} in the same OSV data"
    vectors = {s.get("type"): s.get("score") for s in v.get("severity") or [] if isinstance(s, dict)}
    score = cvss.base_score(vectors.get("CVSS_V3") or "")
    if score is not None:
        return cvss.band(score), f"CVSS v3 base score {score} of {vectors['CVSS_V3']}"
    unscored = f"; {', '.join(sorted(vectors))} is not scored" if vectors else ""
    return "UNKNOWN", f"no severity in the record, no GHSA alias with one in the OSV data and no CVSS v3 vector{unscored}"
