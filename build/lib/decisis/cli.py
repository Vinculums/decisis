from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from . import audit
from . import check
from . import checker
from . import compare
from . import cypher
from . import demo
from . import external
from . import github as gh
from . import impact
from . import init
from . import inventory
from . import madr
from . import patch
from . import render
from . import rules
from . import sarif
from . import search
from . import signature
from . import vault
from . import commit as wb
from . import checkout as co
from .queries import load as query
from . import sandbox as sb
from .sandbox import sandbox

MAX_LIMIT = 100
VIEWS = {"mermaid": render.mermaid, "html": render.html}
INIT_OUT = ".decisis/snapshot.json"
TERMINAL_VIEW = {"init": "text", "impact": "text", "check": "text", "audit": "mermaid", "search": "text"}
FORMAT_HELP = "the output format (default: text when stdout is a terminal, else json)"
AUDIT_FORMAT_HELP = "the output format (default: mermaid when stdout is a terminal, else json)"
ROOT_HELP = ("files next to the inventory (go.sum, pyproject.toml, -r includes) are read only under this directory "
             "(default: the nearest directory above the inventory that holds .git, else the inventory's directory)")


def bounded(lo: int, hi: int):
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
        if not lo <= value <= hi:
            raise argparse.ArgumentTypeError(f"{value} is outside {lo} to {hi}")
        return value
    return parse


def day(text: str):
    try:
        return rules.today(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a date such as 2026-01-31") from None


TODAY_HELP = ("judge waivers as of this UTC date, YYYY-MM-DD, and treat a decision whose valid_until is on or before it as closed "
              "(default: today in UTC)")
IMPACT_TODAY_HELP = "treat a decision whose valid_until is on or before this UTC date, YYYY-MM-DD, as closed (default: today in UTC)"
WARN_HELP = ("list under expiring_soon the waivers that cover a result and expire within N days of the run's date, 0 turns it off "
             f"(default {rules.WARN_DAYS}, at most {rules.MAX_WARN_DAYS}); this never changes a verdict or the exit code")


SIGNATURE_HELP = ("leave the one-line signature (the decisis version, the facts of the run and a digest of the result) out of --format html; "
                  "no other output changes")


KEEP_GRAPH_HELP = ("save a copy of the Relate database here before deleting the throwaway sandbox; the name must end in .rl, "
                   "an existing file is refused unless --force is given, and an input of the run is never replaced; "
                   "inspect it later with decisis query")
FORCE_GRAPH_HELP = "with --keep-graph: replace an existing .rl file (never an input of the run)"


def keep_graph_flag(parser: argparse.ArgumentParser, force: bool = True) -> None:
    parser.add_argument("--keep-graph", type=Path, metavar="FILE", help=KEEP_GRAPH_HELP)
    if force:
        parser.add_argument("--force", action="store_true", help=FORCE_GRAPH_HELP)


def signature_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--no-signature", dest="signature", action="store_false", help=SIGNATURE_HELP)


def warn_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--warn-days", type=bounded(0, rules.MAX_WARN_DAYS), default=rules.WARN_DAYS, metavar="N", help=WARN_HELP)


def limit_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--max-nodes", type=bounded(1, sb.CEILING_NODES), metavar="N",
                        help=f"refuse a graph with more nodes (default {sb.MAX_NODES} or DECISIS_MAX_NODES, at most {sb.CEILING_NODES})")
    parser.add_argument("--max-edges", type=bounded(1, sb.CEILING_EDGES), metavar="N",
                        help=f"refuse a graph with more edges (default {sb.MAX_EDGES} or DECISIS_MAX_EDGES, at most {sb.CEILING_EDGES})")
    parser.add_argument("--query-timeout", type=bounded(1, sb.CEILING_SECONDS), metavar="SECONDS",
                        help=f"stop a query that runs longer (default {sb.QUERY_SECONDS} or DECISIS_QUERY_TIMEOUT, at most {sb.CEILING_SECONDS})")
    parser.add_argument("--max-memory", type=bounded(1, sb.CEILING_MEMORY), metavar="GIB",
                        help=f"stop a query whose process needs more memory, in GiB (default {sb.MAX_MEMORY} or DECISIS_MAX_MEMORY, "
                             f"at most {sb.CEILING_MEMORY}; Linux only)")


def limits(a: argparse.Namespace) -> sb.Limits:
    return sb.Limits.resolve(a.max_nodes, a.max_edges, a.query_timeout, max_memory=a.max_memory)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="decisis")
    ap.add_argument("--version", action="version", version=f"decisis {signature.version()}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("checkout", help="export a bounded subgraph from Vinc to a JSON snapshot")
    c.add_argument("seeds", nargs="+")
    c.add_argument("--depth", type=int, default=1)
    c.add_argument("--out", required=True)
    ini = sub.add_parser("init", help="build a snapshot from a repository's ADRs, CODEOWNERS and postmortems, and merged pull requests")
    ini.add_argument("--repo-dir", help="the repository to read (default: the current directory, or none with --github)")
    ini.add_argument("--repo", help="the repository name to put before each code path, for example Shop")
    ini.add_argument("--adr-dir", help=f"read ADRs only from this directory, relative to --repo-dir (default: {', '.join(init.ADR_DIRS)})")
    ini.add_argument("--postmortem-dir", help=f"read postmortems only from this directory, relative to --repo-dir (default: {', '.join(init.POSTMORTEM_DIRS)})")
    ini.add_argument("--github", metavar="OWNER/REPO", help="also read merged pull requests from GitHub, with GITHUB_TOKEN when it is set")
    ini.add_argument("--label", help="with --github: select pull requests with this label (default: decision) or a ## Decision section")
    ini.add_argument("--since", help="with --github: read pull requests merged on or after this date, for example 2026-01-31")
    ini.add_argument("--limit", type=bounded(1, gh.MAX_LIMIT), metavar="N",
                     help=f"with --github: read at most N closed pull requests, most recently updated first (default {gh.DEFAULT_LIMIT}, at most {gh.MAX_LIMIT})")
    ini.add_argument("--suggest-refs", action="store_true",
                     help="give each ADR that states no code path the existing files and directories its text names, as suggested code_ref")
    ini.add_argument("--patch", metavar="FILE",
                     help="with --suggest-refs: write a unified diff that adds each suggested code_ref to its ADR's front matter; no ADR is changed, and FILE must not exist and must lie outside the ADR directories")
    ini.add_argument("--out", help=f"where the snapshot goes (default: {INIT_OUT} under --repo-dir, which is not overwritten without --force)")
    ini.add_argument("--force", action="store_true", help=f"replace an existing {INIT_OUT}")
    ini.add_argument("--format", choices=["json", "text"], help=FORMAT_HELP)
    na = sub.add_parser("new-adr", help="write the next-numbered MADR file with status proposed and the code refs and rule given")
    na.add_argument("title")
    na.add_argument("--repo-dir", default=".", help="the repository to write into (default: the current directory)")
    na.add_argument("--adr-dir", help=f"the ADR directory, relative to --repo-dir (default: the first of {', '.join(init.ADR_DIRS)} that exists)")
    na.add_argument("--code-ref", action="append", default=[], metavar="PATH", help="a path from the repository root the decision governs; repeat for more")
    na.add_argument("--rule", metavar="JSON", help='one JSON object read as audit and check read it, for example \'{"review_required": {"paths": ["src/**"], "reviewers": ["@org/team"]}}\'')
    na.add_argument("--waiver", action="append", default=[], metavar="JSON",
                    help='one waiver as a JSON object, for example \'{"path": "src/legacy/**", "rule": "review_required", '
                         '"reason": "frozen code", "expires": "2027-01-31", "approved_by": "@org/team"}\'; repeat for more')
    na.add_argument("--date", help="the date in the front matter (default: today)")
    p = sub.add_parser("paths", help="load a snapshot into a throwaway Relate file and list paths between two ids")
    p.add_argument("snapshot")
    p.add_argument("source")
    p.add_argument("target")
    p.add_argument("--hops", type=bounded(1, impact.MAX_HOPS), default=4, help=f"longest path to look for (1 to {impact.MAX_HOPS})")
    p.add_argument("--limit", type=bounded(1, MAX_LIMIT), default=10, help=f"most paths to return (1 to {MAX_LIMIT})")
    p.add_argument("--format", choices=["json", *VIEWS], default="json")
    keep_graph_flag(p)
    im = sub.add_parser("impact", help="list the decisions, records and concepts that govern one or more code paths")
    im.add_argument("snapshot")
    im.add_argument("code_paths", nargs="+", metavar="code_path", help="a file or directory, for example reports/export.py or storage/")
    im.add_argument("--hops", type=bounded(0, impact.MAX_HOPS), default=3, help=f"how far from a matching concept to look (0 to {impact.MAX_HOPS})")
    im.add_argument("--repo", help="skip code_refs that name another repository, for example Demo")
    im.add_argument("--format", choices=["json", "text", *VIEWS], help=FORMAT_HELP)
    im.add_argument("--today", type=day, metavar="DATE", help=IMPACT_TODAY_HELP)
    keep_graph_flag(im)
    ck = sub.add_parser("check", help="judge a change set against the review and import rules of the decisions in a snapshot; exits 1 on a violation")
    ck.add_argument("snapshot")
    ck.add_argument("--repo-dir", default=".", help="the repository the changed files are read from (default: the current directory)")
    which = ck.add_mutually_exclusive_group(required=True)
    which.add_argument("--changed", nargs="+", metavar="FILE", help="the changed files, relative to --repo-dir")
    which.add_argument("--base", metavar="REF", help="list the changed files with git diff --name-only REF...HEAD in --repo-dir")
    ck.add_argument("--reviewers", nargs="+", default=[], metavar="HANDLE", help="the handles that reviewed the change, for example @alice @org/team")
    ck.add_argument("--fail-on-unresolved", action="store_true", help="also exit 1 when an import or a file cannot be judged, or a decision file was not read")
    ck.add_argument("--hops", type=bounded(0, impact.MAX_HOPS), default=3, help=f"how far impact looks from a matching concept (0 to {impact.MAX_HOPS})")
    ck.add_argument("--repo", help="skip code_refs that name another repository, for example Demo")
    ck.add_argument("--format", choices=["json", "text", *VIEWS, "sarif"], help=FORMAT_HELP)
    ck.add_argument("--today", type=day, metavar="DATE", help=TODAY_HELP)
    warn_flag(ck)
    signature_flag(ck)
    keep_graph_flag(ck)
    au = sub.add_parser("audit", help="join a Vinc snapshot, a lockfile or SBOM and OSV advisories in a throwaway Relate graph")
    au.add_argument("snapshot")
    au.add_argument("lockfile", help="package-lock.json, a CycloneDX or SPDX JSON SBOM, uv.lock, Cargo.lock, go.mod (read with the go.sum next to it), "
                    "a GitHub Actions workflow (read with the workflows next to it), action.yml, .terraform.lock.hcl, or another format in the README")
    au.add_argument("--repo", required=True, help="repository name as it appears in Vinc code_ref, for example Vinc")
    au.add_argument("--depth", type=bounded(1, audit.MAX_DEPTH), default=8, help=f"longest dependency chain to follow (1 to {audit.MAX_DEPTH})")
    au.add_argument("--out", help="write the JSON report here; with --format mermaid, html or sarif the view still goes to stdout")
    au.add_argument("--format", choices=["json", *VIEWS, "sarif"], help=AUDIT_FORMAT_HELP)
    au.add_argument("--osv-cache", metavar="FILE", help="read OSV advisories from this file and never from the network")
    au.add_argument("--save-osv-cache", type=Path, metavar="FILE",
                    help="write the advisories this live run fetched to FILE in the --osv-cache format, to replay them offline later")
    au.add_argument("--root", type=Path, metavar="DIR", help=ROOT_HELP)
    au.add_argument("--today", type=day, metavar="DATE", help=TODAY_HELP)
    warn_flag(au)
    signature_flag(au)
    keep_graph_flag(au, force=False)
    au.add_argument("--export-vault", type=Path, metavar="DIR",
                    help="export the composed audit graph as a Relate Markdown vault (Obsidian-ready folder with [[wikilinks]])")
    au.add_argument("--force", action="store_true",
                    help=f"replace an existing --keep-graph or --save-osv-cache file, and an --export-vault directory that holds the {vault.MARKER} file "
                         "decisis writes; an input of the run is never replaced")
    pr = sub.add_parser("propose", help="re-derive an audit report's records and print the exact write set the owner approves")
    pr.add_argument("report")
    pr.add_argument("snapshot", help="the snapshot the audit read")
    pr.add_argument("lockfile", help="the lockfile or SBOM the audit read (for go.mod, the go.sum next to it is read too)")
    pr.add_argument("--repo", required=True)
    pr.add_argument("--space", required=True)
    pr.add_argument("--out", required=True)
    pr.add_argument("--lockfile-path", help="the lockfile path inside the repository, for subject_path (default: package-lock.json for an npm lockfile, else the file's name)")
    pr.add_argument("--ref", help="the commit the lockfile was read at, for measured_ref")
    pr.add_argument("--depth", type=bounded(1, audit.MAX_DEPTH), default=8, help=f"the audit's --depth, for the dependency paths (1 to {audit.MAX_DEPTH})")
    pr.add_argument("--osv-cache", metavar="FILE", help="read OSV advisories from this file and never from the network")
    pr.add_argument("--root", type=Path, metavar="DIR", help=ROOT_HELP)
    cm = sub.add_parser("commit", help="write an approved write set to Vinc and read it back (needs a full key)")
    cm.add_argument("plan")
    cm.add_argument("--approve", required=True, help="the approval digest printed by propose")
    dm = sub.add_parser("demo", help="check a sample change against sample ADRs, then supersede the ADR it breaks; offline")
    dm.add_argument("--audit", action="store_true", help="run the dependency audit walkthrough on synthetic data instead")
    dm.add_argument("--out", default="demo", help="with --audit: where the transcript, the expected findings and the sample Relate database go")
    dm.add_argument("--fixtures", type=Path, help="the fixtures directory (default: the one in this repository)")
    ok = dm.add_mutually_exclusive_group()
    ok.add_argument("--approve", metavar="DIGEST", help="approve the write set with the digest the demo prints")
    ok.add_argument("--yes", action="store_true", help="approve the demo write set without typing the digest")
    cp = sub.add_parser("compare", help="run the benchmark: Vinc retrieval (A), a text join (B) and the Relate graph (C) on the same tasks")
    cp.add_argument("--tasks", type=Path, help="the task file with expected findings (default: bench/tasks.json in this repository)")
    cp.add_argument("--out", type=Path, help="write the full results as JSON here")
    cp.add_argument("--table", type=Path, help="write the results table as Markdown here")
    gc = sub.add_parser("gc", help="remove task directories that a killed run left behind")
    gc.add_argument("--root", type=Path, help="the directory that holds the task directories (default: /dev/shm, or the system temporary directory)")
    gc.add_argument("--grace", type=bounded(0, 86400), default=sb.GRACE_SECONDS, metavar="SECONDS",
                    help=f"leave directories younger than this (default {sb.GRACE_SECONDS})")
    qy = sub.add_parser("query", help="run one read-only Cypher statement on a snapshot, .rl file or Relate vault and print the rows as JSON")
    qy.add_argument("snapshot", help="a JSON snapshot, a saved .rl Relate file or a Relate Markdown vault directory")
    qy.add_argument("cypher", help="one statement that starts with MATCH, OPTIONAL MATCH, WITH, UNWIND, RETURN or CALL; writes are refused")
    qy.add_argument("--param", action="append", default=[], type=param, metavar="KEY=VALUE",
                    help="a value for $KEY; VALUE is read as JSON when it parses (12, true, [1, 2]), else as text")
    qy.add_argument("--profile", action="store_true",
                    help="include Relate's PROFILE execution plan, parse/plan/execute timings and engine notifications")
    sr = sub.add_parser("search", help="search decisions, records and concepts by keywords using Relate's offline fulltext index")
    sr.add_argument("snapshot")
    sr.add_argument("query", help="keywords to match against titles, statements and bodies")
    sr.add_argument("--kind", action="append", choices=list(search.SEARCHABLE),
                    help="restrict results to this node kind; repeat for more")
    sr.add_argument("--limit", type=bounded(1, search.MAX_LIMIT), default=search.DEFAULT_LIMIT,
                    help=f"most matches to return (1 to {search.MAX_LIMIT}, default {search.DEFAULT_LIMIT})")
    sr.add_argument("--format", choices=["json", "text"], help=FORMAT_HELP)
    ev = sub.add_parser("export-vault", help="export a snapshot (or composed audit graph) as a Relate Markdown vault for Obsidian, git and Cypher")
    ev.add_argument("snapshot")
    ev.add_argument("--out", type=Path, required=True, metavar="DIR", help="target directory for the Markdown vault")
    ev.add_argument("--lockfile", help="optional lockfile or SBOM to compose with the snapshot before exporting")
    ev.add_argument("--repo", help="with --lockfile: repository name as it appears in Vinc code_ref")
    ev.add_argument("--osv-cache", metavar="FILE", help="with --lockfile: read OSV advisories from this file and never from the network")
    ev.add_argument("--root", type=Path, metavar="DIR", help=ROOT_HELP)
    ev.add_argument("--today", type=day, metavar="DATE", help=TODAY_HELP)
    ev.add_argument("--force", action="store_true",
                    help=f"replace an existing vault: only a directory that holds the {vault.MARKER} file decisis writes, never the "
                         "current directory, your home directory, the filesystem root or a directory that holds an input")
    for s in (p, im, ck, au, pr, qy, sr, ev):
        limit_flags(s)
    sv = sub.add_parser("serve", help="serve impact, paths, audit, check, search and query to an agent as a read-only MCP server over stdio (needs decisis[mcp])")
    sv.add_argument("--mcp", action="store_true", required=True, help="speak MCP over stdin and stdout")
    sv.add_argument("--snapshot", type=Path, required=True, help="the JSON snapshot every tool call reads")
    sv.add_argument("--osv-cache", type=Path, metavar="FILE", help="audit reads OSV advisories from this file and never from the network")
    sv.add_argument("--allow-network", action="store_true", help="let audit ask api.osv.dev when there is no --osv-cache")
    sv.add_argument("--root", type=Path, default=Path("."), help="audit reads lockfiles and check reads changed files and runs git diff only under this directory (default: the current one)")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except (OSError, UnicodeDecodeError) as e:
        ap.exit(1, f"{ap.prog}: error: {e}\n")
    except ValueError as e:
        ap.error(str(e))
    except (external.NetworkRefused, external.NetworkFailed, gh.GitHubFailed, sb.LimitExceeded, sb.relate.Error) as e:
        ap.exit(1, f"{ap.prog}: error: {e}\n")


PARAM_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def param(text: str) -> tuple[str, object]:
    key, sep, raw = text.partition("=")
    if not sep or not PARAM_KEY.fullmatch(key):
        raise argparse.ArgumentTypeError(f"{text!r} is not KEY=VALUE with a parameter name for KEY")
    try:
        return key, json.loads(raw)
    except ValueError:
        return key, raw


def params_of(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"--param {key} is given twice")
        out[key] = value
    return out


def serve(a: argparse.Namespace) -> int:
    try:
        from . import serve as mcp_server
    except ModuleNotFoundError as e:
        if (e.name or "").split(".")[0] not in ("mcp", "jsonschema", "anyio"):
            raise
        raise ValueError("serve --mcp needs the mcp extra: pip install 'decisis[mcp]'") from None
    return mcp_server.main(mcp_server.load_tools(a.snapshot, a.root, a.osv_cache, a.allow_network))


def subject_file(text: str, path: Path) -> str:
    return "package-lock.json" if inventory.detect(text, path.name) == "npm" else path.name


def inputs_of(a: argparse.Namespace) -> tuple[Path, ...]:
    names = ("snapshot", "lockfile", "osv_cache", "repo_dir", "report")
    return tuple(Path(v) for v in (getattr(a, n, None) for n in names) if v)


def check_outputs(a: argparse.Namespace) -> None:
    sources = inputs_of(a)
    kept = getattr(a, "keep_graph", None)
    if kept is not None:
        sb.check_keep_graph(kept, a.force, sources)
    saving = getattr(a, "save_osv_cache", None)
    if saving is not None:
        if a.osv_cache:
            raise ValueError("--save-osv-cache saves what a live run fetched; with --osv-cache nothing is fetched, so leave one of them out")
        check_output_file(saving, a.force, sources, "--save-osv-cache")
    target = a.out if a.cmd == "export-vault" else getattr(a, "export_vault", None)
    if target is not None:
        vault.check_target(target, a.force, sources)
        if kept is not None and vault.within(os.path.realpath(kept), os.path.realpath(target)):
            raise ValueError(f"--keep-graph {kept} is inside the vault directory {target}; save the graph outside the vault")


def check_output_file(dest: Path, force: bool, inputs: tuple[Path, ...], flag: str) -> None:
    if dest.is_symlink() or dest.is_dir():
        raise ValueError(f"{flag} expects a regular file path: {dest}")
    if any(sb.same_path(dest, src) for src in inputs):
        raise ValueError(f"{flag} {dest} is an input of this run; decisis never replaces an input, even with --force")
    if os.path.lexists(dest) and not force:
        raise ValueError(f"{flag} {dest} already exists; pass --force to replace it")


def write_new(dest: Path, text: str, force: bool, flag: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.parent / f".{dest.name}.{os.urandom(16).hex()}.part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if force:
            os.replace(part, dest)
        else:
            sb._place_new(part, dest, flag)
    finally:
        part.unlink(missing_ok=True)


def init_text(printed: dict) -> str:
    lines = [f"Wrote {printed['out']}: {printed['nodes']} nodes, {printed['edges']} edges, {len(printed['problems'])} problems"]
    lines += [f"  {p.get('file', '')}: {p.get('problem') or p.get('reason') or p}" for p in printed["problems"]]
    if "patch" in printed:
        made = printed["patch"]
        lines.append(f"Patch: {made['out'] or 'nothing to write'}; {made['adrs']} ADRs, {made['code_refs']} code_refs, {made['not_applied']} not applied")
    return "\n".join(lines)


def terminal_default(a: argparse.Namespace) -> None:
    if a.cmd in TERMINAL_VIEW and a.format is None:
        a.format = TERMINAL_VIEW[a.cmd] if sys.stdout.isatty() else "json"


def run(a: argparse.Namespace) -> int:
    terminal_default(a)
    check_outputs(a)
    if a.cmd == "serve":
        return serve(a)
    if a.cmd == "gc":
        return gc(a.root or sb.default_root(), a.grace)
    if a.cmd == "compare":
        root = demo.default_fixtures().parent
        tasks = a.tasks or root / "bench" / "tasks.json"
        result = compare.run(compare.root_for(tasks, json.loads(tasks.read_text(encoding="utf-8")), root), tasks)
        if a.out:
            a.out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        table = compare.render(result)
        if a.table:
            a.table.write_text(table, encoding="utf-8")
        sys.stdout.write(table)
        return 0
    if a.cmd == "demo":
        if a.audit:
            return demo.run(Path(a.out), a.fixtures, approve=a.approve, yes=a.yes)[0]
        if a.approve is not None or a.yes or a.fixtures is not None:
            raise ValueError("--approve, --yes and --fixtures go with --audit")
        return demo.adr()
    if a.cmd == "propose":
        lock_text, siblings = inventory.load(Path(a.lockfile), root=a.root)
        report = json.loads(Path(a.report).read_text(encoding="utf-8"))
        plan = wb.propose(report, a.repo, a.space, lockfile_path=a.lockfile_path or subject_file(lock_text, Path(a.lockfile)), ref=a.ref)
        advisories = external.fetch_advisories
        if a.osv_cache:
            advisories = external.cached_advisories(external.read_osv_cache(Path(a.osv_cache).read_text(encoding="utf-8")))
        plan, checked = checker.rederive(plan, co.load(Path(a.snapshot).read_text(encoding="utf-8")), lock_text, a.repo, advisories,
                                         a.depth, limits=limits(a), filename=Path(a.lockfile).name, siblings=siblings,
                                         day=rules.today(report["today"]) if isinstance(report.get("today"), str) else None)
        Path(a.out).write_text(init.dump(plan), encoding="utf-8")
        failed = sum(1 for c in checked if c["problems"])
        print(f"Re-derived {len(checked)} records with {sum(c['checks'] for c in checked)} checks; {failed} failed.\n")
        print(init.SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", wb.render(plan)))
        return 1 if failed else 0
    if a.cmd == "commit":
        plan = json.loads(Path(a.plan).read_text(encoding="utf-8"))
        wb.check_approval(plan, a.approve)
        client = co.VincMCP.from_env("full")
        client.space = plan["space"]
        receipt = wb.commit(plan, a.approve, client)
        print(json.dumps(receipt, ensure_ascii=False, indent=1))
        return 0 if receipt["verified"] else 1
    if a.cmd == "query":
        source = Path(a.snapshot)
        if cypher.is_store(source):
            report = cypher.run_store(source, a.cypher, params_of(a.param), limits=limits(a), profile=a.profile)
        else:
            report = cypher.run(co.load(source.read_text(encoding="utf-8")), a.cypher, params_of(a.param),
                                limits=limits(a), profile=a.profile)
        sys.stdout.write(init.dump(report))
        return 0
    if a.cmd == "search":
        report = search.run(co.load(Path(a.snapshot).read_text(encoding="utf-8")), a.query, a.limit, a.kind, limits=limits(a))
        if a.format == "text":
            print(search.render(report))
        else:
            sys.stdout.write(init.dump(report))
        return 0
    if a.cmd == "export-vault":
        graph = co.load(Path(a.snapshot).read_text(encoding="utf-8"))
        if a.lockfile:
            if not a.repo:
                raise ValueError("--lockfile needs --repo")
            advisories = external.fetch_advisories
            if a.osv_cache:
                advisories = external.cached_advisories(external.read_osv_cache(Path(a.osv_cache).read_text(encoding="utf-8")))
            lock_text, siblings = inventory.load(Path(a.lockfile), root=a.root)
            graph = audit.compose(graph, lock_text, a.repo, advisories, Path(a.lockfile).name, siblings, a.today)
        result = vault.export(graph, a.out, force=a.force, limits=limits(a), inputs=inputs_of(a))
        sys.stdout.write(init.dump(result))
        return 0
    if a.cmd == "impact":
        report = impact.run(co.load(Path(a.snapshot).read_text(encoding="utf-8")), a.code_paths, a.hops, a.repo,
                            limits=limits(a), day=a.today, keep_graph=a.keep_graph, force_graph=a.force)
        if a.format == "text":
            print(impact.render(report))
        elif a.format in VIEWS:
            sys.stdout.write(VIEWS[a.format]("impact", report))
        else:
            sys.stdout.write(init.dump(report))
        return 0
    if a.cmd == "check":
        return run_check(a)
    if a.cmd == "audit":
        traffic = external.Traffic()
        saved: dict | None = {} if a.save_osv_cache is not None else None
        advisories = external.live_advisories(traffic, saved)
        if a.osv_cache:
            advisories = external.cached_advisories(external.read_osv_cache(Path(a.osv_cache).read_text(encoding="utf-8")))
        text, siblings = inventory.load(Path(a.lockfile), root=a.root)
        report = audit.run(co.load(Path(a.snapshot).read_text(encoding="utf-8")), text, a.repo, a.depth,
                           advisories=advisories, limits=limits(a), filename=Path(a.lockfile).name, siblings=siblings, day=a.today,
                           warn_days=a.warn_days, keep_graph=a.keep_graph, export_vault=a.export_vault, force_vault=a.force,
                           force_graph=a.force, inputs=inputs_of(a))
        if saved is not None:
            write_new(a.save_osv_cache, json.dumps(saved, ensure_ascii=False, sort_keys=True) + "\n", a.force, "--save-osv-cache")
        text = init.dump(report)[:-1]
        if a.format in VIEWS or a.format == "sarif":
            if a.out:
                Path(a.out).write_text(text + "\n", encoding="utf-8")
            sys.stdout.write(view(a, "audit", report, signature.AUDITED, traffic) if a.format in VIEWS
                             else sarif.dumps(sarif.log([sarif.audit_run(report, sarif.inventory_path(Path(a.lockfile), a.root))])))
        elif a.out:
            Path(a.out).write_text(text + "\n", encoding="utf-8")
            print(json.dumps({"summary": report["summary"], "violations": report["violations"], "waived": report["waived"], "loaded": report["loaded"],
                              "unresolved_packages": len(report["unresolved_packages"]), "inventory_notes": report["inventory_notes"],
                              **({"unread_decisions": len(report["unread_decisions"])} if report.get("unread_decisions") else {}),
                              **({"not_governing": len(report["not_governing"])} if report.get("not_governing") else {}),
                              **({rules.EXPIRING: len(report[rules.EXPIRING])} if report.get(rules.EXPIRING) else {}),
                              **({"saved_graph": report["saved_graph"]} if report.get("saved_graph") else {}),
                              **({"vault": report["vault"]} if report.get("vault") else {}),
                              "out": a.out}))
        else:
            sys.stdout.write(text + "\n")
        return 0
    if a.cmd == "init":
        chosen = a.out is not None
        if not chosen:
            a.out = os.path.join(a.repo_dir or ".", INIT_OUT)
            if not a.force and os.path.lexists(a.out):
                raise ValueError(f"{a.out} already exists; pass --force to replace it or --out to write elsewhere")
        readers, diff_file = init_readers(a), init_patch(a)
        snapshot = init.build(a.repo_dir or ".", a.repo, *readers, adr_dir=a.adr_dir, postmortem_dir=a.postmortem_dir,
                              suggest_refs=a.suggest_refs)
        made = patch.build(Path(os.path.abspath(a.repo_dir or ".")), snapshot) if diff_file is not None else None
        if made is not None and made.text:
            patch.write(diff_file, made)
        if chosen:
            Path(a.out).write_text(init.dump(snapshot), encoding="utf-8")
        else:
            write_new(Path(a.out), init.dump(snapshot), a.force, "--out")
        meta = snapshot["meta"]
        printed = {"out": a.out, "nodes": meta["nodes"], "edges": meta["edges"], "problems": meta["problems"]}
        if made is not None:
            printed["patch"] = {"out": a.patch if made.text else None, "adrs": len(made.adrs), "code_refs": made.refs,
                                "not_applied": len(made.skipped), "left_out": [{"file": f, "reason": r} for f, r in made.left_out]}
        if a.format == "text":
            print(init_text(printed))
        else:
            sys.stdout.write(init.dump(printed))
        return 0
    if a.cmd == "new-adr":
        path = madr.write(a.repo_dir, a.title, a.adr_dir, a.code_ref, a.rule, a.date, a.waiver)
        print(json.dumps({"out": str(path)}, ensure_ascii=False))
        return 0
    if a.cmd == "checkout":
        graph = co.checkout(co.VincMCP.from_env(), a.seeds, a.depth)
        Path(a.out).write_text(co.dump(graph), encoding="utf-8")
        print(json.dumps(graph.meta))
        return 0
    graph = co.load(Path(a.snapshot).read_text(encoding="utf-8"))
    with sandbox(limits=limits(a), keep_graph=a.keep_graph, force=a.force) as box:
        counts = box.load(graph)
        rows = box.query(query("paths_between", hops=a.hops, limit=a.limit), {"source": a.source, "target": a.target})
    report = {"loaded": counts, **({"saved_graph": str(a.keep_graph)} if a.keep_graph is not None else {}), "paths": rows}
    if a.format in VIEWS:
        sys.stdout.write(VIEWS[a.format]("paths", render.annotate_paths(report, graph, a.source, a.target)))
        return 0
    sys.stdout.write(init.dump(report))
    return 0


def view(a: argparse.Namespace, kind: str, report: dict, verb: str, traffic: external.Traffic) -> str:
    if a.format == "html" and a.signature:
        return render.html(kind, report, signature.of(verb, [report], traffic.hosts))
    return VIEWS[a.format](kind, report)


def run_check(a: argparse.Namespace) -> int:
    root = Path(a.repo_dir)
    if not root.is_dir():
        raise ValueError(f"--repo-dir {a.repo_dir} is not a directory")
    changed = check.changed_since(root, a.base) if a.base is not None else a.changed
    report = check.run(co.load(Path(a.snapshot).read_text(encoding="utf-8")), changed, root, a.reviewers, a.hops, a.repo,
                       base=a.base, limits=limits(a), day=a.today, warn_days=a.warn_days, keep_graph=a.keep_graph,
                       force_graph=a.force)
    if a.format == "text":
        print(check.render(report))
    elif a.format in VIEWS:
        sys.stdout.write(view(a, "check", report, signature.CHECKED, external.Traffic()))
    elif a.format == "sarif":
        sys.stdout.write(sarif.dumps(sarif.log([sarif.check_run(report)])))
    else:
        sys.stdout.write(init.dump(report))
    return 1 if check.failed(report, a.fail_on_unresolved) else 0


def init_patch(a: argparse.Namespace) -> Path | None:
    if a.patch is None:
        return None
    if not a.suggest_refs:
        raise ValueError("--patch writes the suggestions --suggest-refs makes, so it needs --suggest-refs")
    if a.github is not None and a.repo_dir is None:
        raise ValueError("--patch changes the ADRs of a repository directory, so with --github it needs --repo-dir")
    return patch.target(Path(os.path.abspath(a.repo_dir or ".")), a.patch, a.adr_dir, a.out)


def init_readers(a: argparse.Namespace) -> tuple:
    if a.github is None:
        if a.label is not None or a.since is not None or a.limit is not None:
            raise ValueError("--label, --since and --limit go with --github")
        return ()
    if a.repo_dir is None and (a.adr_dir is not None or a.postmortem_dir is not None):
        raise ValueError("with --github, --adr-dir and --postmortem-dir need --repo-dir")
    if a.label is not None and not a.label.strip():
        raise ValueError("--label must name a label")
    gh.repository(a.github)
    since = gh.since_date(a.since) if a.since is not None else None
    pulls = gh.PullReader(a.github, gh.clean_token(os.environ.get("GITHUB_TOKEN")), (a.label or "decision").strip(), since,
                          a.limit or gh.DEFAULT_LIMIT)
    return (*init.READERS, pulls) if a.repo_dir is not None else (pulls,)


def gc(root: Path, grace: int) -> int:
    if not sb.can_sweep():
        print("decisis gc: this platform cannot check the owner of a task directory safely; nothing was removed")
        return 0
    errors: list = []
    removed = sb.sweep(root, grace, errors)
    for path in removed:
        print(f"removed {path}")
    for path, why in errors:
        print(f"kept {path}: {why}")
    print(f"removed {len(removed)} task director{'y' if len(removed) == 1 else 'ies'} under {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
