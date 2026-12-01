# Relate by Neo4j Hackathon ("Context, Connected")

`decisis` is an entry for the Relate by Neo4j hackathon, "Context, Connected".

## Explainer video

- [Watch the decisis explainer video (1:56)](https://drive.google.com/file/d/14JvwIcmERP63fM_bOJMgUvgFd0jyUDn8/view?usp=sharing)

## Reproducible offline demo and sample Relate database

Run the offline demo (synthetic data, no account, no network):

```bash
pip install decisis
decisis demo --audit --approve d761d1c8a44d62e2
```

Committed artifacts in [`demo/`](demo/):

- [`demo/sample.rl`](demo/sample.rl): sample Relate database produced by the demo (read-only queryable with `decisis query demo/sample.rl "MATCH (n) RETURN labels(n), count(n)"`).
- [`demo/transcript.json`](demo/transcript.json): full step-by-step demo transcript.
- [`demo/expected_findings.json`](demo/expected_findings.json): expected multi-hop findings, violations, write set, and approval digest.

## Benchmarks and real-repository report

- Graph vs. flat-record comparison (`decisis compare`): [`docs/benchmark.md`](docs/benchmark.md).
- Real open-source repository HTML report (`thomvaill/log4brains`, `docs/adr/`): [`docs/reports/log4brains-check.html`](docs/reports/log4brains-check.html).
