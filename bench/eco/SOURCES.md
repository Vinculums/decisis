# Lockfiles for the ecosystem comparison

`bench/eco/run.py` downloads each file from the public repository at the pinned tag and checks its SHA-256 before it
uses it. The comparison needs only these files, not the repositories. `cli-cli/go.mod` and `cli-cli/go.sum` are also
kept here, because a test reads them.

| Name | Repository | Tag | Files | License |
|---|---|---|---|---|
| cli-cli | github.com/cli/cli | v2.0.0 | go.mod, go.sum | MIT |
| hugo | github.com/gohugoio/hugo | v0.80.0 | go.mod, go.sum | Apache-2.0 |
| poetry | github.com/python-poetry/poetry | 1.1.0 | poetry.lock | MIT |
| pydantic | github.com/pydantic/pydantic | v2.10.0 | uv.lock | MIT |
| ripgrep | github.com/BurntSushi/ripgrep | 12.1.1 | Cargo.lock | MIT or Unlicense |
