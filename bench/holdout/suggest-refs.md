| Repository | Suggested | Mapped | Matched | Precision | Recall |
|---|---|---|---|---|---|
| cf-cli | 18 | 16 | 13 | 0.722 | 0.812 |
| karma-sabarivka-reporter | 0 | 0 | 0 | n/a | n/a |
| supabase-multitenant | 4 | 4 | 4 | 1.000 | 1.000 |
| turtles | 4 | 3 | 2 | 0.500 | 0.667 |
| weave-gitops | 12 | 13 | 9 | 0.750 | 0.692 |
| total | 38 | 36 | 28 | 0.737 | 0.778 |

In-sample, not a held-out result: the matching rules of `--suggest-refs` (link and GitHub URL targets, only words with a `/` in fenced code blocks, bare words only at the root, the ADR's own directory skipped) were chosen after looking at these five repositories.

Made with `python bench/holdout/score_suggest_refs.py CLONES --out bench/holdout/suggest-refs.json --table bench/holdout/suggest-refs.md`.
