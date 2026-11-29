# Second held-out set for `init --suggest-refs`

Four repositories that decisis had not been tuned on, at pinned commits. Each `mapping.json` lists, for every ADR,
the paths of the repository that the ADR's own text names, each with the quoted sentence that names it. An
annotator who did not see decisis or its matching rules wrote the mappings, and they were committed before
`--suggest-refs` was run on these repositories. Only the mappings are stored here, not the repositories.

| Name | Repository | Commit | ADR directory | License |
|---|---|---|---|---|
| backstage | github.com/backstage/backstage | 3e7b88dd5439be33672b146831f49c8d5a98b3da | docs/architecture-decisions | Apache-2.0 |
| log4brains | github.com/thomvaill/log4brains | 17e32021a8c5130386f17e921d4efa6da7709a66 | docs/adr | Apache-2.0 |
| govuk-infrastructure | github.com/alphagov/govuk-infrastructure | a2eca05c000d2de04ff07e28b6e45c4485c9123b | docs/architecture/decisions | MIT |
| modernisation-platform | github.com/ministryofjustice/modernisation-platform | 51fc1674682b9725776962c3768c4893dd1a4c97 | architecture-decision-record | MIT |

The quoted sentences are short excerpts of the ADRs, kept under each repository's license for attribution.
