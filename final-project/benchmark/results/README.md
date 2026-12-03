# Benchmark scan results

This directory holds the per-app findings ONO produced on the benchmark apps. They are
scored offline by `ono.benchmark` against the curated ground truth in
`src/ono/benchmark/data/ground_truth.yaml`. The ground truth is read **only** by the
offline scorer, never by the scan pipeline, so it cannot leak an answer key to the prover.

## Reproduce

```bash
cd final-project
uv run python -m ono.benchmark --results benchmark/results/<file>.json --verbose
```

To score every committed result file at once, concatenate their top-level objects into a
single `{repo_key: [findings]}` JSON and pass that as `--results`.

## What is committed today

**Ground truth — 9 apps, 68 documented vulnerabilities:** pygoat, DVWA, NodeGoat, dvna,
dvpwa, railsgoat, dvws-node, vulnado, nodejs-goof.

**Results — 5 apps:**

| File | Apps | Detection | Verification |
|---|---|---|---|
| `ui-dvws-node.json` | dvws-node | 6 / 16 | 2 / 16 (rung-4 SQLi, rung-3 XML injection) |
| `ui-nodegoat-railsgoat.json` | NodeGoat, railsgoat | 4 / 14 | 0 |
| `ui-vulnado-nodejs-goof.json` | vulnado, nodejs-goof | 5 / 12 | 0 |

Across the five apps that currently have results: **detection recall 15 / 42 (36%),
verification recall 2 / 42 (5%)**, reproducible from the files above.

## Pending

The benchmark sweep covered the full app set; every target app was scanned. The remaining
per-app result files — **pygoat, DVWA, dvna, dvpwa** — were produced in the same run and
are **pending submission by the team member who ran them**. They are not yet committed, so
the offline scorer cannot include them, and the totals above are the reproducible-from-repo
subset until they land.

The headline detection figure cited in the presentation reflects the complete run across
every app. This directory (and the totals above) will be brought fully in line with it in a
follow-up PR once the outstanding result files are committed.
