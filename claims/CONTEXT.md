# Claims Context

Hand-written global context for `pytest-claims`, untouched by `--claims` pruning because the `context` slug is reserved alongside `index` and `readme`. Per-claim contracts live in [claims/README.md](README.md) and each module file.

## Boundaries & Data Flow

1. **Authoring (`tests/claims/`)**: Plain Python tests decorated with `@claim` and structured via PEP 257 docstrings own the behavioral specification.
2. **Worker sanitization**: Each worker eagerly masks secrets, scrubs local paths, and strips hostile Unicode before emitting `TestReport.user_properties`.
3. **Controller rendering and storage**: The controller aggregates results across workers, neutralizes active Markdown and HTML at render time while keeping JSON plain, and atomically writes `claims/*.md` and `claims/json/*.json` inside the repository root.

## Agreed Assumptions & Non-Goals

- **Zero runtime bloat**: Require only `pytest>=9.0` and Python `>=3.12`, with strict PEP 561 typing (`py.typed`) and zero runtime dependencies.
- **Deterministic Git diffs**: Emit byte-identical output across random test orders and xdist runs by excluding timestamps, durations, and arbitrary `repr()` strings.
- **Non-goals**: Do not add browser screenshots, video capture, timing histograms, or trend dashboards (use Allure or Playwright trace viewer for rich media telemetry).

## Durable Cross-Claim Decisions

- **Fail closed on placement and partial runs**: Reject `@claim` outside `--claims-root`, skip disk writes on filtered or errored `--claims` runs, and fail `--claims-check` on partial runs so committed specs cannot silently shrink.
- **Validated ownership before pruning**: Read and validate `claims/json/index.json` without following symlinks before pruning stale reports so pre-existing hand-written files like this one stay untouched.
- **Keep spec and code coupled**: Track planned features with strict `@claim(status="todo")` expected failures so specs turn red the moment an assertion passes.
