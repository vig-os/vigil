---
type: issue
state: open
created: 2026-12-03T15:11:29Z
updated: 2026-12-03T15:36:17Z
author: gerchowl
author_url: https://github.com/gerchowl
url: https://github.com/vig-os/vigil/issues/267
comments: 3
labels: none
assignees: none
milestone: none
projects: none
parent: none
children: none
synced: 2026-12-04T02:54:46.997Z
---

# [Issue 267]: [Privacy controls: opt out of automatic resource attributes (host.name, VIGIL_VCS_REVISION) and a closed init-diagnostic path instead of raw stderr](https://github.com/vig-os/vigil/issues/267)

## Problem

A consumer that must guarantee that no unregistered value reaches its logs can't get that guarantee today. Two vigil behaviours sit outside every filter the consumer controls.

1. **Resource attributes are captured automatically** (`src/init.rs` ~l.1100–1115):
   - `host.name` comes from `hostname()`, unconditionally.
   - `service.version` / VCS revision comes from `VIGIL_VCS_REVISION` in the environment, verbatim.

   These are exporter-added values, so a subscriber layer can't see or reject them. A hostname like `janes-laptop`, or arbitrary bytes in the env var, reaches every OTLP record.
2. **Initialization diagnostics write raw values to stderr** (`src/init.rs` l.1072, l.1089, l.1140). For example, `writeln!(stderr(), "vigil: invalid VIGIL_DIR={value:?} …")` echoes an environment value, and the storage error path prints a path and the error text. This bypasses the consumer's subscriber admission and panic hook.

The consumer is nerdmachines/kit's `kit-trace` spec (a private repo): typed, allowlisted log fields, where secret- and health-data-class values must never reach a log line or stderr. Found in review on 2026-12-03.

## Proposal

- **Builder control over resource attributes:** an option to disable automatic `host.name` capture, and to pass the VCS revision (and any resource value) explicitly instead of reading it from the environment. For example, `.resource_from_env(false)` and `.host_name(None)`, keeping the defaults unchanged for existing users.
- **A closed diagnostic path for init and storage errors:** a callback or an error return carrying a closed enum (`InvalidDir`, `QueueClamped`, `MetricsStorageUnavailable`, …), with no raw values; or an option that suppresses vigil's own stderr writes so the consumer reports through its own typed path.

## Acceptance

- With the options set, no record's resource carries a value the consumer didn't pass explicitly. A test sets a canary hostname and a canary `VIGIL_VCS_REVISION` and asserts neither appears.
- With the option set, `init` writes nothing to stderr for an invalid `VIGIL_DIR`, a clamped queue or unavailable metrics storage. Each surfaces as a closed diagnostic instead, and a stderr-capture test proves it.

---

# [Comment #1]() by [gerchowl]()

_Posted on December 3, 2026 at 03:21 PM_

The same review (2026-12-03) found more stderr paths that echo raw values, beyond the three in the issue body. Please include them in this issue's scope, so the closed diagnostic path covers vigil's whole lifetime, not just `init`.

**At init / layer construction:**
- `src/init.rs` ~l.1034–1041 (`Config::layer`): reads the filter variable (`RUST_LOG`, or the `filter_env` name) and prints `vigil: invalid {filter_env}={value:?}: {error}`. No setter disables the read; `filter_env` only renames it.
- `src/init.rs` ~l.1305 and ~l.1464–1497: the numeric `VIGIL_*` settings (`*MAX_BYTES`, `*MAX_SEGMENTS`, `*MAX_TOTAL_BYTES`, `*RETENTION_DAYS`, `VIGIL_METRICS_INTERVAL`) print `invalid {key}={value:?}`.

**At run time and shutdown:**
- `src/rotate.rs` ~l.1045 and ~l.1119: print the state-directory path.
- `src/init.rs` ~l.1586: `runtime {signal} export failed: {error}`.
- `src/audit/sink.rs` ~l.1131 (`impl Drop for Sink`): `vigil audit: best-effort checkpoint failed: {error}`.

**Additional acceptance:**
- An option disables reading the filter env var entirely, with the filter passed explicitly instead.
- Every path above surfaces as a closed diagnostic (enum, no raw values) when the option is set.
- A stderr-capture test spans init, run time (a rotation-limit miss, an export failure) and shutdown (sink drop), with canaries in `RUST_LOG`, the numeric `VIGIL_*` vars and the state path.


---

# [Comment #2]() by [gerchowl]()

_Posted on December 3, 2026 at 03:24 PM_

One more from the same review: **automatic span metadata**. `src/trace_pipeline.rs` ~l.135–139 builds the tracing-opentelemetry layer with `.with_threads(true)` (exports `thread.name`, any string a process sets) and `.with_location(true)` (exports `code.filepath`, a build path that can contain a username). Neither passes through the consumer's typed field registry, so a thread named with a protected value leaks via an otherwise legitimate span.

Requested: builder options to turn both off (or to supply a validator), defaults unchanged; acceptance: with the options set, a span executed on a thread named with a canary, built from a path containing a canary, exports neither.


---

# [Comment #3]() by [gerchowl]()

_Posted on December 3, 2026 at 03:36 PM_

Two more stderr paths from the next review round (2026-12-03), same class:

- `src/rotate.rs` ~l.339 / l.367–374: the slow-lock warning prints the state-directory path (`path.display()`).
- `src/metric_identity.rs` ~l.175 / l.196: prints consumer-declared metric names and scopes.

Also for completeness, constant or count-only stderr lines that break a consumer's "stderr is empty" guarantee: `init.rs` ~l.558–614 (shutdown summaries), ~l.967, `metrics.rs` ~l.117/214, `lifecycle.rs` ~l.625/635, `audit/sink.rs` ~l.842. The closed-diagnostic option should route these too, or document them as value-free.


