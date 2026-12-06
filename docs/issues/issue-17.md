---
type: issue
state: open
created: 2026-10-09T13:22:12Z
updated: 2026-12-06T00:04:59Z
author: gerchowl
author_url: https://github.com/gerchowl
url: https://github.com/vig-os/vigil/issues/17
comments: 2
labels: chore, area:ci, priority:medium, effort:small, semver:minor
assignees: none
milestone: 1.0.0 — stable
projects: none
parent: none
children: none
synced: 2026-12-06T09:58:41.928Z
---

# [Issue 17]: [chore: first crates.io release](https://github.com/vig-os/vigil/issues/17)

Through the devkit release train. Needs the `crates-io` environment and `CARGO_REGISTRY_TOKEN` declared in vig-os/org-config (deliberately deferred in #327 until the first release).
---

# [Comment #1]() by [gerchowl]()

_Posted on October 10, 2026 at 10:19 PM_

Moved to 1.0.0: owner decision (2026-10-11), no public 0.x. This issue covers **release-train preparation** only: request the crates.io environment and token via org-config, `cargo publish --dry-run` green with **no git dependencies**, version set by the train. The human approves the release PR to main and the publish.

---

# [Comment #2]() by [gerchowl]()

_Posted on December 6, 2026 at 12:04 AM_

Consumer-side note for this release, from vig-os/devkit#2115: vigil is one of the shared libraries several repos depend on. Consumers already pin tags (crank uses `tag = "0.2.0"`), which is what keeps vigil's commit rate from forcing a full dependency rebuild on every consumer.

A crates.io release completes that: Renovate then bumps vigil in each consumer's grouped weekly update (vig-os/devkit#2110), and crane caches it like any registry crate. Please keep a steady tag cadence until then; consumers pinned to an old tag is the intended state, not a problem.


