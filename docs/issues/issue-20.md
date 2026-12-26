---
type: issue
state: open
created: 2026-10-09T14:07:47Z
updated: 2026-12-26T06:54:14Z
author: renovate[bot]
author_url: https://github.com/renovate[bot]
url: https://github.com/vig-os/vigil/issues/20
comments: 0
labels: none
assignees: none
milestone: none
projects: none
parent: none
children: none
synced: 2026-12-26T08:15:34.859Z
---

# [Issue 20]: [Dependency Dashboard](https://github.com/vig-os/vigil/issues/20)

This issue lists Renovate updates and detected dependencies. Read the [Dependency Dashboard](https://docs.renovatebot.com/key-concepts/dashboard/) docs to learn more.<br>[View this repository on the Mend.io Web Portal](https://developer.mend.io/github/vig-os/vigil).

## Rate-Limited

The following updates are currently rate-limited. To force their creation now, click on a checkbox below.

 - [ ] <!-- unlimit-branch=renovate/blake3-1.x-lockfile -->build(cargo): update rust crate blake3 to v1.8.9
 - [ ] <!-- unlimit-branch=renovate/proc-macro2-1.x-lockfile -->build(cargo): update rust crate proc-macro2 to v1.0.109
 - [ ] <!-- unlimit-branch=renovate/rustix-1.x-lockfile -->build(cargo): update rust crate rustix to v1.1.7
 - [ ] <!-- unlimit-branch=renovate/serde-monorepo -->build(cargo): update rust crate serde to v1.0.230
 - [ ] <!-- unlimit-branch=renovate/zeroize-1.x-lockfile -->build(cargo): update rust crate zeroize to v1.9.2
 - [ ] <!-- unlimit-branch=renovate/tokio-tracing-monorepo -->build(cargo): update tokio-tracing monorepo (`tracing`, `tracing-core`, `tracing-subscriber`)
 - [ ] <!-- unlimit-branch=renovate/syn-3.x -->build(cargo): update rust crate syn to v3
 - [ ] <!-- create-all-rate-limited-prs -->🔐 **Create all rate-limited PRs at once** 🔐

## Open

The following updates have all been created. To force a retry/rebase of any, click on a checkbox below.

 - [ ] <!-- rebase-branch=renovate/actions-create-github-app-token-digest -->[chore(deps): update actions/create-github-app-token digest to acaece7](../pull/162)
 - [ ] <!-- rebase-branch=renovate/opentelemetry-rust-monorepo -->[build(cargo): update opentelemetry-rust monorepo to v0.33.1](../pull/94) (`opentelemetry`, `opentelemetry-appender-tracing`, `opentelemetry-proto`, `opentelemetry_sdk`)
 - [ ] <!-- rebase-branch=renovate/flate2-1.x-lockfile -->[build(cargo): update rust crate flate2 to v1.1.11](../pull/217)
 - [ ] <!-- rebase-branch=renovate/log-0.x-lockfile -->[build(cargo): update rust crate log to v0.4.35](../pull/170)
 - [ ] <!-- rebase-branch=renovate/serde_json-1.x-lockfile -->[build(cargo): update rust crate serde_json to v1.0.157](../pull/95)
 - [ ] <!-- rebase-branch=renovate/base64-0.x -->[build(cargo): update rust crate base64 to 0.23](../pull/97)
 - [ ] <!-- rebase-branch=renovate/getrandom-0.x -->[build(cargo): update rust crate getrandom to 0.4](../pull/98)
 - [ ] <!-- rebase-branch=renovate/proptest-1.x-lockfile -->[build(cargo): update rust crate proptest to v1.12.0](../pull/101)
 - [ ] <!-- rebase-branch=renovate/ed25519-dalek-3.x -->[build(cargo): update rust crate ed25519-dalek to v3](../pull/102)
 - [ ] <!-- rebase-branch=renovate/lock-file-maintenance -->[build(cargo): lock file maintenance](../pull/104)
 - [ ] <!-- rebase-all-open-prs -->**Click on this checkbox to rebase all open PRs at once**

## Detected Dependencies

<details><summary>cargo (1)</summary>
<blockquote>

<details><summary>Cargo.toml (25)</summary>

 - `getrandom 0.3` → [Updates: `0.4`]
 - `base64 0.22` → [Updates: `0.23`]
 - `blake3 1` → [Updates: `lock file @ 1.8.9`]
 - `ed25519-dalek 2` → [Updates: `3`]
 - `zeroize 1` → [Updates: `lock file @ 1.9.2`]
 - `opentelemetry 0.33` → [Updates: `lock file @ 0.33.1`]
 - `opentelemetry_sdk 0.33` → [Updates: `lock file @ 0.33.1`]
 - `opentelemetry-proto 0.33` → [Updates: `lock file @ 0.33.1`]
 - `serde 1` → [Updates: `lock file @ 1.0.230`]
 - `serde_json 1` → [Updates: `lock file @ 1.0.157`]
 - `rustix 1.1.5` → [Updates: `lock file @ 1.1.7`]
 - `opentelemetry-appender-tracing 0.33` → [Updates: `lock file @ 0.33.1`]
 - `tracing-opentelemetry 0.34`
 - `tracing 0.1` → [Updates: `lock file @ 0.1.45`]
 - `tracing-core 0.1` → [Updates: `lock file @ 0.1.37`]
 - `tracing-subscriber 0.3` → [Updates: `lock file @ 0.3.24`]
 - `tracing-log 0.2`
 - `rustix 1.1.5` → [Updates: `lock file @ 1.1.7`]
 - `allocation-counter 0.8.1`
 - `flate2 1` → [Updates: `lock file @ 1.1.11`]
 - `criterion 0.8.2`
 - `proptest 1` → [Updates: `lock file @ 1.12.0`]
 - `log 0.4` → [Updates: `lock file @ 0.4.35`]
 - `syn 2` → [Updates: `3`]
 - `proc-macro2 1` → [Updates: `lock file @ 1.0.109`]

</details>

</blockquote>
</details>

<details><summary>github-actions (6)</summary>
<blockquote>

<details><summary>.github/workflows/ci-extension.yml (8)</summary>

 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`

</details>

<details><summary>.github/workflows/prepare-release-extension.yml (4)</summary>

 - `actions/create-github-app-token v3@bcd2ba49218906704ab6c1aa796996da409d3eb1` → [Updates: `v3`]
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `vig-os/commit-action v0.3.3@7ba7e1ae17547813e708d4cc6a771a09f978f724`
 - `ubuntu 26.04`

</details>

<details><summary>.github/workflows/publish-release-extension.yml (2)</summary>

 - `ubuntu 26.04`
 - `ubuntu 26.04`

</details>

<details><summary>.github/workflows/release-extension.yml (1)</summary>

 - `ubuntu 26.04`

</details>

<details><summary>.github/workflows/semver-labels.yml (2)</summary>

 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `ubuntu 26.04`

</details>

<details><summary>.github/workflows/supply-chain.yml (2)</summary>

 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`
 - `actions/checkout v7.0.1@3d3c42e5aac5ba805825da76410c181273ba90b1`

</details>

</blockquote>
</details>

---

- [ ] <!-- manual job -->Check this box to trigger a request for Renovate to run again on this repository
> [!IMPORTANT]
Mend-hosted Renovate will be moving to a proxy for Maven Central in early 2027.
>
>Learn more [about why we're making the change, and the dates we're currently targeting in the announcement thread](https://redirect.github.com/renovatebot/renovate/discussions/48599).
<hr>

