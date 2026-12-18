# Upstream tracking

Fork of [sippulse/tfps](https://github.com/sippulse/tfps). Checked weekly, Tuesdays 08:00 Europe/London.
Versioning: major.minor follows upstream (0.3); the release tag's patch number goes up on every release of this fork.

Status: **merged** / **pending** (needs a decision or a manual port) / **skipped**.

## Check of 2026-12-17

Fork merge-base with upstream: `0296a50` (upstream v0.3.1). Upstream is 10 commits ahead, all from Norm Brandinger.

| Upstream commit | Type | Summary | Status |
|---|---|---|---|
| `d7f5a31` (PR #13) | fix | Capture outgoing frames, so a softswitch on this host is seen answering and failed-auth blocking can fire (issue #12) | **merged** (release v0.3.6). `main.rs` conflict resolved by keeping the HEP input listener and the 50 ms wake-up when HEP is on. Local changes to upstream `capture.rs`: outgoing tap is read every 64 incoming frames and held at most 100 ms for ordering (no starvation or buffer overflow under flood), and waiting uses `poll` via `rustix` instead of 2 ms sleeps |
| `18609bc` (PR #15) | feature | XDP drops become visible to the sensor that dropped them (`drops.rs`, ring buffer events, `stats` additions) | **pending**: conflicts with our `tfps_ctl` refactor into `tfps::ctl` and `stats --json`; needs a manual port |
| `535e09c`, `d024d73`, `ab16b97`, `6820323`, `c88f048` (PR #14) | feature | Forward SIP as HEP v3 to a collector, with auth and `--hep-transport` | **ported** (PR for review): upstream's `hep.rs` is `hep_forward.rs` here, since our `hep.rs` is the HEP input. Its checkpoint counters are `hepfwd_sent/dropped/failed`, because `hep_dropped` is already our input counter |
