# Upstream tracking

Fork of [sippulse/tfps](https://github.com/sippulse/tfps). Checked weekly, Tuesdays 08:00 Europe/London.
Versioning: major.minor follows upstream (0.3); the release tag's patch number goes up on every release of this fork. Set `version` in `Cargo.toml` (and `Cargo.lock`) to match before tagging.

Status: **merged** / **pending** (needs a decision or a manual port) / **skipped**.

## Check of 2026-12-17

Fork merge-base with upstream: `0296a50` (upstream v0.3.1). Upstream is 10 commits ahead, all from Norm Brandinger.

| Upstream commit | Type | Summary | Status |
|---|---|---|---|
| `d7f5a31` (PR #13) | fix | Capture outgoing frames, so a softswitch on this host is seen answering and failed-auth blocking can fire (issue #12) | **merged** (release v0.3.6). `main.rs` conflict resolved by keeping the HEP input listener and the 50 ms wake-up when HEP is on. Local changes to upstream `capture.rs`: outgoing tap is read every 64 incoming frames and held at most 100 ms for ordering (no starvation or buffer overflow under flood), and waiting uses `poll` via `rustix` instead of 2 ms sleeps |
| `18609bc` (PR #15) | feature | XDP drops become visible to the sensor that dropped them (`drops.rs`, ring buffer events, `stats` additions) | **ported** (PR #12, release v0.3.6): the daemon side applied cleanly; the `tfps_ctl` side is re-done in `tfps::ctl` (`dropped_docs`, `with_drops`, `still_sending`). The eBPF program was not compiled or loaded at the time of the port. On 2026-12-28 it compiled with clang 18 and passed the verifier on kernel 6.8; it has not been attached to an interface or tested with traffic, so that still needs a real host |
| `535e09c`, `d024d73`, `ab16b97`, `6820323`, `c88f048` (PR #14) | feature | Forward SIP as HEP v3 to a collector, with auth and `--hep-transport` | **merged** (PR #11): upstream's `hep.rs` is `hep_forward.rs` here, since our `hep.rs` is the HEP input. Its checkpoint counters are `hepfwd_sent/dropped/failed`, because `hep_dropped` is already our input counter |

### Open findings to raise upstream (XDP drops, `18609bc`)

Found by review of the port, in code this fork keeps identical to upstream (`ebpf/tfps_xdp.c`, the ledger design). Not fixed at the time of the port, because the C program could not be compiled or loaded in the environment used.

- A failed insert into `drop_windows` returns a count of 1 and reports an event for every packet, so the sampling cap is lost under map exhaustion and the total for that source reads far too low while looking exact.
- The per-source count is read separately from the atomic increment instead of using the increment's returned value, so concurrent CPUs can deliver counts out of order. (The daemon now tolerates out-of-order events.)
- A late event from before an LRU eviction can be counted again after the map entry is recreated.
