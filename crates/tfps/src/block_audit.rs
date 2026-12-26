//! What keeps the record of blocks bounded: a source is written once per block and not once
//! per packet, and a flood of distinct (spoofed) sources cannot grow the database or stall
//! the packet loop.
//!
//! Pure state, no clock and no I/O, so every rule here can be tested.

use std::collections::HashMap;
use std::net::Ipv4Addr;

/// Sources remembered at most: what the kernel's own block map holds (`MAX_BLOCKED` in
/// `ebpf/tfps_xdp.c`).
pub const MAX_BLOCKED: usize = 65_536;

/// Live blocks at which the operator is told a map of `capacity` is filling up: 80%.
///
/// Not closer to full, because the kernel's LRU starts evicting before every entry is used:
/// each CPU keeps up to 128 free ones to itself, 12% of our own map on a 64-core host.
pub fn alarm_at(capacity: usize) -> usize {
    (capacity / 5 * 4).max(1)
}

/// Rows that can be written back to back. A busy hour of real scanners is well inside it,
/// and all of them together cost the packet loop some tens of milliseconds.
const ROW_BURST: u32 = 600;

/// Rows a second after that: 86,400 a day, against the few hundred to few thousand sources
/// a public SIP port sees.
const ROWS_PER_SEC: u32 = 1;

/// Which sources this process blocked, and for what, so a packet from a source that is
/// already blocked is not treated as a new block.
///
/// Such packets are ordinary: those queued when the block was placed, the server's
/// remaining answers, and anything XDP does not drop (SIP mirrored over HEP from a port it
/// does not cover).
#[derive(Debug, Default)]
pub struct Recorded {
    /// Two generations: when `recent` fills up it becomes `old` and the previous `old` is
    /// forgotten. Memory is bounded, with no sweep on the packet path; forgetting costs one
    /// extra row.
    recent: HashMap<Ipv4Addr, Vec<String>>,
    old: HashMap<Ipv4Addr, Vec<String>>,
}

impl Recorded {
    /// Has `ip` been blocked for `kind`, and is that block still in force? `live` asks the
    /// block map, and only when there is something to ask about.
    ///
    /// The map has the last word: a block that expired, was lifted by hand or was evicted
    /// is over, and the next offence is a new one to place and record.
    pub fn covers(&mut self, ip: Ipv4Addr, kind: &str, live: impl FnOnce() -> bool) -> bool {
        let Some(kinds) = self.recent.get(&ip).or_else(|| self.old.get(&ip)) else {
            return false;
        };
        let known = kinds.iter().any(|k| k == kind);
        if live() {
            return known;
        }
        self.recent.remove(&ip);
        self.old.remove(&ip);
        false
    }

    /// `ip` was just blocked for `kind`.
    pub fn note(&mut self, ip: Ipv4Addr, kind: &str) {
        if self.recent.len() >= MAX_BLOCKED / 2 && !self.recent.contains_key(&ip) {
            self.old = std::mem::take(&mut self.recent);
        }
        let earlier = self.old.remove(&ip).unwrap_or_default();
        let kinds = self.recent.entry(ip).or_insert(earlier);
        if !kinds.iter().any(|k| k == kind) {
            kinds.push(kind.to_string());
        }
    }
}

/// How many audit rows may be written now: a token bucket.
#[derive(Debug, Clone, Copy)]
pub struct RowBudget {
    left: u32,
    at: u32,
    /// Rows refused since start.
    pub suppressed: u64,
}

impl Default for RowBudget {
    fn default() -> Self {
        Self {
            left: ROW_BURST,
            at: 0,
            suppressed: 0,
        }
    }
}

impl RowBudget {
    /// Takes one row at wall-clock second `now`; `false`, and counted, when there is none.
    pub fn take(&mut self, now: u32) -> bool {
        let earned = now.saturating_sub(self.at).saturating_mul(ROWS_PER_SEC);
        self.left = self.left.saturating_add(earned).min(ROW_BURST);
        self.at = now; // also when the clock stepped back, or no row would be earned again
        if self.left == 0 {
            self.suppressed = self.suppressed.saturating_add(1);
            return false;
        }
        self.left -= 1;
        true
    }
}

/// The alarm for a block map that is filling up, once each time it does.
pub fn capacity_alarm(live: usize, capacity: usize, alarmed: &mut bool) -> Option<String> {
    let was = std::mem::replace(alarmed, live >= alarm_at(capacity));
    (*alarmed && !was).then(|| {
        format!(
            "ALARM: {live} sources are blocked and the block map holds {capacity}. Once it is \
             full, blocks are lost: the kernel silently lifts the least recently matched, or \
             refuses new ones if the map (a shared one) is not an LRU. A \
             flood of spoofed sources does this; `--no-enforce-one-way` keeps such evidence \
             report-only."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    #[test]
    fn a_block_in_force_covers_only_its_own_reasons() {
        let mut r = Recorded::default();
        assert!(!r.covers(IP, "scanner", || true), "never blocked by us");
        r.note(IP, "scanner");
        assert!(r.covers(IP, "scanner", || true));
        assert!(!r.covers(IP, "auth-failed", || true));
        r.note(IP, "auth-failed");
        assert!(r.covers(IP, "scanner", || true), "alternating adds nothing");
        assert!(r.covers(IP, "auth-failed", || true));
    }

    #[test]
    fn a_block_that_ended_is_forgotten() {
        let mut r = Recorded::default();
        r.note(IP, "scanner");
        r.note(IP, "injection");
        assert!(!r.covers(IP, "scanner", || false), "expired or unbanned");
        r.note(IP, "scanner");
        assert!(
            !r.covers(IP, "injection", || true),
            "the new block starts afresh"
        );
    }

    #[test]
    fn the_memory_is_bounded() {
        let mut r = Recorded::default();
        for i in 0..200_000u32 {
            r.note(Ipv4Addr::from(i), "scanner");
        }
        assert!(r.recent.len() + r.old.len() <= MAX_BLOCKED);
        assert!(r.covers(Ipv4Addr::from(199_999), "scanner", || true));
        assert!(!r.covers(Ipv4Addr::from(0), "scanner", || true));
    }

    #[test]
    fn a_flood_is_cut_to_the_steady_rate_and_counted() {
        let mut b = RowBudget::default();
        let taken = (0..100_000).filter(|i| b.take(1000 + i / 1000)).count();
        assert_eq!(taken as u32, ROW_BURST + 99 * ROWS_PER_SEC);
        assert_eq!(b.suppressed, 100_000 - taken as u64);
        // It recovers, and a clock that steps back does not wedge it.
        assert!(b.take(5000));
        for _ in 0..ROW_BURST {
            b.take(10);
        }
        assert!(!b.take(10));
        assert!(b.take(11));
    }

    #[test]
    fn the_capacity_alarm_is_said_once_each_time_the_map_fills() {
        let mut on = false;
        // Our own map, then a shared one of another size.
        for (capacity, at) in [(MAX_BLOCKED, 52_428), (1_000, 800)] {
            assert_eq!(alarm_at(capacity), at);
            assert!(capacity_alarm(at - 1, capacity, &mut on).is_none());
            let said = capacity_alarm(at, capacity, &mut on).expect("alarm");
            assert!(said.contains(&format!("holds {capacity}.")), "{said}");
            assert!(capacity_alarm(capacity, capacity, &mut on).is_none());
            assert!(capacity_alarm(0, capacity, &mut on).is_none());
        }
    }
}
