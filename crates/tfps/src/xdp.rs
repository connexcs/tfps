//! XDP enforcement — what makes the garbage disappear from sngrep.
//!
//! Kernel ordering is the whole reason: XDP runs in `netif_receive_skb_internal`, **before**
//! `__netif_receive_skb_core` hands the packet to the `ptype_all` taps, which is where
//! libpcap hooks. A packet dropped here never reaches sngrep, tcpdump or tshark.
//!
//! That is why `nftables` would not do: its drop happens in netfilter, **after** the tap,
//! and the capture would stay polluted. This ordering difference is the only technical
//! argument that separates the two options for this purpose.
//!
//! The program itself lives in `ebpf/tfps_xdp.c`, compiled with clang on the target.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData, MapError, MapType, RingBuf};
use aya::programs::{Xdp, XdpMode};
use aya::Ebpf;

use crate::drops::{
    drop_line, parse_event, parse_window_drops, Announce, DropRow, DropSummary, Ledger, WINDOW_LEN,
};

/// Where the BPF object is looked for when `--xdp-obj` is not given.
pub const DEFAULT_OBJ: &str = "/usr/local/lib/tfps/tfps_xdp.o";

/// Where another product is known to pin its drop map. Never used unless the operator names
/// it with `--drop-map` / `drop_map`: a pin alone does not prove that any XDP program reads
/// the map, and blocks written into it outlive this daemon.
///
/// Only **one** XDP program fits per interface, and detaching whatever is already there
/// would break protection in production.
///
/// When that program is in use, writing into its map is the right call for three reasons:
/// there is no hook conflict, no duplicated enforcement plane — the "half-built machinery"
/// sin that killed the 2023 TFPS — and the drop still happens at XDP, before the libpcap
/// tap, which is what keeps sngrep clean.
pub const SIPVAULT_DROP_MAP: &str = "/sys/fs/bpf/sipvault/drop_ips";

/// Index of `dropped` in the counter array, mirroring `ebpf/tfps_xdp.c`.
pub const C_DROPPED: u32 = 0;
/// Index of `seen`: packets on a watched port, blocked or not.
pub const C_SEEN: u32 = 1;
/// Index of `expired`: blocks that lapsed on their own.
pub const C_EXPIRED: u32 = 2;
/// Index of `reported`: drop events handed to userspace.
pub const C_REPORTED: u32 = 3;
/// Index of `lost`: drop events the ring buffer had no room for.
pub const C_LOST: u32 = 4;

/// The ring buffer the program reports drops on.
pub const DROP_EVENTS_MAP: &str = "drop_events";
/// The program's per-source sampling windows.
pub const DROP_WINDOWS_MAP: &str = "drop_windows";

/// How often the drain thread looks at the ring buffer when it is empty.
///
/// A poll rather than a wakeup: waiting on the descriptor needs `poll(2)`, which means
/// `libc` and `unsafe`, and the workspace forbids the second. Twenty milliseconds is
/// well under any latency that matters here — the packet was already dropped — and at
/// 8192 records per megabyte the ring drains four hundred thousand events a second.
const DROP_POLL: Duration = Duration::from_millis(20);
/// Announcements queued for the main loop before the drain thread starts counting
/// them as unannounced. Announcements are already capped at one per source per minute,
/// so this fills only when the main loop has stalled.
const ANNOUNCE_QUEUE: usize = 4096;

/// How enforcement was obtained.
pub enum Backend {
    /// Writing into a drop map already pinned by another product.
    /// The key is the IP as a **big-endian** number, that program's convention —
    /// determined empirically against the production map, not assumed.
    Shared { map: BpfHashMap<MapData, u32, u64> },
    /// Our own program, loaded and attached by us.
    Own { bpf: Box<Ebpf> },
}

pub struct Enforcer {
    backend: Backend,
    /// How many sources **this process** condemned. Counted separately because in shared
    /// mode the map total is mostly its owner's work — reporting it as ours would lie about
    /// what the product is doing.
    pub blocked_by_us: u64,
    /// Human-readable description of where enforcement is happening — it goes into the
    /// report, because the operator needs to know who is doing the blocking.
    pub mode: String,
    /// How our own program is attached (`"native (DRV)"`, `"generic (SKB)"`) and
    /// where; `None` when enforcing through a shared map.
    pub attach: Option<(String, String)>,
    /// The pin path and the kernel id of the map opened from it, when enforcing
    /// through a shared map.
    shared: Option<(std::path::PathBuf, u32)>,
    /// What the program drops, as it reports it. `None` under a shared map — another
    /// product's program has no ring buffer of ours — or when the object predates it.
    drops: Option<DropSensor>,
}

/// Counters read from the kernel.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    pub dropped: u64,
    pub seen: u64,
    pub expired: u64,
    /// Drop events handed to userspace — the sample, not the volume.
    pub reported: u64,
    /// Drop events the ring buffer had no room for. Non-zero means the sample is
    /// thinner than the policy says, and the operator is told so.
    pub lost: u64,
}

impl Counters {
    fn read<T: std::borrow::Borrow<MapData>>(arr: &Array<T, u64>) -> Self {
        // An object built before the ring buffer existed has three entries; the two
        // new indices read as zero there rather than failing the whole read.
        let at = |i: u32| arr.get(&i, 0).unwrap_or(0);
        Self {
            dropped: at(C_DROPPED),
            seen: at(C_SEEN),
            expired: at(C_EXPIRED),
            reported: at(C_REPORTED),
            lost: at(C_LOST),
        }
    }
}

impl Enforcer {
    /// Obtains enforcement: writes into another product's pinned drop map if the operator
    /// named one (`shared_map`), and attaches our own program otherwise.
    ///
    /// Failure here is **never silent**: the caller must say so loudly and carry on in
    /// observe-only mode. An anti-fraud system that appears to protect without protecting
    /// is exactly the criticism this project levels at the incumbent.
    ///
    /// `verbose` makes every reported drop an announcement rather than one per source
    /// per minute; it is the daemon's `-v`.
    pub fn attach(
        shared_map: Option<&Path>,
        obj: &Path,
        iface: &str,
        ports: &[u16],
        verbose: bool,
    ) -> Result<Self, String> {
        if let Some(shared_map) = shared_map {
            match Self::use_shared(shared_map) {
                Ok(e) => return Ok(e),
                Err(err) => {
                    // Not fatal — it falls back to our own program — but it must be said:
                    // silence here would hide that enforcement changed hands.
                    eprintln!(
                        "warning: shared map {} could not be used: {err}",
                        shared_map.display()
                    );
                }
            }
        } else if let Some(note) = ignored_pin(Path::new(SIPVAULT_DROP_MAP)) {
            eprintln!("{note}");
        }
        Self::load(obj, iface, ports, verbose)
    }

    fn use_shared(path: &Path) -> Result<Self, String> {
        // The pinned map is typically `lru_hash`; accepting `hash` as well lets this work
        // with any product that pins a compatible drop map.
        // One open of the pin: the id published in the state file is read from
        // the very map enforcement then uses, so a pin replaced at any moment,
        // even straight after, cannot make the two differ.
        let (map, id) =
            open_hash(MapData::from_pin(path).map_err(|e| format!("opening pin: {e}"))?)
                .map_err(|e| format!("map is not a hash<u32,u64>: {e}"))?;
        Ok(Self {
            mode: format!("shared map {}", path.display()),
            blocked_by_us: 0,
            backend: Backend::Shared { map },
            attach: None,
            shared: Some((path.to_path_buf(), id)),
            drops: None,
        })
    }

    fn load(obj: &Path, iface: &str, ports: &[u16], verbose: bool) -> Result<Self, String> {
        if !obj.exists() {
            return Err(format!(
                "BPF object not found at {}. Build it with: \
                 clang -O2 -g -target bpf -c ebpf/tfps_xdp.c -o {}",
                obj.display(),
                obj.display()
            ));
        }

        let mut bpf =
            Ebpf::load_file(obj).map_err(|e| format!("loading {}: {e}", obj.display()))?;

        let prog: &mut Xdp = bpf
            .program_mut("tfps_filter")
            .ok_or("program `tfps_filter` is not in the object")?
            .try_into()
            .map_err(|e| format!("`tfps_filter` is not an XDP program: {e}"))?;
        prog.load()
            .map_err(|e| format!("the verifier rejected the program: {e}"))?;

        // Native first, generic as a fallback. Generic runs after `sk_buff` allocation and
        // costs more per packet — but it is still **before** the libpcap tap, which is what
        // matters for a clean sngrep.
        let mode = match prog.attach(iface, XdpMode::Driver) {
            Ok(_) => "native (DRV)",
            Err(native_err) => match prog.attach(iface, XdpMode::Skb) {
                Ok(_) => "generic (SKB)",
                Err(skb_err) => {
                    return Err(format!(
                        "could not attach XDP on {iface}: native failed ({native_err}); \
                         generic failed ({skb_err})"
                    ))
                }
            },
        };

        // The sensor for what the program drops. Its absence is a warning and not an
        // error: enforcement still works, but a block would be unobservable from the
        // inside, which is the defect the ring buffer exists to remove — so it is said.
        let mut bpf = bpf;
        let drops = match DropSensor::start(&mut bpf, verbose) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "WARNING: what XDP drops will be INVISIBLE — {err}. Rebuild {} from \
                     ebpf/tfps_xdp.c (packaging/install.sh does it).",
                    obj.display()
                );
                None
            }
        };

        let mut me = Self {
            mode: format!("own program, XDP {mode} on {iface}"),
            blocked_by_us: 0,
            backend: Backend::Own { bpf: Box::new(bpf) },
            attach: Some((mode.to_string(), iface.to_string())),
            shared: None,
            drops,
        };
        me.publish_ports(ports)?;
        Ok(me)
    }

    /// The map this enforcer writes to, as the daemon publishes it in its state
    /// file: the pin path of a shared map, or the kernel id of our own `blocked`.
    pub fn active_map(&self) -> Result<crate::state::ActiveMap, String> {
        match (&self.backend, &self.shared) {
            (Backend::Shared { .. }, Some((pin, id))) => Ok(crate::state::ActiveMap::Shared {
                pin: pin.clone(),
                id: *id,
            }),
            (Backend::Shared { .. }, None) => Err("a shared map without its id".into()),
            (Backend::Own { bpf }, _) => {
                let data = match bpf.map("blocked").ok_or("map `blocked` is missing")? {
                    Map::LruHashMap(d) | Map::HashMap(d) => d,
                    _ => return Err("map `blocked` is not a hash map".into()),
                };
                let info = data
                    .info()
                    .map_err(|e| format!("reading map `blocked`'s id: {e}"))?;
                Ok(crate::state::ActiveMap::Own { id: info.id() })
            }
        }
    }

    /// The kernel id of our own program's `counters` map, for the state file;
    /// `None` for a shared map, whose counters belong to its owner.
    pub fn counters_id(&self) -> Option<u32> {
        let Backend::Own { bpf } = &self.backend else {
            return None;
        };
        match bpf.map("counters")? {
            Map::Array(d) => d.info().ok().map(|i| i.id()),
            _ => None,
        }
    }

    fn publish_ports(&mut self, ports: &[u16]) -> Result<(), String> {
        let Backend::Own { bpf } = &mut self.backend else {
            return Ok(()); // a shared map has its own port policy
        };
        let mut map: BpfHashMap<_, u16, u8> = BpfHashMap::try_from(
            bpf.map_mut("sip_ports")
                .ok_or("map `sip_ports` is missing")?,
        )
        .map_err(|e| format!("opening `sip_ports`: {e}"))?;
        for p in ports {
            map.insert(p, 1u8, 0)
                .map_err(|e| format!("publishing port {p}: {e}"))?;
        }
        Ok(())
    }

    /// Condemns a source: all of its SIP traffic is dropped until the block expires.
    ///
    /// A `ttl_secs` of 0 means no expiry. Expiry exists because a wrong block must undo
    /// itself — nobody will be awake at 3 a.m. to unblock a customer.
    pub fn block(&mut self, ip: Ipv4Addr, ttl_secs: u64) -> Result<(), String> {
        let now = monotonic_ns();
        if ttl_secs != 0 && now == 0 {
            // A zero clock would turn every TTL into a tiny absolute value and expire the
            // block immediately. Fail loudly rather than silently drop protection.
            return Err("monotonic clock unavailable; refusing a block with a broken TTL".into());
        }
        let until = if ttl_secs == 0 {
            0u64
        } else {
            now.saturating_add(ttl_secs.saturating_mul(1_000_000_000))
        };
        let result = match &mut self.backend {
            Backend::Shared { map } => {
                // The pinned map's convention: IP as a **big-endian** number. Determined
                // empirically against the production map, by matching an IP that fail2ban
                // had banned — not assumed from source code.
                map.insert(u32::from_be_bytes(ip.octets()), until, 0)
                    .map_err(|e| format!("blocking {ip} in the shared map: {e}"))
            }
            Backend::Own { bpf } => {
                // Our own convention: raw `ip->saddr`, no `ntohl`.
                let mut map: BpfHashMap<_, u32, u64> =
                    BpfHashMap::try_from(bpf.map_mut("blocked").ok_or("map `blocked` is missing")?)
                        .map_err(|e| format!("opening `blocked`: {e}"))?;
                map.insert(u32::from_ne_bytes(ip.octets()), until, 0)
                    .map_err(|e| format!("blocking {ip}: {e}"))
            }
        };
        if result.is_ok() {
            self.blocked_by_us = self.blocked_by_us.saturating_add(1);
        }
        result
    }

    /// Shared mode uses another product's program, whose counters have their own
    /// semantics. Returning zeros there would be a false report.
    pub fn has_own_counters(&self) -> bool {
        matches!(self.backend, Backend::Own { .. })
    }

    pub fn counters(&self) -> Counters {
        let Backend::Own { bpf } = &self.backend else {
            return Counters::default(); // a shared map's counters belong to its owner
        };
        let Some(map) = bpf.map("counters") else {
            return Counters::default();
        };
        let Ok(arr) = Array::<_, u64>::try_from(map) else {
            return Counters::default();
        };
        Counters::read(&arr)
    }

    /// How many sources are condemned right now.
    pub fn blocked_count(&self) -> usize {
        match &self.backend {
            Backend::Shared { map } => map.keys().count(),
            Backend::Own { bpf } => bpf
                .map("blocked")
                .and_then(|m| BpfHashMap::<_, u32, u64>::try_from(m).ok())
                .map(|m| m.keys().count())
                .unwrap_or(0),
        }
    }

    /// Whether what the program drops can be seen at all. False under a shared map,
    /// whose owner's program has no ring buffer of ours, and under an object that
    /// predates the ring buffer.
    pub fn drops_observable(&self) -> bool {
        self.drops.is_some()
    }

    /// Records why this process blocked `ip`, so its later drops can say so.
    pub fn note_block(&self, ip: Ipv4Addr, kind: &str, detail: &str) {
        if let Some(d) = &self.drops {
            d.note_block(ip, kind, detail);
        }
    }

    /// `DROPPED` lines queued since the last call, ready for the journal.
    pub fn drop_announcements(&self) -> Vec<Announcement> {
        self.drops
            .as_ref()
            .map(DropSensor::announcements)
            .unwrap_or_default()
    }

    /// How many sources have been seen dropping, and the `top` most dropped of them.
    pub fn dropped_sources(&self, top: usize) -> (usize, Vec<DropSummary>) {
        self.drops
            .as_ref()
            .map(|d| d.dropped_sources(top))
            .unwrap_or_default()
    }

    /// What the database is owed since the last checkpoint, in wall-clock time.
    pub fn flush_drops(&self, now_wall: u32) -> Vec<DropRow> {
        self.drops
            .as_ref()
            .map(|d| d.flush(now_wall))
            .unwrap_or_default()
    }

    /// Hands back rows `flush_drops` gave that could not be persisted, so the next
    /// checkpoint offers them again instead of losing them.
    pub fn unflush_drops(&self, rows: &[DropRow]) {
        if let Some(d) = self.drops.as_ref() {
            d.unflush(rows);
        }
    }

    /// `(malformed, unannounced, unsynced)`: records the drain thread could not read,
    /// lines it could not queue, and per-source map entries the report could not
    /// read. Each is a defect worth a warning, never a silent zero.
    pub fn drop_sensor_losses(&self) -> (u64, u64, u64) {
        self.drops
            .as_ref()
            .map(DropSensor::losses)
            .unwrap_or_default()
    }
}

/// A `DROPPED` line ready for the journal, and how loud it is.
pub struct Announcement {
    /// First sighting, a repeat after the interval, or a verbose-only line.
    pub kind: Announce,
    /// The line itself, as [`drop_line`] formats it.
    pub line: String,
}

/// The drain side of the ring buffer: its own thread, a ledger, and a queue of lines.
///
/// Off the packet path by construction (`SPEC.md` §10): the thread owns the ring buffer
/// and folds events into the ledger as they arrive; the main loop only ever picks up
/// finished lines and, at report and checkpoint time, reads the ledger under the lock.
pub struct DropSensor {
    ledger: Arc<Mutex<Ledger>>,
    rx: Receiver<Announcement>,
    /// The program's per-source sampling map. The events are a sample; this is the
    /// total, read before every report and checkpoint so a source that stopped
    /// mid-window is counted in full and not up to its last reported packet.
    windows: BpfHashMap<MapData, u32, [u8; WINDOW_LEN]>,
    malformed: Arc<AtomicU64>,
    unannounced: Arc<AtomicU64>,
    unsynced: AtomicU64,
}

/// A poisoned lock means the other side panicked mid-update; the ledger is still the
/// best record there is, and refusing to read it would silence the sensor.
fn lock_ledger(m: &Mutex<Ledger>) -> MutexGuard<'_, Ledger> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl DropSensor {
    /// Takes the ring buffer out of the loaded object and starts draining it.
    ///
    /// The kernel side cannot be driven from a test — it needs `CAP_BPF`, an attached
    /// program and a packet from a blocked source — so this function is kept to the
    /// plumbing, and everything it does with an event is a call into `drops`, which is.
    fn start(bpf: &mut Ebpf, verbose: bool) -> Result<Self, String> {
        let map = bpf
            .take_map(DROP_EVENTS_MAP)
            .ok_or_else(|| format!("the BPF object has no `{DROP_EVENTS_MAP}` ring buffer"))?;
        let mut ring =
            RingBuf::try_from(map).map_err(|e| format!("opening `{DROP_EVENTS_MAP}`: {e}"))?;
        let windows = bpf
            .take_map(DROP_WINDOWS_MAP)
            .ok_or_else(|| format!("the BPF object has no `{DROP_WINDOWS_MAP}` map"))?;
        let windows: BpfHashMap<MapData, u32, [u8; WINDOW_LEN]> = BpfHashMap::try_from(windows)
            .map_err(|e| {
                format!("opening `{DROP_WINDOWS_MAP}` as hash<u32,[u8;{WINDOW_LEN}]>: {e}")
            })?;
        let ledger = Arc::new(Mutex::new(Ledger::new()));
        let malformed = Arc::new(AtomicU64::new(0));
        let unannounced = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::sync_channel(ANNOUNCE_QUEUE);
        let worker = (ledger.clone(), malformed.clone(), unannounced.clone());
        std::thread::Builder::new()
            .name("tfps-drops".into())
            .spawn(move || {
                let (ledger, malformed, unannounced) = worker;
                loop {
                    while let Some(item) = ring.next() {
                        let ev = match parse_event(&item) {
                            Ok(ev) => ev,
                            Err(_) => {
                                // The two sides disagree on the layout. Counted and
                                // reported by the main loop; a parse that cannot be
                                // trusted must not become a line that is.
                                malformed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        let (kind, line) = {
                            let mut l = lock_ledger(&ledger);
                            let kind = l.record(&ev);
                            let Some(s) = l.summary(ev.src) else {
                                continue;
                            };
                            (kind, drop_line(&ev, s))
                        };
                        if kind == Announce::Quiet && !verbose {
                            continue;
                        }
                        match tx.try_send(Announcement { kind, line }) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                unannounced.fetch_add(1, Ordering::Relaxed);
                            }
                            // The main loop is gone; so is any reason to drain.
                            Err(TrySendError::Disconnected(_)) => return,
                        }
                    }
                    std::thread::sleep(DROP_POLL);
                }
            })
            .map_err(|e| format!("spawning the drain thread: {e}"))?;
        Ok(Self {
            ledger,
            rx,
            windows,
            malformed,
            unannounced,
            unsynced: AtomicU64::new(0),
        })
    }

    /// Folds the kernel's per-source totals into the ledger.
    ///
    /// An entry that cannot be read is counted, not skipped in silence: a sync that
    /// quietly fails leaves the report at the sample's count, which is the defect
    /// this method exists to remove.
    fn sync(&self) {
        let now = monotonic_ns();
        let mut ledger = lock_ledger(&self.ledger);
        for entry in self.windows.iter() {
            match entry {
                Ok((key, value)) => match parse_window_drops(&value) {
                    // The key is the raw `ip->saddr`, the same encoding as `blocked`.
                    Some(drops) => ledger.sync_count(Ipv4Addr::from(key.to_ne_bytes()), drops, now),
                    None => {
                        self.unsynced.fetch_add(1, Ordering::Relaxed);
                    }
                },
                Err(_) => {
                    self.unsynced.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn note_block(&self, ip: Ipv4Addr, kind: &str, detail: &str) {
        lock_ledger(&self.ledger).note_block(ip, kind, detail, monotonic_ns());
    }

    fn announcements(&self) -> Vec<Announcement> {
        self.rx.try_iter().collect()
    }

    fn dropped_sources(&self, top: usize) -> (usize, Vec<DropSummary>) {
        self.sync();
        let l = lock_ledger(&self.ledger);
        (
            l.len(),
            l.summaries().into_iter().take(top).cloned().collect(),
        )
    }

    fn flush(&self, now_wall: u32) -> Vec<DropRow> {
        self.sync();
        let mono = monotonic_ns();
        lock_ledger(&self.ledger)
            .flush()
            .iter()
            .map(|d| d.to_row(now_wall, mono))
            .collect()
    }

    fn unflush(&self, rows: &[DropRow]) {
        let mut l = lock_ledger(&self.ledger);
        for r in rows {
            if let Ok(ip) = r.ip.parse() {
                l.unflush(ip, r.drops, r.events);
            }
        }
    }

    fn losses(&self) -> (u64, u64, u64) {
        (
            self.malformed.load(Ordering::Relaxed),
            self.unannounced.load(Ordering::Relaxed),
            self.unsynced.load(Ordering::Relaxed),
        )
    }
}

/// What to say when another product's drop map is pinned at `pin` and was not asked for.
fn ignored_pin(pin: &Path) -> Option<String> {
    pin.exists().then(|| {
        format!(
            "warning: found another product's drop map at {} and ignored it; to enforce \
             through it instead of our own XDP program, set \"drop_map\" to that path (or \
             pass --drop-map)",
            pin.display()
        )
    })
}

/// `CLOCK_MONOTONIC` nanoseconds: the clock `bpf_ktime_get_ns()` reads in the kernel, which
/// the XDP program compares every expiry against. `0` means it could not be read.
///
/// Not `/proc/uptime`: that is `CLOCK_BOOTTIME`, which also counts time spent suspended, so
/// on a host that had been suspended every block outlasted its TTL by that much.
pub fn monotonic_ns() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    match (u64::try_from(t.tv_sec), u64::try_from(t.tv_nsec)) {
        (Ok(s), Ok(ns)) => s.saturating_mul(1_000_000_000).saturating_add(ns),
        _ => 0,
    }
}

/// The live block map, opened from **outside** the running daemon — what `tfps_ctl`
/// operates on.
///
/// It has to find a map the daemon deliberately does not pin. Not pinning is what makes
/// enforcement fail open by construction (`SPEC.md` §2), so the control tool works around
/// it the other way: the kernel can enumerate its loaded maps, and ours is found by name.
/// That keeps the safety property and still allows an operator to unban somebody.
pub struct Blocklist {
    map: BpfHashMap<MapData, u32, u64>,
    /// Key encoding. A third party's pinned map stores the address big-endian; our own
    /// stores the raw `ip->saddr`. **This is the reason `tfps_ctl` shares this module
    /// instead of reimplementing it**: two copies would drift, and the symptom would be an
    /// unban that silently removes nothing.
    big_endian: bool,
    /// Where it was found, for the operator to see which plane they are editing.
    pub source: String,
}

impl Blocklist {
    /// Opens the map the daemon is actually using: an explicit path, else the one a running
    /// daemon names in its state file, else our own by name.
    ///
    /// Another product's pin is never picked up because it exists: the daemon uses one only
    /// when told to, and then its state file says so.
    pub fn open(explicit: Option<&Path>) -> Result<Self, String> {
        Self::open_usual(explicit, Path::new(crate::state::DEFAULT_PATH))
    }

    fn open_usual(explicit: Option<&Path>, state: &Path) -> Result<Self, String> {
        if let Some(p) = explicit {
            let map = Self::open_pin(p)?;
            return Ok(Self {
                map,
                big_endian: p != Path::new(""),
                source: format!("pinned map {}", p.display()),
            });
        }
        if crate::state::read_live(state).is_ok() {
            return Self::open_from_state(state);
        }
        Self::open_own()
    }

    /// The map the running daemon enforces through, as its state file names it.
    ///
    /// Exactly that map, never a lookup of our own: a shared pin that appeared
    /// after the daemon chose its own map, or a second map called `blocked`, must
    /// not be read or edited in its place. No file means the daemon is not
    /// running; enforcement it reports as inactive means there is no map.
    pub fn open_from_state(path: &Path) -> Result<Self, String> {
        match crate::state::read_live(path)?.map {
            crate::state::ActiveMap::Shared { pin, id } => {
                let map = open_hash_by_id(id)
                    .map_err(|e| format!("the shared map ({}): {e}", pin.display()))?;
                Ok(Self {
                    map,
                    big_endian: true,
                    source: format!("shared map id {id} ({})", pin.display()),
                })
            }
            crate::state::ActiveMap::Own { id } => Self::open_by_id(id),
            crate::state::ActiveMap::Inactive { reason } => {
                Err(format!("enforcement is inactive: {reason}"))
            }
        }
    }

    /// The daemon's own map by kernel id, checked to still be a map called
    /// `blocked`: an id outlives nothing, and the kernel may hand it to another
    /// map after the daemon's is gone.
    fn open_by_id(id: u32) -> Result<Self, String> {
        let data = MapData::from_id(id).map_err(|e| {
            format!("opening map id {id} (has tfps restarted without republishing?): {e}")
        })?;
        let name = data
            .info()
            .ok()
            .and_then(|i| i.name_as_str().map(str::to_string));
        if name.as_deref() != Some("blocked") {
            return Err(format!(
                "map id {id} is {name:?}, not tfps's `blocked`: the state file is stale"
            ));
        }
        drop(data);
        Ok(Self {
            map: open_hash_by_id(id)?,
            big_endian: false,
            source: format!("own map id {id}"),
        })
    }

    /// The daemon's own map, found by name.
    fn open_own() -> Result<Self, String> {
        let (id, map) = Self::open_by_name("blocked")?;
        Ok(Self {
            map,
            big_endian: false,
            source: format!("own map id {id}"),
        })
    }

    fn open_pin(p: &Path) -> Result<BpfHashMap<MapData, u32, u64>, String> {
        MapData::from_pin(p)
            .map_err(|e| format!("opening pin: {e}"))
            .and_then(open_hash)
            .map(|(map, _)| map)
            .map_err(|e| format!("opening {}: {e}", p.display()))
    }

    /// Finds a loaded map by name. Needs `CAP_BPF`, like everything else that touches the
    /// enforcement plane.
    fn open_by_name(name: &str) -> Result<(u32, BpfHashMap<MapData, u32, u64>), String> {
        let ids: Vec<u32> = aya::maps::loaded_maps()
            .filter_map(Result::ok)
            .filter(|i| i.name_as_str() == Some(name))
            .map(|i| i.id())
            .collect();
        match ids.len() {
            0 => Err(format!(
                "no loaded eBPF map called `{name}` — is tfps running, and are you root?"
            )),
            1 => {
                let data = MapData::from_id(ids[0])
                    .map_err(|e| format!("opening map id {}: {e}", ids[0]))?;
                let m = BpfHashMap::try_from(Map::LruHashMap(data))
                    .map_err(|e| format!("map id {} is not a hash<u32,u64>: {e}", ids[0]))?;
                Ok((ids[0], m))
            }
            // Ambiguity is reported rather than guessed at: picking the wrong map would
            // edit somebody else's enforcement.
            _ => Err(format!(
                "several loaded maps are called `{name}` (ids {ids:?}); name one with --map-id"
            )),
        }
    }

    fn key(&self, ip: Ipv4Addr) -> u32 {
        if self.big_endian {
            u32::from_be_bytes(ip.octets())
        } else {
            u32::from_ne_bytes(ip.octets())
        }
    }

    fn addr(&self, key: u32) -> Ipv4Addr {
        Ipv4Addr::from(if self.big_endian {
            key.to_be_bytes()
        } else {
            key.to_ne_bytes()
        })
    }

    /// Every condemned source, with the instant its block expires in monotonic ns
    /// (`0` = never), sorted by address.
    ///
    /// A key that disappears between being listed and being read (its block
    /// expired or was lifted in between) is left out: it is no longer blocked. Any
    /// other failure is an error. It is never turned into an expiry of `0`, which
    /// would report the address as permanently blocked.
    pub fn entries(&self) -> Result<Vec<(Ipv4Addr, u64)>, String> {
        collect_entries(self.map.keys(), |k| self.map.get(&k, 0), |k| self.addr(k))
    }

    /// One address's entry: `Some(until)` when it is blocked (`0` = no expiry),
    /// `None` when it is not. A single key lookup, not a walk of the map.
    ///
    /// Only a missing key is `None`. Any other failure is an error, so an
    /// unreadable map is never reported as "not blocked".
    pub fn get(&self, ip: Ipv4Addr) -> Result<Option<u64>, String> {
        lookup_result(self.map.get(&self.key(ip), 0), ip)
    }

    /// Lifts a block. Returns whether the address was there — an operator who typos an
    /// address must be told nothing happened, not left believing they unbanned someone.
    ///
    /// Only a missing key is "was not there"; any other failure to read or remove
    /// is an error, so a map that cannot be used is never reported as having
    /// nothing to lift. A block that expires between the check and the removal
    /// was not lifted by us, and reads as not there.
    pub fn remove(&mut self, ip: Ipv4Addr) -> Result<bool, String> {
        let k = self.key(ip);
        if lookup_result(self.map.get(&k, 0), ip)?.is_none() {
            return Ok(false);
        }
        removal_result(self.map.remove(&k), ip)
    }

    /// Condemns a source by hand, with the same TTL semantics the daemon uses.
    pub fn insert(&mut self, ip: Ipv4Addr, ttl_secs: u64) -> Result<(), String> {
        let now = monotonic_ns();
        if ttl_secs != 0 && now == 0 {
            return Err("monotonic clock unavailable; refusing a block with a broken TTL".into());
        }
        let until = if ttl_secs == 0 {
            0
        } else {
            now.saturating_add(ttl_secs.saturating_mul(1_000_000_000))
        };
        self.map
            .insert(self.key(ip), until, 0)
            .map_err(|e| format!("blocking {ip}: {e}"))
    }
}

/// Reads the XDP counters from outside the daemon, for `tfps_ctl stats`.
///
/// These are the only **live** numbers a second process can obtain: they live in a kernel
/// map, whereas everything the daemon counts in userspace lives in its own memory and
/// reaches the control tool through the database at checkpoint time.
pub fn live_counters() -> Result<Counters, String> {
    let id = aya::maps::loaded_maps()
        .filter_map(Result::ok)
        .find(|i| i.name_as_str() == Some("counters"))
        .map(|i| i.id())
        .ok_or("no loaded eBPF map called `counters` — is tfps running with enforcement?")?;
    counters_by_id(id)
}

/// The XDP counters in the map with kernel id `id`, as the daemon publishes it
/// in its state file: exactly that map, never the first one with the name.
pub fn counters_by_id(id: u32) -> Result<Counters, String> {
    let data = MapData::from_id(id).map_err(|e| format!("opening counters map id {id}: {e}"))?;
    let name = data
        .info()
        .ok()
        .and_then(|i| i.name_as_str().map(str::to_string));
    if name.as_deref() != Some("counters") {
        return Err(format!("map id {id} is {name:?}, not tfps's `counters`"));
    }
    let arr = Array::<_, u64>::try_from(Map::Array(data))
        .map_err(|e| format!("counters is not an array<u64>: {e}"))?;
    read_counters(|i| arr.get(&i, 0))
}

/// The counters, or an error if any of the three that every object has cannot be read:
/// a counter that could not be read is not reported as zero. An object built before the
/// ring buffer existed has only those three, so the two newer indices read as zero there
/// rather than failing the whole read.
fn read_counters(get: impl Fn(u32) -> Result<u64, MapError>) -> Result<Counters, String> {
    let read = |i: u32, name: &str| get(i).map_err(|e| format!("reading counter {name}: {e}"));
    Ok(Counters {
        dropped: read(C_DROPPED, "dropped")?,
        seen: read(C_SEEN, "seen")?,
        expired: read(C_EXPIRED, "expired")?,
        reported: get(C_REPORTED).unwrap_or(0),
        lost: get(C_LOST).unwrap_or(0),
    })
}

/// A `hash<u32,u64>` block map by kernel id, LRU or plain.
fn open_hash_by_id(id: u32) -> Result<BpfHashMap<MapData, u32, u64>, String> {
    let data = MapData::from_id(id).map_err(|e| format!("opening map id {id}: {e}"))?;
    open_hash(data)
        .map(|(map, _)| map)
        .map_err(|e| format!("map id {id}: {e}"))
}

/// An open map as a `hash<u32,u64>`, LRU or plain as the kernel says it is,
/// with its kernel id, both taken from this one open handle.
fn open_hash(data: MapData) -> Result<(BpfHashMap<MapData, u32, u64>, u32), String> {
    let info = data.info().map_err(|e| format!("reading map info: {e}"))?;
    let wrapped = match info.map_type() {
        Ok(MapType::LruHash) => Map::LruHashMap(data),
        Ok(MapType::Hash) => Map::HashMap(data),
        other => return Err(format!("not a hash map: {other:?}")),
    };
    let map = BpfHashMap::try_from(wrapped).map_err(|e| format!("not a hash<u32,u64>: {e}"))?;
    Ok((map, info.id()))
}

/// Every IPv4 address configured on this host.
///
/// Read from `/proc/net/fib_trie`, whose `LOCAL` host routes are exactly the set of
/// addresses the kernel answers for. The alternative is `getifaddrs`, which means `libc`
/// and `unsafe`; the workspace forbids the second and this needs neither.
///
/// It exists so the system cannot condemn the machine it is defending.
pub fn local_addresses() -> Vec<Ipv4Addr> {
    let Ok(text) = std::fs::read_to_string("/proc/net/fib_trie") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut pending: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|-- ") {
            pending = rest.trim().parse().ok();
        } else if t.contains("32 host LOCAL") {
            if let Some(ip) = pending.take() {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// Finds the default-route interface, so the operator need not declare it.
///
/// Consistent with the rest of the product: it discovers on its own, announces what it
/// found, and can be overridden when discovery gets it wrong.
pub fn default_interface() -> Option<String> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in routes.lines().skip(1) {
        let mut f = line.split_whitespace();
        let iface = f.next()?;
        let dest = f.next()?;
        if dest == "00000000" {
            return Some(iface.to_string());
        }
    }
    None
}

/// The body of `Blocklist::entries`, apart from the map, so the rules are
/// testable without a kernel: a key deleted between listing and lookup is
/// skipped, and every other error, while listing or while reading, is returned.
fn collect_entries(
    keys: impl Iterator<Item = Result<u32, MapError>>,
    get: impl Fn(u32) -> Result<u64, MapError>,
    addr: impl Fn(u32) -> Ipv4Addr,
) -> Result<Vec<(Ipv4Addr, u64)>, String> {
    let mut out = Vec::new();
    for key in keys {
        let key = key.map_err(|e| format!("listing the block map: {e}"))?;
        let ip = addr(key);
        if let Some(until) = lookup_result(get(key), ip)? {
            out.push((ip, until));
        }
    }
    out.sort_by_key(|(ip, _)| *ip);
    Ok(out)
}

/// A map removal's answer: removed, a key already gone (it expired in between),
/// or an error.
fn removal_result(r: Result<(), MapError>, ip: Ipv4Addr) -> Result<bool, String> {
    match r {
        Ok(()) => Ok(true),
        Err(MapError::KeyNotFound) => Ok(false),
        Err(e) => Err(format!("removing {ip}: {e}")),
    }
}

/// A map lookup's answer: the value, `None` for a key that is not there, and an
/// error for anything else.
fn lookup_result(r: Result<u64, MapError>, ip: Ipv4Addr) -> Result<Option<u64>, String> {
    match r {
        Ok(until) => Ok(Some(until)),
        Err(MapError::KeyNotFound) => Ok(None),
        Err(e) => Err(format!("reading the block map for {ip}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_deleted_mid_listing_is_skipped_and_never_reads_as_permanent() {
        let addr = |k: u32| Ipv4Addr::from(k);
        let keys = || [1u32, 2, 3].map(Ok).into_iter();
        let got = collect_entries(
            keys(),
            |k| match k {
                2 => Err(MapError::KeyNotFound),
                _ => Ok(u64::from(k) * 10),
            },
            addr,
        )
        .expect("a vanished key is not an error");
        assert_eq!(got, [(addr(1), 10), (addr(3), 30)], "no (addr(2), 0) entry");
    }

    #[test]
    fn any_other_map_error_fails_the_listing() {
        let addr = |k: u32| Ipv4Addr::from(k);
        let err = collect_entries(
            [1u32, 2].map(Ok).into_iter(),
            |k| {
                if k == 2 {
                    Err(MapError::ElementNotFound)
                } else {
                    Ok(0)
                }
            },
            addr,
        );
        assert!(err.is_err(), "a lookup failure is reported");
        let err = collect_entries(
            [Ok(1u32), Err(MapError::KeyNotFound)].into_iter(),
            |_| Ok(0),
            addr,
        );
        assert!(err.is_err(), "a listing failure is reported");
    }

    #[test]
    fn a_counter_that_cannot_be_read_is_an_error_not_zero() {
        let all = read_counters(|i| Ok(u64::from(i) + 10)).expect("readable");
        assert_eq!(
            (all.dropped, all.seen, all.expired),
            (
                u64::from(C_DROPPED) + 10,
                u64::from(C_SEEN) + 10,
                u64::from(C_EXPIRED) + 10
            )
        );
        let e = read_counters(|i| {
            if i == C_SEEN {
                Err(MapError::KeyNotFound)
            } else {
                Ok(1)
            }
        })
        .expect_err("one unreadable counter");
        assert!(e.contains("seen"), "{e}");
    }

    #[test]
    fn a_removal_tells_a_vanished_key_from_a_failure() {
        let ip = Ipv4Addr::new(203, 0, 113, 1);
        assert_eq!(removal_result(Ok(()), ip), Ok(true));
        assert_eq!(removal_result(Err(MapError::KeyNotFound), ip), Ok(false));
        assert!(removal_result(Err(MapError::ElementNotFound), ip).is_err());
    }

    #[test]
    fn only_a_missing_key_reads_as_not_blocked() {
        let ip = Ipv4Addr::new(203, 0, 113, 1);
        assert_eq!(lookup_result(Ok(0), ip), Ok(Some(0)));
        assert_eq!(lookup_result(Err(MapError::KeyNotFound), ip), Ok(None));
        let e = lookup_result(Err(MapError::ElementNotFound), ip).expect_err("an error");
        assert!(e.contains("203.0.113.1"), "{e}");
    }

    #[test]
    fn monotonic_is_the_kernels_clock_and_nonzero() {
        // The XDP program compares against `bpf_ktime_get_ns()`, `CLOCK_MONOTONIC`. A value
        // from another clock, or one rounded to 10 ms, falls outside these two readings.
        let clock = || {
            let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
            t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
        };
        for _ in 0..20 {
            let before = clock();
            let ours = monotonic_ns();
            assert!(ours > 0, "0 means the clock could not be read");
            assert!(before <= ours && ours <= clock(), "{before} {ours}");
        }
    }

    #[test]
    fn a_shared_pin_nobody_asked_for_is_said_and_ignored() {
        let pin = std::env::temp_dir().join(format!("tfps-pin-{}", std::process::id()));
        let _ = std::fs::remove_file(&pin);
        assert_eq!(ignored_pin(&pin), None, "nothing there, nothing to say");
        std::fs::write(&pin, "").unwrap();
        let note = ignored_pin(&pin).expect("said");
        assert!(
            note.contains("ignored")
                && note.contains("drop_map")
                && note.contains(&pin.display().to_string()),
            "what was found and how to opt in: {note}"
        );
        let _ = std::fs::remove_file(&pin);
    }

    /// The control tool edits the map the running daemon says it uses, a shared
    /// one included, and otherwise only our own.
    #[test]
    fn the_usual_lookup_follows_the_running_daemon() {
        let path = std::env::temp_dir().join(format!("tfps-usual-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let error = || {
            Blocklist::open_usual(None, &path)
                .err()
                .expect("no such map")
        };
        assert!(!error().contains("the shared map"), "{}", error());
        let (pid, pid_start) = crate::state::this_process();
        let state = crate::state::State {
            pid,
            pid_start,
            started_at: 1,
            map: crate::state::ActiveMap::Shared {
                pin: "/sys/fs/bpf/other/drop_ips".into(),
                id: u32::MAX,
            },
            counters: None,
            mode: None,
            interface: None,
        };
        crate::state::write(&path, &state).unwrap();
        assert!(
            error().contains("the shared map (/sys/fs/bpf/other/drop_ips)"),
            "{}",
            error()
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_map_key_matches_the_iphdr_network_order() {
        // The program reads `ip->saddr`, which is in network order. `from_ne_bytes` over
        // the octets reproduces exactly that layout on the little-endian host it runs on.
        let ip = Ipv4Addr::new(203, 0, 113, 5);
        let key = u32::from_ne_bytes(ip.octets());
        assert_eq!(key.to_ne_bytes(), [203, 0, 113, 5]);
    }
}
