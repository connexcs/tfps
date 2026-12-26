//! Optional [APIBAN](https://apiban.org) integration — a collaborative list of SIP
//! attacker IPs, fed by honeypots.
//!
//! **In the background, never on the packet path.** This is exactly where the 2023 TFPS
//! died: a **synchronous `rest_get()` per INVITE**, with no cache and 4 workers — a ceiling
//! of ~26 INVITEs/s, and any apiban.org outage froze the decision for every call. Here the
//! fetch runs on its own thread and delivers over a channel; if the network drops, the
//! system carries on with the list it already has.
//!
//! The product is **complete without this**. It is optional, and the only configuration
//! field that enables it is the key.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tfps_core::disposition::{gate, Gate};

use crate::say;

/// Interval between fetches. APIBAN is incremental by ID, so each fetch brings only what
/// appeared since the previous one.
const POLL_SECS: u64 = 300;

/// Ceiling of new addresses taken from one response, so an anomalous feed cannot fill the
/// map at once. A longer page is taken in several fetches, and the cursor moves only when
/// all of it is in.
const MAX_PER_FETCH: usize = 5_000;

/// How long a feed address stays applied. APIBAN is a rolling list of hotspots, not a
/// permanent verdict, and an address that left the feed a week ago has probably been
/// cleaned up or reassigned.
pub const RETENTION_SECS: u32 = 7 * 24 * 3600;

/// Ceiling of feed addresses held at once, restored ones included.
///
/// The block map holds 65,536 sources and evicts the least recently used when full, so an
/// unbounded feed would push out the blocks this host made on its own evidence. A first
/// sync is several thousand addresses, plus what appears during [`RETENTION_SECS`]: this
/// leaves room for a few times that, and still keeps over two thirds of the map for us.
pub const MAX_HELD: usize = 20_000;

/// Pause between the pages of one sync. A first sync of tens of pages still ends within a
/// minute or so, and a feed that never ends cannot spin.
const PAGE_PAUSE_SECS: u64 = 1;

/// Pages read in one sync before waiting a whole [`POLL_SECS`]. Only a feed that repeats
/// itself gets here: 100 new addresses a page would reach [`MAX_HELD`] first.
const MAX_PAGES: usize = 200;

/// Addresses per [`Batch`]. The packet loop applies one batch per pass, so this bounds the
/// map writes and the SQLite transaction a packet may have to wait behind.
const BATCH_IPS: usize = 256;

/// Batches waiting for the packet loop. When it is full the fetch thread waits, and
/// fetches nothing more until the loop catches up.
const QUEUE: usize = 4;

/// The ID that asks APIBAN for its whole list.
const FIRST_ID: &str = "100";

/// A batch of addresses to condemn, plus the ID to resume from.
#[derive(Debug, Default)]
pub struct Batch {
    pub ips: Vec<Ipv4Addr>,
    /// Always a [`valid_id`]. Only on the last batch of a page, so that a stop halfway
    /// refetches the page instead of losing the rest of it.
    pub next_id: Option<String>,
    /// Addresses left out because no block list should contain them ([`is_reserved`]).
    pub refused: usize,
    /// The feed sent an ID that is not one; it is not kept.
    bad_id: bool,
}

/// Whether `id` can be a feed cursor. It goes into a URL, the database and the journal,
/// so nothing but 1 to 20 digits (any `u64`) is let through.
pub fn valid_id(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `ip` is outside public unicast space, and so cannot be an attacker on the
/// Internet: a feed listing it is wrong, and blocking it could cut off the operator's own
/// network. From the IANA IPv4 special-purpose registry.
pub fn is_reserved(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0 // "this network", 0.0.0.0 included
        || (a == 100 && b & 0xc0 == 64) // 100.64.0.0/10, CGNAT
        || (a, b, c) == (192, 0, 0) // IETF protocol assignments
        || (a, b, c) == (192, 31, 196) // AS112-v4
        || (a, b, c) == (192, 52, 193) // AMT relay anycast
        || (a, b, c) == (192, 175, 48) // AS112 direct delegation
        || (a, b, c) == (192, 88, 99) // the retired 6to4 relay anycast
        || (a == 198 && b & 0xfe == 18) // 198.18.0.0/15, benchmarking
        || a >= 224 // multicast, class E and broadcast
}

/// What the fetch thread knows of the feed: where it is, and which addresses it holds.
pub struct Feed {
    id: String,
    /// Address -> when it was last admitted, dropped once [`RETENTION_SECS`] old, which is
    /// when its block expires.
    held: HashMap<Ipv4Addr, u32>,
    /// Pages read in this sync.
    pages: usize,
    /// The feed ran into [`MAX_HELD`], and the alarm was raised. Cleared when it has
    /// caught up, not when one page fits, so that hovering at the limit is one alarm.
    full: bool,
}

/// What a restored list came down to. See [`Feed::restore`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    /// Address, and the seconds its block has left: 1 to [`RETENTION_SECS`], never the `0`
    /// that would mean a block with no expiry.
    pub ips: Vec<(Ipv4Addr, u32)>,
    pub refused: usize,
    /// Left out because the list is larger than [`MAX_HELD`].
    pub over: usize,
}

impl Feed {
    /// Starts from the persisted resume point, or from the whole list without a usable one.
    pub fn new(resume: Option<&str>) -> Self {
        Feed {
            id: resume
                .filter(|id| valid_id(id))
                .unwrap_or(FIRST_ID)
                .to_string(),
            held: HashMap::new(),
            pages: 0,
            full: false,
        }
    }

    /// Takes back the persisted list of (address, when the feed last gave it), newest first,
    /// through the same filter and the same ceiling as a page. The result is what may be
    /// blocked again, each for what is left of its [`RETENTION_SECS`]: a restart is not
    /// news from the feed, and does not prolong a block.
    pub fn restore(&mut self, stored: Vec<(Ipv4Addr, u32)>, now: u32) -> Restored {
        let mut out = Restored::default();
        for (ip, ts) in stored {
            // A time ahead of the clock counts as now, or the block would outlast the week.
            let ts = ts.min(now);
            let left = RETENTION_SECS.saturating_sub(now - ts);
            if left == 0 {
                continue;
            }
            if is_reserved(ip) {
                out.refused += 1;
            } else if self.held.len() >= MAX_HELD {
                out.over += 1;
            } else {
                self.held.insert(ip, ts);
                out.ips.push((ip, left));
            }
        }
        out
    }

    /// Decides what one reply leads to: the batches to apply, and how long to wait before
    /// the next fetch.
    fn step(&mut self, reply: Result<Batch, String>, now: u32) -> (Vec<Batch>, Duration) {
        let poll = Duration::from_secs(POLL_SECS);
        let mut page = match reply {
            Ok(page) => page,
            Err(e) => {
                // A network failure is not fatal and must not be silent.
                eprintln!("WARNING: APIBAN unreachable ({e}); carrying on with the current list");
                self.pages = 0;
                return (Vec::new(), poll);
            }
        };
        if page.bad_id {
            // Not quoted: it is whatever the feed chose to send.
            eprintln!("WARNING: APIBAN sent an ID that is not a number; it is ignored");
        }
        let quiet = page.ips.is_empty();
        let mut seen = HashSet::new();
        let (mut ips, mut refused) = (Vec::new(), 0);
        for ip in page.ips {
            if is_reserved(ip) {
                refused += 1;
            } else if seen.insert(ip) {
                ips.push(ip);
            }
        }

        self.held
            .retain(|_, ts| now.saturating_sub(*ts) < RETENTION_SECS);
        let mut new: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|ip| !self.held.contains_key(ip))
            .collect();
        let partial = new.len() > MAX_PER_FETCH;
        if partial {
            // Only the first of the new ones, and no cursor: the same page is fetched
            // again, where these are no longer new and the next ones take their place.
            new.truncate(MAX_PER_FETCH);
            ips.clone_from(&new);
            page.next_id = None;
            refused = 0; // reported once, when the page is complete
        }
        if self.held.len() + new.len() > MAX_HELD {
            if !self.full {
                self.full = true;
                eprintln!(
                    "ALARM: the APIBAN feed reached the limit of {MAX_HELD} addresses. The {} \
                     held stay blocked; no more are applied until enough of them expire.",
                    self.held.len()
                );
            }
            // The page is left whole and the cursor stays on it: the feed only moves
            // forward, so skipping it would lose it. The next poll asks again.
            self.pages = 0;
            return (Vec::new(), poll);
        }
        if quiet && self.full && !page.bad_id {
            self.full = false;
            say!(
                "APIBAN: the feed is up to date again, {} addresses held",
                self.held.len()
            );
        }
        self.held.extend(ips.iter().map(|ip| (*ip, now)));

        let moved = page.next_id.as_ref().is_some_and(|next| *next != self.id);
        let mut out: Vec<Batch> = ips
            .chunks(BATCH_IPS)
            .map(|part| Batch {
                ips: part.to_vec(),
                ..Batch::default()
            })
            .collect();
        if out.is_empty() && (moved || refused > 0) {
            out.push(Batch::default());
        }
        if let Some(first) = out.first_mut() {
            first.refused = refused;
        }
        if let (Some(last), Some(next)) = (out.last_mut(), page.next_id) {
            self.id.clone_from(&next);
            last.next_id = Some(next);
        }

        // The feed pages by ID, so a page with addresses may have another behind it. One
        // that leaves the cursor where it was would only come back the same, unless there
        // is more of it to take.
        self.pages += 1;
        if quiet || !(moved || partial) || self.pages >= MAX_PAGES {
            self.pages = 0;
            return (out, poll);
        }
        (out, Duration::from_secs(PAGE_PAUSE_SECS))
    }
}

/// What applying one batch actually did.
///
/// Four disjoint outcomes, and every address in the batch lands in exactly one.
/// `blocked` is a tally of writes the kernel accepted, not the batch size less
/// what we refused ourselves — counting the second and reporting it as the first
/// is what let the feed claim addresses it had never blocked.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Addresses the kernel is now dropping.
    pub blocked: u64,
    /// Exempt before the kernel: the operator's ignore list, and the rule that matched.
    pub exempt: Vec<(Ipv4Addr, String)>,
    /// Refused before the kernel: a registered peer that authenticated.
    pub known: Vec<Ipv4Addr>,
    /// Reached the kernel and was rejected, with the reason.
    pub failed: Vec<(Ipv4Addr, String)>,
}

/// Persists one batch: its addresses and, with the last of a page, the resume point.
///
/// `store` must write both or neither. Losing the resume point alone would start the feed
/// over, and saving it alone would skip addresses the feed never sends again. What `store`
/// could not write stays in `unsaved` and goes with the next batch, so a resume point never
/// gets ahead of an address that is not on disk.
///
/// This comes before [`apply`], and the resume point does not wait for its result: an
/// address the kernel refused, or that a crash left unapplied, is on disk, and the
/// boot-time restore tries it again. Fetching its page again would add nothing.
pub fn save(
    unsaved: &mut HashSet<Ipv4Addr>,
    batch: &Batch,
    store: impl FnOnce(&[Ipv4Addr], Option<&str>) -> Result<(), String>,
) -> Result<(), String> {
    let next_id = batch.next_id.as_deref();
    if unsaved.is_empty() {
        let saved = store(&batch.ips, next_id);
        if saved.is_err() {
            unsaved.extend(&batch.ips);
        }
        return saved;
    }
    unsaved.extend(&batch.ips);
    let all: Vec<Ipv4Addr> = unsaved.iter().copied().collect();
    store(&all, next_id)?;
    unsaved.clear();
    Ok(())
}

/// Applies one feed batch, refusing locally first and writing what is left.
///
/// Every input is a closure so the whole decision is drivable from a test: the
/// real caller passes the ignore list, the engine's registered peers and the XDP
/// map, none of which a test can supply.
pub fn apply<E, K, B>(ips: &[Ipv4Addr], mut exempt: E, mut known_peer: K, mut block: B) -> Applied
where
    E: FnMut(Ipv4Addr) -> Option<String>,
    K: FnMut(Ipv4Addr) -> bool,
    B: FnMut(Ipv4Addr) -> Result<(), String>,
{
    let mut out = Applied::default();
    for &ip in ips {
        // The same gate as the perimeter's verdict (`tfps_core::disposition::gate`): a
        // third-party feed listing your own range is exactly what the ignore list is
        // for, and a registered customer's IP on the feed proved valid credentials.
        match gate(exempt(ip), known_peer(ip)) {
            Gate::Exempt(rule) => out.exempt.push((ip, rule)),
            Gate::KnownPeer => out.known.push(ip),
            // The kernel is the only party that can say the address is now blocked.
            // Its answer is the count.
            Gate::Enforce => match block(ip) {
                Ok(()) => out.blocked += 1,
                Err(e) => out.failed.push((ip, e)),
            },
        }
    }
    out
}

/// Starts periodic fetching on a thread. The caller drains the channel whenever it suits,
/// and the thread waits for it.
///
/// `feed` carries what was persisted: resuming from the last ID avoids re-downloading the
/// whole list on every restart.
///
/// Without an enforcer there is nothing to do with the list, so nothing is fetched and the
/// result is `None`. The resume point stays where it was, and nothing is missed.
pub fn spawn(key: String, feed: Feed, enforcing: bool) -> Option<Receiver<Batch>> {
    spawn_with(
        feed,
        enforcing,
        move |id| fetch(&key, id),
        std::thread::sleep,
    )
}

/// [`spawn`], with the network and the clock's patience supplied by the caller.
fn spawn_with(
    feed: Feed,
    enforcing: bool,
    fetch: impl FnMut(&str) -> Result<Batch, String> + Send + 'static,
    sleep: impl FnMut(Duration) + Send + 'static,
) -> Option<Receiver<Batch>> {
    if !enforcing {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel(QUEUE);
    std::thread::spawn(move || run(feed, &tx, fetch, sleep));
    Some(rx)
}

fn run(
    mut feed: Feed,
    tx: &SyncSender<Batch>,
    mut fetch: impl FnMut(&str) -> Result<Batch, String>,
    mut sleep: impl FnMut(Duration),
) {
    loop {
        let reply = fetch(&feed.id);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32);
        let (batches, wait) = feed.step(reply, now);
        for batch in batches {
            if tx.send(batch).is_err() {
                return; // the main process is gone
            }
        }
        sleep(wait);
    }
}

fn fetch(key: &str, id: &str) -> Result<Batch, String> {
    let url = format!("https://apiban.org/api/{key}/banned/{id}");
    // A dedicated agent whose DNS does not go through the C library. On a static musl
    // binary the system resolver cannot talk to the systemd-resolved stub (127.0.0.53) and
    // fails with EAI_AGAIN; and returning an IPv6 address on a host with no v6 route yields
    // EHOSTUNREACH. Our resolver skips the stub and returns only IPv4, sidestepping both.
    //
    // A 4xx is returned, not raised: APIBAN answers "no new bans" with status 400, and
    // treating that as an error turned every quiet poll into a WARNING (one per five
    // minutes, two thousand a week on a real host). `received` decides what a status means.
    let agent = agent(Duration::from_secs(20));
    let mut response = agent.get(&url).call().map_err(|e| format!("{e}"))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("reading response: {e}"))?;
    received(status, &body)
}

/// What a reply means, decided from the status and the body together.
///
/// A 200 is a batch. A 4xx whose body is APIBAN's own "nothing new" reply is an empty
/// batch, because that is what it is — the feed is reachable, current, and quiet.
/// Anything else is reported with the status and the start of the body, so that the
/// next surprise from the API is diagnosable from the journal alone.
fn received(status: u16, body: &str) -> Result<Batch, String> {
    // The quiet reply is {"ipaddress":["no new bans"],"ID":"none"}. Match the ID field
    // itself, not the bare token: an unauthorized key answers
    // {"ipaddress":"none","ID":"unauthorized"}, which also contains "none", and a revoked
    // key that reads as a quiet feed would be silent forever.
    let id_is_none = body
        .split("\"ID\"")
        .nth(1)
        .and_then(|rest| between(rest, '"', '"'))
        == Some("none");
    let nothing_new = id_is_none || body.contains("no new bans");
    match status {
        200..=299 => Ok(parse(body)),
        400..=499 if nothing_new => Ok(Batch::default()),
        _ => {
            let head: String = body.chars().take(80).collect();
            Err(format!("http status: {status}, body: {head:?}"))
        }
    }
}

/// An HTTP agent whose DNS does not go through the C library (see `fetch`), with
/// `timeout` over each whole call, and statuses returned rather than raised.
pub(crate) fn agent(timeout: Duration) -> ureq::Agent {
    with_resolver(timeout, 10, MuslSafeResolver)
}

/// The webhook sender's agent: the same, but its resolver also reads
/// `/etc/hosts` and falls back to IPv6 ([`HookResolver`]). A webhook URL names
/// whatever host the operator chose, often a local or internal one, where the
/// APIBAN resolver, built for one public IPv4 host, would not find it.
///
/// It follows no redirect: events go to the URL the operator wrote and nowhere
/// that URL's host chooses. A 3xx is returned as the answer, so it is a failure.
pub(crate) fn hook_agent(timeout: Duration) -> ureq::Agent {
    with_resolver(timeout, 0, HookResolver)
}

fn with_resolver(
    timeout: Duration,
    max_redirects: u32,
    resolver: impl ureq::unversioned::resolver::Resolver + 'static,
) -> ureq::Agent {
    ureq::Agent::with_parts(
        ureq::config::Config::builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .max_redirects(max_redirects)
            .build(),
        ureq::unversioned::transport::DefaultConnector::default(),
        resolver,
    )
}

/// The host and port a URL connects to; the port defaults by scheme.
fn host_port(uri: &ureq::http::Uri) -> Result<(&str, u16), ureq::Error> {
    let authority = uri.authority().ok_or(ureq::Error::HostNotFound)?;
    let port = authority.port_u16().unwrap_or_else(|| {
        if uri.scheme_str() == Some("http") {
            80
        } else {
            443
        }
    });
    Ok((authority.host(), port))
}

/// The webhook resolver, still without the C library's `getaddrinfo`:
///
/// 1. an address literal (IPv4, or IPv6 in brackets) is used as it is;
/// 2. a name in `/etc/hosts` resolves to every address it has there, IPv4 first,
///    and DNS is not asked (as `files` before `dns` in `nsswitch.conf`);
/// 3. otherwise DNS: the A records, or the AAAA records when there are none.
///
/// IPv4 comes first because the HTTP client gives up at the first address that
/// fails with anything but a refusal, and a host with an IPv6 address but no
/// IPv6 route fails that way.
#[derive(Debug)]
struct HookResolver;

impl ureq::unversioned::resolver::Resolver for HookResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let (host, port) = host_port(uri)?;
        let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
        // One deadline for the whole lookup, A and AAAA and every nameserver,
        // inside what the client has left: a slow DNS must not hold the URL's
        // only delivery worker past its timeout.
        let deadline = std::time::Instant::now() + lookup_budget(timeout.not_zero().map(|d| *d));
        let ips = hook_addresses(host, &hosts, |name| {
            let v4 = dns::resolve(name, dns::A, deadline);
            if v4.is_empty() {
                dns::resolve(name, dns::AAAA, deadline)
            } else {
                v4
            }
        });
        if ips.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        let mut out = self.empty();
        // The client holds at most 16 addresses.
        for ip in ips.into_iter().take(16) {
            out.push(std::net::SocketAddr::new(ip, port));
        }
        Ok(out)
    }
}

/// How long a lookup may take: what the HTTP client has left (`None`: no limit),
/// and never more than five seconds.
fn lookup_budget(left: Option<Duration>) -> Duration {
    const MAX: Duration = Duration::from_secs(5);
    left.map_or(MAX, |l| l.min(MAX))
}

/// The addresses for `host`, as [`HookResolver`] finds them, with `hosts` the
/// text of `/etc/hosts` and `dns` the DNS lookup. Pure, so every rule is testable.
fn hook_addresses(
    host: &str,
    hosts: &str,
    dns: impl FnOnce(&str) -> Vec<std::net::IpAddr>,
) -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return vec![ip];
    }
    let name = host.trim_end_matches('.');
    let mut local: Vec<IpAddr> = Vec::new();
    for line in hosts.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(Ok(ip)) = fields.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        if fields.any(|n| n.trim_end_matches('.').eq_ignore_ascii_case(name))
            && !local.contains(&ip)
        {
            local.push(ip);
        }
    }
    if local.is_empty() {
        local = dns(name);
    }
    // IPv4 first, each family in the order found.
    local.sort_by_key(|ip| ip.is_ipv6());
    local
}

/// A resolver that does its own DNS, independent of the C library's `getaddrinfo`.
#[derive(Debug)]
struct MuslSafeResolver;

impl ureq::unversioned::resolver::Resolver for MuslSafeResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        use std::net::{IpAddr, SocketAddr};
        let (host, port) = host_port(uri)?;

        let mut out = self.empty();
        // If it is already an IP, use it as-is.
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, port));
            return Ok(out);
        }
        match dns::resolve_a(host, lookup_budget(timeout.not_zero().map(|d| *d))) {
            Some(ip) => {
                out.push(SocketAddr::new(IpAddr::V4(ip), port));
                Ok(out)
            }
            None => Err(ureq::Error::HostNotFound),
        }
    }
}

/// A minimal DNS A-record client, so resolution never touches `getaddrinfo`.
mod dns {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::time::{Duration, Instant};

    /// Real nameservers, skipping the systemd-resolved stub the C library cannot use, with
    /// public fallbacks so a broken `resolv.conf` still resolves.
    fn nameservers() -> Vec<IpAddr> {
        let stub = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
        let mut out: Vec<IpAddr> = Vec::new();
        // The uplink file lists the real servers; the stub file lists 127.0.0.53.
        for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            if let Ok(txt) = std::fs::read_to_string(path) {
                for line in txt.lines() {
                    if let Some(rest) = line.trim().strip_prefix("nameserver ") {
                        if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                            if ip != stub && !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        for ip in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
            let ip = IpAddr::V4(ip);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    /// Record types this client asks for.
    pub const A: u16 = 1;
    pub const AAAA: u16 = 28;

    /// Looks up the first IPv4 for `host`, trying each nameserver until one answers.
    pub fn resolve_a(host: &str, timeout: Duration) -> Option<Ipv4Addr> {
        resolve(host, A, Instant::now() + timeout)
            .into_iter()
            .find_map(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
    }

    /// A query id nobody off the path can guess: two bytes from the kernel's
    /// random source, or, failing that, from a randomly keyed hash.
    fn query_id() -> u16 {
        let mut b = [0u8; 2];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
            .is_ok()
        {
            return u16::from_be_bytes(b);
        }
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        h.finish() as u16
    }

    /// Whether `resp` answers `query`: the same id, marked as a response to a
    /// standard query with no error, and asking the same single question. The
    /// name is compared without regard to case, which some servers vary.
    pub(super) fn answers(query: &[u8], resp: &[u8]) -> bool {
        resp.len() >= query.len()
            && resp[..2] == query[..2]
            && resp[2] & 0x80 != 0 // a response
            && resp[2] & 0x78 == 0 // to a standard query
            && resp[3] & 0x0f == 0 // with no error
            && resp[4..6] == [0, 1] // one question
            && resp[12..query.len()].eq_ignore_ascii_case(&query[12..])
    }

    /// Every address of record type `qtype` (`A` or `AAAA`) for `host`, from the
    /// first nameserver that answers with any, all by `deadline`.
    ///
    /// Each query has a random id and goes over a socket connected to that one
    /// nameserver, and a reply counts only if it [`answers`] the query: a forged
    /// reply has to guess the id and the port, and come from the server's address.
    pub fn resolve(host: &str, qtype: u16, deadline: Instant) -> Vec<IpAddr> {
        let mut q: Vec<u8> = Vec::with_capacity(64);
        q.extend_from_slice(&query_id().to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in host.split('.').filter(|l| !l.is_empty()) {
            if label.len() > 63 {
                return Vec::new();
            }
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0); // end of name
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0x00, 0x01]); // class IN

        for ns in nameservers() {
            let left = || {
                deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
            };
            if left().is_none() {
                break;
            }
            let local = if ns.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let Ok(sock) = UdpSocket::bind(local) else {
                continue;
            };
            // Connected: the kernel drops datagrams from any other address.
            if sock.connect(SocketAddr::new(ns, 53)).is_err() || sock.send(&q).is_err() {
                continue;
            }
            let mut buf = [0u8; 512];
            // Read until an answer to this query arrives or the time is up; a
            // datagram that does not answer it is ignored, not believed.
            while let Some(wait) = left() {
                if sock.set_read_timeout(Some(wait)).is_err() {
                    break;
                }
                let Ok(n) = sock.recv(&mut buf) else {
                    break;
                };
                if answers(&q, &buf[..n]) {
                    let found = records(&buf[..n], qtype);
                    if !found.is_empty() {
                        return found;
                    }
                    break; // this server has none; try the next
                }
            }
        }
        Vec::new()
    }

    #[cfg(test)]
    fn first_a(msg: &[u8]) -> Option<Ipv4Addr> {
        records(msg, A).into_iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
    }

    /// The answer records of type `qtype` in a DNS response. A truncated or
    /// malformed message yields what was read before the damage, never a panic.
    fn records(msg: &[u8], qtype: u16) -> Vec<IpAddr> {
        let mut out = Vec::new();
        if msg.len() < 12 {
            return out;
        }
        let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
        let mut i = 12;
        for _ in 0..qd {
            let Some(next) = skip_name(msg, i) else {
                return out;
            };
            i = next + 4;
        }
        for _ in 0..an {
            let Some(next) = skip_name(msg, i) else {
                return out;
            };
            i = next;
            if i + 10 > msg.len() {
                return out;
            }
            let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
            let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
            i += 10;
            let Some(data) = msg.get(i..i + rdlen) else {
                return out;
            };
            match (rtype, data.len()) {
                (A, 4) if qtype == A => {
                    out.push(IpAddr::V4(Ipv4Addr::new(
                        data[0], data[1], data[2], data[3],
                    )));
                }
                (AAAA, 16) if qtype == AAAA => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(data);
                    out.push(IpAddr::V6(std::net::Ipv6Addr::from(b)));
                }
                _ => {}
            }
            i += rdlen;
        }
        out
    }

    /// Steps past a DNS name (labels or a compression pointer).
    fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
        loop {
            let len = *msg.get(i)?;
            if len & 0xc0 == 0xc0 {
                return Some(i + 2);
            }
            if len == 0 {
                return Some(i + 1);
            }
            i += 1 + len as usize;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_an_a_record_from_a_real_looking_response() {
            // A minimal response: 1 question, 1 answer A = 1.2.3.4.
            let msg = [
                0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, // header
                1, b'x', 0, 0, 1, 0, 1, // question x. A IN
                0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4, // answer
            ];
            assert_eq!(first_a(&msg), Some(Ipv4Addr::new(1, 2, 3, 4)));
        }

        #[test]
        fn a_truncated_message_does_not_panic() {
            for cut in 0..40 {
                let _ = first_a(&[0u8; 40][..cut]);
                let _ = records(&[0u8; 40][..cut], AAAA);
            }
        }

        /// A reply is believed only if it answers this query.
        #[test]
        fn only_a_reply_to_this_query_is_believed() {
            let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            query.extend_from_slice(&[4, b'h', b'o', b'o', b'k', 0, 0, 1, 0, 1]);
            let reply = |f: &dyn Fn(&mut Vec<u8>)| {
                let mut r = query.clone();
                r[2] = 0x81; // response, recursion desired
                r[3] = 0x80; // recursion available, no error
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
                r[7] = 1; // one answer
                f(&mut r);
                r
            };
            assert!(answers(&query, &reply(&|_| {})));
            assert!(
                answers(&query, &reply(&|r| r[13] = b'H')),
                "the name's case may differ"
            );
            for (why, bad) in [
                ("another id", reply(&|r| r[1] ^= 1)),
                ("not a response", reply(&|r| r[2] &= 0x7f)),
                ("an error", reply(&|r| r[3] |= 0x03)),
                ("another name", reply(&|r| r[14] = b'x')),
                ("another type", reply(&|r| r[19] = 28)),
                ("two questions", reply(&|r| r[5] = 2)),
                ("cut short", query[..10].to_vec()),
            ] {
                assert!(!answers(&query, &bad), "{why}");
            }
        }

        #[test]
        fn query_ids_are_not_fixed() {
            let ids: std::collections::HashSet<u16> = (0..8).map(|_| query_id()).collect();
            assert!(ids.len() > 1, "{ids:?}");
        }

        #[test]
        fn a_lookup_past_its_deadline_asks_nobody() {
            let started = Instant::now();
            assert!(resolve("example.com", A, started).is_empty());
            assert!(started.elapsed() < Duration::from_millis(50));
        }

        #[test]
        fn parses_every_aaaa_record_and_only_the_type_asked_for() {
            // 1 question, 3 answers: AAAA 2001:db8::1, A 1.2.3.4, AAAA 2001:db8::2.
            let mut msg = vec![
                0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0, // header
                1, b'x', 0, 0, 28, 0, 1, // question x. AAAA IN
            ];
            let aaaa = |last: u8| {
                let mut r = vec![0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16];
                r.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                r.push(last);
                r
            };
            msg.extend(aaaa(1));
            msg.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            msg.extend(aaaa(2));
            assert_eq!(
                records(&msg, AAAA),
                [
                    "2001:db8::1".parse::<IpAddr>().unwrap(),
                    "2001:db8::2".parse().unwrap()
                ]
            );
            assert_eq!(records(&msg, A), [IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        }

        #[test]
        fn nameservers_never_include_the_stub_and_always_offer_a_fallback() {
            let ns = nameservers();
            assert!(!ns.contains(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53))));
            assert!(!ns.is_empty());
        }
    }
}

/// Extracts addresses and the next ID from an APIBAN response.
///
/// Hand-written rather than deserialised because the format is shallow and stable, and
/// because tolerating unknown fields without failing matters more here than strictness: a
/// change in the feed must not take the defence down.
///
/// Every address is kept, reserved ones included: cutting the list here would lose what is
/// behind the cut. The HTTP client refuses a body over 10 MiB, which bounds it.
fn parse(body: &str) -> Batch {
    let mut ips = Vec::new();
    let mut next_id = None;
    let mut bad_id = false;

    if let Some(rest) = body.split("\"ID\"").nth(1) {
        match between(rest, '"', '"') {
            Some("none") => {}
            Some(v) if valid_id(v) => next_id = Some(v.to_string()),
            _ => bad_id = true,
        }
    }
    if let Some(arr) = body.split("\"ipaddress\"").nth(1) {
        let arr = arr.split(']').next().unwrap_or("");
        for tok in arr.split(',') {
            if let Some(v) = between(tok, '"', '"') {
                if let Ok(ip) = v.trim().parse::<Ipv4Addr>() {
                    ips.push(ip);
                }
            }
        }
    }
    Batch {
        ips,
        next_id,
        refused: 0,
        bad_id,
    }
}

fn between(s: &str, open: char, close: char) -> Option<&str> {
    let start = s.find(open)? + open.len_utf8();
    let rest = &s[start..];
    let end = rest.find(close)?;
    Some(&rest[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lookup_never_outlasts_the_client_nor_five_seconds() {
        assert_eq!(lookup_budget(None), Duration::from_secs(5));
        assert_eq!(
            lookup_budget(Some(Duration::from_secs(2))),
            Duration::from_secs(2)
        );
        assert_eq!(
            lookup_budget(Some(Duration::from_secs(60))),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn a_hook_host_resolves_from_etc_hosts_before_dns() {
        use std::net::IpAddr;
        let hosts = "# comment\n\
                     127.0.0.1   localhost\n\
                     ::1         localhost ip6-localhost\n\
                     10.0.0.7    panel.internal panel   # the control panel\n\
                     fd00::7     v6only.internal\n";
        let no_dns = |_: &str| -> Vec<IpAddr> { panic!("DNS is not asked") };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            hook_addresses("localhost", hosts, no_dns),
            [ip("127.0.0.1"), ip("::1")],
            "every local address, IPv4 first"
        );
        assert_eq!(hook_addresses("PANEL", hosts, no_dns), [ip("10.0.0.7")]);
        assert_eq!(
            hook_addresses("panel.internal.", hosts, no_dns),
            [ip("10.0.0.7")]
        );
        assert_eq!(
            hook_addresses("v6only.internal", hosts, no_dns),
            [ip("fd00::7")]
        );
        assert_eq!(
            hook_addresses("192.0.2.1", hosts, no_dns),
            [ip("192.0.2.1")]
        );
        assert_eq!(
            hook_addresses("[2001:db8::5]", hosts, no_dns),
            [ip("2001:db8::5")]
        );
        // Not in the file: DNS, IPv4 first whatever order it gives.
        assert_eq!(
            hook_addresses("hooks.example.com", hosts, |n| {
                assert_eq!(n, "hooks.example.com");
                vec![ip("2001:db8::9"), ip("198.51.100.9")]
            }),
            [ip("198.51.100.9"), ip("2001:db8::9")]
        );
        assert!(hook_addresses("nowhere.example", hosts, |_| Vec::new()).is_empty());
    }

    #[test]
    fn extracts_addresses_and_the_next_id() {
        let body = r#"{"ID":"1698425647","ipaddress":["45.134.144.130","185.243.5.75"]}"#;
        let b = parse(body);
        assert_eq!(b.next_id.as_deref(), Some("1698425647"));
        assert_eq!(
            b.ips,
            vec![
                Ipv4Addr::new(45, 134, 144, 130),
                Ipv4Addr::new(185, 243, 5, 75)
            ]
        );
    }

    #[test]
    fn a_response_with_nothing_new_does_not_break() {
        let b = parse(r#"{"ID":"none","ipaddress":["no new bans"]}"#);
        assert!(b.next_id.is_none(), "`none` is not an ID to resume from");
        assert!(b.ips.is_empty(), "text that is not an IP is discarded");
    }

    // THE DEFECT. APIBAN says "nothing new" with HTTP 400, and the client raised every
    // 4xx before the body was read, so the parser above -- which already understood the
    // reply -- never saw it. Every quiet poll became `WARNING: APIBAN unreachable`.
    #[test]
    fn nothing_new_with_a_400_status_is_an_empty_batch_not_an_outage() {
        let b = received(400, r#"{"ipaddress":["no new bans"],"ID":"none"}"#)
            .expect("a quiet feed is not an unreachable one");
        assert!(b.ips.is_empty());
        assert!(b.next_id.is_none(), "there is no ID to advance to");
    }

    // NEGATIVE CONTROLS. A 4xx that is not the quiet reply is still an error, and so is
    // anything 5xx even with a body that mentions bans -- and the message carries the
    // status and the body, so the journal says what the API actually said.
    #[test]
    fn other_failures_are_still_reported_with_what_the_api_said() {
        // APIBAN's real unauthorized body, which also contains the token "none". Seen
        // with status 503 in practice and documented as 403; loud either way.
        let unauthorized = r#"{"ipaddress":"none","ID":"unauthorized"}"#;
        for status in [403, 503] {
            let e = received(status, unauthorized).expect_err("a refused key is an outage");
            assert!(
                e.contains(&status.to_string()) && e.contains("unauthorized"),
                "{e}"
            );
        }
        let e = received(500, "no new bans").expect_err("a server error is an outage");
        assert!(e.contains("500"), "{e}");
    }

    #[test]
    fn a_normal_batch_is_still_a_batch() {
        let b = received(200, r#"{"ipaddress":["195.96.139.178"],"ID":"1789480638"}"#).unwrap();
        assert_eq!(b.ips, vec![Ipv4Addr::new(195, 96, 139, 178)]);
        assert_eq!(b.next_id.as_deref(), Some("1789480638"));
    }

    #[test]
    fn junk_in_the_feed_does_not_take_the_defence_down() {
        // A format change must not become a panic: the worst acceptable outcome is adding
        // nothing this round.
        for body in ["", "{}", "not json at all", r#"{"ipaddress":[123]}"#] {
            let b = parse(body);
            assert!(b.ips.is_empty());
        }
    }

    // A page cut at the ceiling must not lose what is behind the cut: the cursor only moves
    // forward, and nothing past it is ever sent again.
    #[test]
    fn a_page_over_the_ceiling_is_taken_whole_over_several_fetches() {
        let page = || endless(0, 2 * MAX_PER_FETCH + 100);
        let mut feed = Feed::new(Some("77"));
        let mut got = HashSet::new();
        for _ in 0..2 {
            let (out, wait) = feed.step(Ok(page()), 1_000);
            assert_eq!(
                out.iter().map(|b| b.ips.len()).sum::<usize>(),
                MAX_PER_FETCH
            );
            assert!(out.iter().all(|b| b.next_id.is_none()));
            assert_eq!(feed.id, "77", "there is more on this page");
            assert_eq!(wait, Duration::from_secs(PAGE_PAUSE_SECS));
            got.extend(out.into_iter().flat_map(|b| b.ips));
        }
        let (out, _) = feed.step(Ok(page()), 1_000);
        assert_eq!(out.last().unwrap().next_id.as_deref(), Some("1000"));
        assert_eq!(feed.id, "1000");
        got.extend(out.into_iter().flat_map(|b| b.ips));
        assert_eq!(got, page().ips.into_iter().collect());
    }

    #[test]
    fn reserved_addresses_do_not_use_up_the_ceiling() {
        let mut ips: Vec<String> = (0..MAX_PER_FETCH)
            .map(|i| format!("\"10.0.{}.{}\"", i / 256, i % 256))
            .collect();
        ips.push("\"45.134.144.1\"".into());
        let body = format!("{{\"ID\":\"5\",\"ipaddress\":[{}]}}", ips.join(","));
        let (out, _) = Feed::new(None).step(received(200, &body), 1_000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ips, [feed_ip(1)], "the public one behind them");
        assert_eq!(out[0].refused, MAX_PER_FETCH);
        assert_eq!(out[0].next_id.as_deref(), Some("5"));
    }

    // ---- persisting a batch ----

    #[test]
    fn the_resume_point_never_gets_ahead_of_an_unsaved_address() {
        let batch = |last, id: Option<&str>| Batch {
            ips: vec![feed_ip(last)],
            next_id: id.map(str::to_string),
            ..Batch::default()
        };
        let mut unsaved = HashSet::new();
        // The first batch of a page is lost to the disk...
        assert!(save(&mut unsaved, &batch(1, None), |_, _| Err("full".into())).is_err());
        // ...and so is the last one, resume point and all.
        let lost = save(&mut unsaved, &batch(2, Some("200")), |ips, id| {
            assert_eq!((ips.len(), id), (2, Some("200")));
            Err("full".into())
        });
        assert!(lost.is_err());
        // The next resume point to be written takes all of them with it.
        save(&mut unsaved, &batch(3, Some("300")), |ips, id| {
            let mut ips = ips.to_vec();
            ips.sort();
            assert_eq!(ips, [feed_ip(1), feed_ip(2), feed_ip(3)]);
            assert_eq!(id, Some("300"));
            Ok(())
        })
        .unwrap();
        save(&mut unsaved, &batch(4, None), |ips, id| {
            assert_eq!((ips, id), (&[feed_ip(4)][..], None), "nothing is owed now");
            Ok(())
        })
        .unwrap();
    }

    // ---- the feed's cursor ----

    #[test]
    fn only_one_to_twenty_digits_are_an_id() {
        for good in ["1", "100", "1698425647", "18446744073709551615"] {
            assert!(valid_id(good), "{good}");
        }
        for bad in [
            "",
            "none",
            "unauthorized",
            "-1",
            "1.5",
            " 1",
            "1\n",
            "1/../../x",
            "1?a=b",
            "\u{0661}",
            "123456789012345678901",
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_bad_id_in_the_feed_is_neither_followed_nor_handed_on() {
        for bad in ["../../x", "5\\u001b[2J", "", "123456789012345678901"] {
            let page = received(
                200,
                &format!(r#"{{"ipaddress":["45.134.144.1"],"ID":"{bad}"}}"#),
            )
            .unwrap();
            assert!(page.bad_id && page.next_id.is_none(), "{bad:?}");
            let mut feed = Feed::new(Some("77"));
            let (out, wait) = feed.step(Ok(page), 1_000);
            assert_eq!(feed.id, "77", "the last good cursor stands");
            assert!(out.iter().all(|b| b.next_id.is_none()), "nothing to store");
            assert_eq!(out[0].ips, [feed_ip(1)], "the addresses still count");
            assert_eq!(
                wait,
                Duration::from_secs(POLL_SECS),
                "the same page again at once would never end"
            );
        }
    }

    #[test]
    fn a_bad_stored_resume_point_falls_back_to_the_whole_feed() {
        assert_eq!(Feed::new(Some("1698425647")).id, "1698425647");
        assert_eq!(Feed::new(Some("1/../x")).id, FIRST_ID);
        assert_eq!(Feed::new(None).id, FIRST_ID);
    }

    // ---- addresses no block list should contain ----

    #[test]
    fn reserved_space_is_told_from_public_space() {
        for bad in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.31.196.0",
            "192.31.196.255",
            "192.52.193.0",
            "192.52.193.255",
            "192.88.99.1",
            "192.175.48.0",
            "192.175.48.255",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_reserved(bad.parse().unwrap()), "{bad}");
        }
        // The neighbours of each range are ordinary addresses.
        for good in [
            "1.0.0.1",
            "9.255.255.255",
            "11.0.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "126.0.0.1",
            "128.0.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "192.31.195.255",
            "192.31.197.0",
            "192.52.192.255",
            "192.52.194.0",
            "192.88.98.255",
            "192.88.100.0",
            "192.175.47.255",
            "192.175.49.0",
            "192.167.0.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.255",
        ] {
            assert!(!is_reserved(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn a_page_leaves_out_reserved_addresses_and_counts_them() {
        let page = Batch {
            ips: vec![
                Ipv4Addr::UNSPECIFIED,
                feed_ip(1),
                Ipv4Addr::new(10, 0, 0, 1),
                feed_ip(1),
            ],
            next_id: Some("200".into()),
            ..Batch::default()
        };
        let (out, _) = Feed::new(None).step(Ok(page), 1_000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ips, [feed_ip(1)]);
        assert_eq!(out[0].refused, 2);
        assert_eq!(out[0].next_id.as_deref(), Some("200"));

        // Refused entirely: still reported, and the cursor still moves.
        let page = Batch {
            ips: vec![Ipv4Addr::LOCALHOST],
            next_id: Some("300".into()),
            ..Batch::default()
        };
        let (out, _) = Feed::new(None).step(Ok(page), 1_000);
        assert_eq!((out[0].ips.len(), out[0].refused), (0, 1));
        assert_eq!(out[0].next_id.as_deref(), Some("300"));
    }

    // ---- the ceiling ----

    /// The `n`th page of a feed that never ends: `len` public addresses never seen before.
    fn endless(n: usize, len: usize) -> Batch {
        Batch {
            ips: (0..len)
                .map(|i| Ipv4Addr::from(0x2d00_0000 + (n * len + i) as u32))
                .collect(),
            next_id: Some((1_000 + n).to_string()),
            ..Batch::default()
        }
    }

    #[test]
    fn a_feed_that_never_ends_is_capped_and_pauses() {
        let mut feed = Feed::new(None);
        let mut applied = 0;
        let mut n = 0;
        let refused_page = loop {
            let cursor = feed.id.clone();
            let (out, wait) = feed.step(Ok(endless(n, 3_000)), 1_000);
            if out.is_empty() {
                assert_eq!(wait, Duration::from_secs(POLL_SECS));
                assert_eq!(
                    feed.id, cursor,
                    "the page that did not fit is asked for again"
                );
                break n;
            }
            assert_eq!(wait, Duration::from_secs(PAGE_PAUSE_SECS));
            assert!(out.iter().all(|b| b.ips.len() <= BATCH_IPS));
            let (last, rest) = out.split_last().unwrap();
            assert!(last.next_id.is_some() && rest.iter().all(|b| b.next_id.is_none()));
            applied += out.iter().map(|b| b.ips.len()).sum::<usize>();
            n += 1;
            assert!(n < 100, "never capped");
        };
        assert_eq!(applied, 18_000);
        assert!(feed.full && applied <= MAX_HELD);

        // Asking again while full changes nothing, and does not keep old entries alive.
        let later = 1_000 + RETENTION_SECS - 1;
        assert!(feed
            .step(Ok(endless(refused_page, 3_000)), later)
            .0
            .is_empty());
        // An address already held takes no new room, so it is still renewed.
        assert!(!feed.step(Ok(endless(0, 3_000)), later).0.is_empty());

        // Once the old entries expire the same page goes in, with nobody's help.
        let (out, _) = feed.step(Ok(endless(refused_page, 3_000)), later + 1);
        assert_eq!(out.iter().map(|b| b.ips.len()).sum::<usize>(), 3_000);
        assert_eq!(feed.held.len(), 6_000, "the renewed page and the new one");

        assert!(feed.full, "one page that fits is not a feed that caught up");
        feed.step(Ok(Batch::default()), later + 2);
        assert!(!feed.full, "caught up: the next time is a new alarm");
    }

    #[test]
    fn the_ceiling_and_the_filter_hold_across_a_restart() {
        let mut stored = vec![Ipv4Addr::new(192, 168, 1, 1)];
        stored.extend(endless(0, MAX_HELD + 7).ips);
        let stored: Vec<(Ipv4Addr, u32)> = stored.into_iter().map(|ip| (ip, 1_000)).collect();
        let mut feed = Feed::new(Some("500"));
        let back = feed.restore(stored.clone(), 1_000);
        assert_eq!((back.refused, back.over), (1, 7));
        assert!(
            back.ips
                .iter()
                .map(|(ip, _)| ip)
                .eq(stored[1..=MAX_HELD].iter().map(|(ip, _)| ip)),
            "the first ones, the newest"
        );
        let one_more = Batch {
            ips: vec![Ipv4Addr::new(185, 243, 5, 75)],
            next_id: Some("501".into()),
            ..Batch::default()
        };
        assert!(
            feed.step(Ok(one_more), 1_000).0.is_empty(),
            "restored addresses count against the ceiling"
        );
    }

    // A restart used to give every stored address a fresh week, so one the feed gave almost a
    // week ago could stay blocked for almost two.
    #[test]
    fn a_restart_does_not_prolong_a_block() {
        let day = 86_400;
        let now = 100 * day;
        let mut feed = Feed::new(None);
        let back = feed.restore(
            vec![
                (feed_ip(1), now + 50), // the clock went back since
                (feed_ip(2), now),
                (feed_ip(3), now - 6 * day),
                (feed_ip(4), now - RETENTION_SECS + 1),
                (feed_ip(5), now - RETENTION_SECS),
                (feed_ip(6), now - 30 * day),
            ],
            now,
        );
        assert_eq!(
            back.ips,
            [
                (feed_ip(1), RETENTION_SECS),
                (feed_ip(2), RETENTION_SECS),
                (feed_ip(3), day),
                (feed_ip(4), 1),
            ],
            "what is left of the week, and nothing for what is past it"
        );
        // The room they take is given back when their blocks end, not a week from now.
        feed.step(Ok(Batch::default()), now + day);
        let mut held: Vec<_> = feed.held.keys().copied().collect();
        held.sort();
        assert_eq!(held, [feed_ip(1), feed_ip(2)]);
    }

    // Pages that never run out and never add anything reach no ceiling of addresses.
    #[test]
    fn a_feed_that_repeats_itself_waits_for_the_next_poll() {
        let mut feed = Feed::new(None);
        let page = |n: usize| {
            Ok(Batch {
                next_id: Some((n % 2 + 1).to_string()),
                ..endless(0, 10)
            })
        };
        let waits: Vec<u64> = (0..MAX_PAGES)
            .map(|n| feed.step(page(n), 1_000).1.as_secs())
            .collect();
        assert!(waits[..MAX_PAGES - 1].iter().all(|w| *w == PAGE_PAUSE_SECS));
        assert_eq!(waits[MAX_PAGES - 1], POLL_SECS);

        // The cursor not moving at all is noticed at once.
        let same = Batch {
            next_id: Some(feed.id.clone()),
            ..endless(0, 10)
        };
        assert_eq!(feed.step(Ok(same), 1_000).1.as_secs(), POLL_SECS);
    }

    // ---- the thread ----

    #[test]
    fn a_receiver_nobody_drains_stops_the_fetching() {
        let (called, calls) = mpsc::channel();
        let (slept, sleeps) = mpsc::channel();
        let mut n = 0;
        let rx = spawn_with(
            Feed::new(None),
            true,
            move |_| {
                n += 1;
                let _ = called.send(());
                Ok(endless(n, 10))
            },
            move |wait| {
                let _ = slept.send(wait);
            },
        )
        .expect("enforcing");
        // One page is one batch here: QUEUE of them wait, one more is held by the thread.
        let quiet = Duration::from_millis(200);
        let count = || std::iter::from_fn(|| calls.recv_timeout(quiet).ok()).count();
        assert_eq!(count(), QUEUE + 1);
        assert_eq!(
            sleeps.try_iter().collect::<Vec<_>>(),
            [Duration::from_secs(1); QUEUE],
            "and it paused after every page it delivered"
        );
        assert_eq!(rx.recv().unwrap().ips.len(), 10);
        assert_eq!(count(), 1, "taking one makes room for one");
    }

    #[test]
    fn without_an_enforcer_nothing_is_fetched() {
        let (called, calls) = mpsc::channel::<()>();
        let rx = spawn_with(
            Feed::new(None),
            false,
            move |_| {
                let _ = called.send(());
                Ok(Batch::default())
            },
            |_| {},
        );
        assert!(rx.is_none());
        assert_eq!(
            calls.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected),
            "the fetch was dropped unused, not left to a thread"
        );
    }

    // ---- applying a batch ----

    fn feed_ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(45, 134, 144, last)
    }

    // THE DEFECT. The kernel write's result was discarded, and the count was the
    // batch size less the addresses refused locally. So a map that is full, or
    // not writable, or not there, produced "N addresses condemned" having
    // blocked none of them -- while the perimeter's own block path, four hundred
    // lines away, alarms on exactly that failure. One rule, two behaviours, and
    // the silent one is on the path fed by a third party.
    #[test]
    fn a_refused_kernel_write_is_not_counted_as_condemned() {
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(
            &batch,
            |_| None,
            |_| false,
            |a| {
                if a == feed_ip(2) {
                    Err("map is full".into())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(
            out.blocked, 2,
            "an address the kernel refused was never condemned"
        );
        assert_eq!(
            out.failed,
            vec![(feed_ip(2), "map is full".to_string())],
            "and the refusal must be reportable, with its reason"
        );
    }

    // The whole feed refused is the case that matters most: the integration
    // looks healthy and protects nothing.
    #[test]
    fn a_feed_that_blocks_nothing_reports_nothing_condemned() {
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(&batch, |_| None, |_| false, |_| Err("no map".into()));
        assert_eq!(out.blocked, 0);
        assert_eq!(out.failed.len(), 3);
    }

    // NEGATIVE CONTROL. The happy path must be untouched: every address the
    // kernel accepted is still counted exactly once.
    #[test]
    fn every_accepted_address_is_still_counted_once() {
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(&batch, |_| None, |_| false, |_| Ok(()));
        assert_eq!(out.blocked, 3);
        assert!(out.failed.is_empty());
        assert!(out.exempt.is_empty());
        assert!(out.known.is_empty());
    }

    // NEGATIVE CONTROL. A local refusal is not a failure. Conflating the two
    // would turn every ignore-list hit into an alarm.
    #[test]
    fn a_local_refusal_is_not_a_kernel_failure() {
        let batch = [feed_ip(1), feed_ip(2)];
        let out = apply(
            &batch,
            |a| (a == feed_ip(1)).then(|| "10.0.0.0/8".to_string()),
            |a| a == feed_ip(2),
            |_| Ok(()),
        );
        assert_eq!(out.blocked, 0, "neither address reached the kernel");
        assert!(out.failed.is_empty(), "a refusal we made is not a failure");
        assert_eq!(out.exempt, vec![(feed_ip(1), "10.0.0.0/8".to_string())]);
        assert_eq!(out.known, vec![feed_ip(2)]);
    }

    // Precedence, and that a refused address touches nothing. The ignore list
    // outranks a learned registration, and neither reaches the map.
    #[test]
    fn a_refused_address_never_reaches_the_kernel() {
        let seen = std::cell::RefCell::new(Vec::new());
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(
            &batch,
            |a| (a == feed_ip(1)).then(|| "10.0.0.0/8".to_string()),
            |a| a == feed_ip(1) || a == feed_ip(2),
            |a| {
                seen.borrow_mut().push(a);
                Ok(())
            },
        );
        assert_eq!(
            *seen.borrow(),
            vec![feed_ip(3)],
            "only the address nothing refused is written"
        );
        assert_eq!(
            out.exempt.len(),
            1,
            "the curated list outranks the learned registration"
        );
        assert!(out.known.iter().all(|a| *a != feed_ip(1)));
        assert_eq!(out.blocked, 1);
    }

    // An empty batch says nothing at all -- there is no line to print, and the
    // caller must not be told a total that did not move.
    #[test]
    fn an_empty_batch_condemns_nothing() {
        let out = apply(&[], |_| None, |_| false, |_| Ok(()));
        assert_eq!(out, Applied::default());
        assert_eq!(out.blocked, 0);
    }

    // The counter and the report must agree. A count that is not the number of
    // accepted writes is the defect in another shape.
    #[test]
    fn the_count_always_equals_the_writes_the_kernel_accepted() {
        for failing in 0..=4usize {
            let batch: Vec<Ipv4Addr> = (1..=4).map(feed_ip).collect();
            let out = apply(
                &batch,
                |_| None,
                |_| false,
                |a| {
                    if (a.octets()[3] as usize) <= failing {
                        Err("refused".into())
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(
                out.blocked as usize,
                4 - failing,
                "failing={failing}: condemned must equal the accepted writes"
            );
            assert_eq!(out.failed.len(), failing, "failing={failing}");
        }
    }
}
