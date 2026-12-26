//! Perimeter — noise removal by user-agent signature and URI shape.
//!
//! **It does not exist to catch fraud.** It exists to keep garbage out of the behavioural
//! baseline: if scanning feeds a pair's baseline, the model learns that a burst to a
//! strange destination is normal there, and the defence poisons itself (`SPEC.md` §7).
//!
//! It is also the **product's retention hook**: a packet removed here dies at `XDP_DROP`
//! and therefore **never appears in sngrep** — the operator installs it, opens a capture,
//! and the garbage is gone.
//!
//! Calibrated expectations, and they are modest: in the Java-era TFPS the user-agent rule
//! fired 260 times over 19 months, with the list frozen at 16 signatures for a decade. As
//! *detection* that is nearly useless — a competent attacker uses a normal UA. As a
//! **volume filter** it is adequate, because lazy scanners with default UAs are the vast
//! majority of packets.

/// Known tool signatures.
///
/// Inherited from the `dialplan` table (dpid 99997) of the 2023 TFPS, converted from regex
/// to simple matching — every one of them was a start anchor or a literal string, and a
/// prefix matcher avoids a regex dependency on the hot path.
static SIGNATURES: &[(&str, Match)] = &[
    ("sipcli", Match::Prefix),
    ("friendly", Match::Prefix),
    ("VaxUserAgent", Match::Prefix),
    ("VaxSIPUserAgent", Match::Prefix),
    ("sivus", Match::Prefix),
    ("Nsauditor", Match::Prefix),
    ("SipReg", Match::Prefix),
    ("Custom SIP", Match::Prefix),
    ("Nmap NSE", Match::Prefix),
    ("sipscan", Match::Prefix),
    ("sipsorcery", Match::Prefix),
    ("pplsip", Match::Prefix),
    ("SipClient", Match::Prefix),
    ("sipvicious", Match::Prefix),
    ("smap", Match::Exact),
    ("PBX", Match::Exact),
    ("Trixbox", Match::Exact),
    ("opensip", Match::Exact),
];

/// Injection patterns that show up in attack URIs.
///
/// Inherited from rule **R12** of the 2023 `tfps.m4`, which ran seven checks over `$au`,
/// `$ru`, `$rU`, `$fU`, `$fu` and `Contact`. Unlike a user-agent, this has **no innocent
/// explanation** in a dialled Request-URI: no real destination carries a single quote or
/// `--`. The engine deliberately scans only the Request-URI, not From/To user names, which
/// can legitimately be names (`o'brien@`, `select@`).
static INJECTION: &[&str] = &[
    "'",   // single quote — the classic
    "%27", // percent-encoded single quote
    "--",  // SQL comment
    "\\",  // escape
    "%24", // `$`
    "%60", // backtick
    "==", "?=?",   // seen in the field
    "union", // `UNION SELECT`
    "select", ";", // command separator outside a parameter
];

/// Parameters that legitimately sit in the **user part** of a SIP URI, because a `tel:` URI
/// converted to SIP carries its parameters there (RFC 3261 §19.1.6).
///
/// RFC 3966 (`ext`, `isub`, `phone-context`), RFC 4694 number portability (`npdi`, `rn`,
/// `rn-context`, `cic`, `cic-context`), RFC 4904 trunk groups (`tgrp`, `trunk-context`), RFC
/// 4715 (`isub-encoding`), RFC 4759 (`enumdi`), RFC 2806 (`postd`, `tsp`), and the carrier
/// ones in common use: calling-party category and line type (`cpc`, `oli`, `isup-oli`),
/// STIR/SHAKEN (`verstat`) and destination trunk group (`dtg`).
static USER_PARAMS: &[&str] = &[
    "ext",
    "isub",
    "phone-context",
    "npdi",
    "rn",
    "rn-context",
    "cic",
    "cic-context",
    "tgrp",
    "trunk-context",
    "isub-encoding",
    "enumdi",
    "postd",
    "tsp",
    "cpc",
    "oli",
    "isup-oli",
    "verstat",
    "dtg",
];

/// Scanner **identities** — markers that give a scanning source away in its `From`, `To`,
/// `Contact` or Request-URI, not in its `User-Agent`. Two kinds live here: research scanners
/// that **self-identify** (Censys, Shodan, LeakIX and friends publish who they are so people
/// can opt out — a real caller is never `@censys.io`), and tool/service domains that only a
/// scanner uses. Matched case-insensitively as whole words of the URI's `user@host`, so
/// `censysinspect@censys.io` and `<sip:...@sip5060.net>` are both caught, and a caller named
/// Tiwari is not `iwar`.
///
/// The bar for adding one: it must not appear in legitimate traffic. Domains and tool names
/// clear it; a bare word like `test` or an extension like `100` does not, and is left out.
static SCANNER_IDS: &[&str] = &[
    // Research / measurement scanners that announce themselves.
    "censys.io",
    "censysinspect",
    "shodan.io",
    "shodan",
    "leakix",
    "l9scan",
    "l9tcpid",
    "internet-measurement.com",
    "internetmeasurement",
    "projectdiscovery",
    "binaryedge",
    "bufferover",
    "rapid7",
    "stretchoid",
    "netsystemsresearch",
    "onyphe",
    // Scanning tools/services that show up in From/To/Contact.
    "sip5060.net",
    "sipvicious",
    "friendly-scanner",
    "friendly-request",
    "sundayddr",
    "sipcli",
    "sipsak",
    "sip-scan",
    "siposkope",
    "sipptk",
    "vaxsipuseragent",
    "iwar",
    "warvox",
    "siprecon",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    /// Starts with the signature. Covers `^sipcli`, `^friendly`, and so on.
    Prefix,
    /// Equals the signature exactly. Covers `^PBX$`, `^Trixbox$`, `^opensip$` — anchored
    /// at both ends, because `PBX` as a prefix would match a real PBX's legitimate UA.
    Exact,
}

/// Noise filter, with per-signature counts.
///
/// The counting is not decoration: `SPEC.md` §12 requires reporting patterns that match
/// zero times. A signature that has not fired in three months is rotten, and the operator
/// needs to know — precisely what `fail2ban` never did.
#[derive(Debug, Clone)]
pub struct NoiseFilter {
    hits: Vec<u64>,
    /// Signatures added from a file, with their own counts.
    extra: Vec<(String, Match, u64)>,
    /// Injection patterns added from a file.
    extra_injection: Vec<String>,
    injections: u64,
    /// Scanner identity markers added from a file.
    extra_scanners: Vec<String>,
    scanner_hits: u64,
}

impl Default for NoiseFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl NoiseFilter {
    pub fn new() -> Self {
        Self {
            hits: vec![0; SIGNATURES.len()],
            extra: Vec::new(),
            extra_injection: Vec::new(),
            injections: 0,
            extra_scanners: Vec::new(),
            scanner_hits: 0,
        }
    }

    /// Does the user-agent match a known scanning-tool signature?
    ///
    /// Case-insensitive comparison: the 2023 TFPS had `^[sS][iI][vV][uU][sS]` written out
    /// by hand for exactly this reason.
    pub fn is_noise(&mut self, user_agent: Option<&str>) -> Option<&'static str> {
        let ua = user_agent?.trim();
        if ua.is_empty() {
            // A missing user-agent is common in legitimate traffic (the Java-era TFPS saw
            // 6,843 INVITEs with no UA). Absence is **not** noise.
            return None;
        }
        for (i, (sig, kind)) in SIGNATURES.iter().enumerate() {
            if matches_sig(ua, sig, *kind) {
                self.hits[i] += 1;
                return Some(sig);
            }
        }
        // File signatures come second: the built-ins keep the report's stable counts.
        for (sig, kind, n) in &mut self.extra {
            if matches_sig(ua, sig, *kind) {
                *n += 1;
                return Some("<file>");
            }
        }
        None
    }

    /// Signatures and how many times each matched, for the report.
    pub fn hits(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        SIGNATURES
            .iter()
            .zip(&self.hits)
            .map(|((sig, _), n)| (*sig, *n))
    }

    /// Adds a user-agent signature coming from a file.
    ///
    /// **It adds, never replaces.** A file that replaced would make an operator who writes
    /// three lines silently lose the 18 built-ins — a silent downgrade, precisely the
    /// failure this project condemns in `fail2ban`.
    ///
    /// Syntax: `text` matches by prefix; `=text` matches exactly (equivalent to `^…$`).
    pub fn add_signature(&mut self, raw: &str) {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            return;
        }
        let (kind, sig) = match raw.strip_prefix('=') {
            Some(rest) => (Match::Exact, rest.trim()),
            None => (Match::Prefix, raw),
        };
        if !sig.is_empty() {
            self.extra.push((sig.to_string(), kind, 0));
        }
    }

    /// Adds an injection pattern coming from a file.
    pub fn add_injection(&mut self, raw: &str) {
        let raw = raw.trim();
        if !raw.is_empty() && !raw.starts_with('#') {
            self.extra_injection.push(raw.to_ascii_lowercase());
        }
    }

    /// How many signatures the filter knows in total — built-ins plus file entries.
    pub fn signature_count(&self) -> (usize, usize) {
        (SIGNATURES.len(), self.extra.len())
    }

    pub fn injection_count(&self) -> (usize, usize) {
        (INJECTION.len(), self.extra_injection.len())
    }

    /// Does the URI carry an injection pattern?
    ///
    /// **Only the `user@host` part of each URI is examined**, and that boundary is the
    /// whole safety of this rule. Handing it the raw header value scans the *display name*
    /// too, where an apostrophe or a double hyphen is an ordinary surname: `"O'Brien"`,
    /// `"Smith--Jones"`, `"Select Cars Ltd"` were all condemned as SQL injection by the
    /// previous version — and a perimeter block takes the whole source IP off the network
    /// for an hour, so one call from the wrong customer removed their PBX.
    ///
    /// Nor is it applied to the whole message: `Via`, `User-Agent` and the SDP body contain
    /// legitimate characters that would match by accident.
    ///
    /// Within the address, the patterns no address contains (quotes, escapes) count
    /// anywhere. The rest are ordinary text in the wrong place, so they are read as an
    /// attack only in the user part, and only in the shape an attack has:
    ///
    /// - `;` unless what follows is a known `tel:` parameter (`USER_PARAMS`);
    /// - `--` unless it is the `xn--` of an internationalised domain (`;phone-context=`);
    /// - `union` and `select` as whole words, in that order, or `(select`. One such word
    ///   alone is a name (`credit-union@`, `select@`).
    pub fn injection_in_uri(&mut self, uris: &[Option<&str>]) -> Option<&'static str> {
        for raw in uris.iter().flatten() {
            let Some(addr) = uri_addr(raw) else {
                continue;
            };
            let lower = addr.to_ascii_lowercase();
            // An address with no `@` is a host (`REGISTER sip:pbx`), or a bare `tel:`
            // number: neither has a user part to inject into.
            let user = lower.split_once('@').map_or("", |(user, _)| user);
            for pat in INJECTION {
                let hit = match *pat {
                    ";" => user.split(';').skip(1).any(|p| !is_user_param(p)),
                    "--" => has_sql_comment(user),
                    "union" => find_word(user, "union")
                        .is_some_and(|end| find_word(&user[end..], "select").is_some()),
                    "select" => ["(select", "%28select"]
                        .iter()
                        .any(|w| find_word(user, w).is_some()),
                    _ => lower.contains(pat),
                };
                if hit {
                    self.injections += 1;
                    return Some(pat);
                }
            }
            for pat in &self.extra_injection {
                if lower.contains(pat.as_str()) {
                    self.injections += 1;
                    return Some("<file>");
                }
            }
        }
        None
    }

    pub fn injections(&self) -> u64 {
        self.injections
    }

    /// Does any field (`From`, `To`, `Contact`, Request-URI) carry a known scanner identity?
    ///
    /// Only the URI's own `user@host` is read, and a marker must be a whole word of it. The
    /// display name and the parameters (`;tag=`) are chosen by whoever places the call, or
    /// are random, while the source that would be blocked is the trunk that relayed it.
    ///
    /// Applies to **every method** — scanners announce themselves in `OPTIONS` as readily as
    /// in `INVITE` — and catches the self-identifying research scanners the user-agent list
    /// misses, because their tell is the domain, not the UA (Censys, Shodan, LeakIX…).
    pub fn scanner_id(&mut self, fields: &[Option<&str>]) -> Option<&'static str> {
        for field in fields.iter().flatten() {
            let Some(addr) = uri_addr(field) else {
                continue;
            };
            let addr = match addr.split_once('@') {
                Some((user, host)) => {
                    let user = user.split(';').next().unwrap_or("");
                    let host = host.split('?').next().unwrap_or("");
                    format!("{user}@{host}")
                }
                None => addr.split('?').next().unwrap_or("").to_string(),
            };
            let lower = addr.to_ascii_lowercase();
            for id in SCANNER_IDS {
                if find_word(&lower, id).is_some() {
                    self.scanner_hits += 1;
                    return Some(id);
                }
            }
            for id in &self.extra_scanners {
                if find_word(&lower, id).is_some() {
                    self.scanner_hits += 1;
                    return Some("<file>");
                }
            }
        }
        None
    }

    /// Adds a scanner identity marker from a file (lower-cased for case-insensitive match).
    pub fn add_scanner(&mut self, raw: &str) {
        let raw = raw.trim();
        if !raw.is_empty() && !raw.starts_with('#') {
            self.extra_scanners.push(raw.to_ascii_lowercase());
        }
    }

    pub fn scanner_count(&self) -> (usize, usize) {
        (SCANNER_IDS.len(), self.extra_scanners.len())
    }

    pub fn scanner_hits(&self) -> u64 {
        self.scanner_hits
    }

    /// Signatures that never matched — the candidates for being rotten.
    pub fn cold_signatures(&self) -> Vec<&'static str> {
        self.hits()
            .filter(|(_, n)| *n == 0)
            .map(|(s, _)| s)
            .collect()
    }
}

/// How many **failed** authentications within the window condemn a source.
///
/// A failure is a request that **carried a credential** and was answered with another
/// `401`/`407`. That pairing is the whole signal, and it is what separates this from
/// counting challenges: every legitimate `REGISTER` receives a `401` with a nonce before
/// being resent with `Authorization`, so counting challenges would block every customer on
/// the network. A phone with the right password is challenged once and then succeeds; one
/// with the wrong password is challenged again, and again.
///
/// Five in ten minutes matches the `maxretry`/`findtime` defaults of the `fail2ban`
/// Asterisk jail — deliberately, since that threshold has a decade of field use behind it.
/// The difference is where the evidence comes from: the wire, immediately, instead of a log
/// file that the softswitch may not even be writing. Counted per AOR: a success for one
/// account must not wipe a run against another.
pub const AUTH_FAILURES_TO_BLOCK: usize = 5;

/// How many failed authentications within the same window condemn a source **whichever AORs
/// they were for**.
///
/// The per-AOR rule alone leaves a gap: four guesses at each of nine extensions stays under
/// both it and the registration-scan floor. This closes most of it, and the number is set by
/// what must not be hit — a multi-line device whose lines all share one stale password. Each
/// line may fail at most four times in the window before the per-AOR rule applies anyway, so
/// thirty clears seven lines failing at that maximum (28), and nine lines — the most the
/// registration-scan floor allows — retrying every 200 s or slower (27). A device with one
/// or two bad lines is nowhere near it. The volume backstop, 50 in 60 s, is a different
/// scale: it counts attempts that may have succeeded, so it has to be far looser.
pub const AUTH_FAILURES_TOTAL_TO_BLOCK: usize = 30;

/// Window for the failure counter, in seconds.
pub const AUTH_FAILURE_WINDOW_SECS: u32 = 600;

/// Backstop: how many authenticated attempts within a short window condemn a source even
/// when **no response is ever observed**.
///
/// This exists because the failure rule needs to see the softswitch's `401`, and there are
/// real deployments where it never appears: a proxy that drops junk before authenticating
/// it (measured on the reference server: 1 outbound packet in 45 seconds, against hundreds
/// inbound), or a response path over TLS. Without this backstop, a credential-stuffing run
/// against such a server would meet a counter that structurally cannot rise — which is
/// precisely the silent blindness this project exists to avoid.
///
/// It is looser than the failure rule because it cannot tell success from failure, only
/// volume: a legitimate phone sends one per registration cycle, typically every 300 s.
pub const AUTH_ATTEMPTS_TO_BLOCK: usize = 50;

/// Window for the backstop above, in seconds.
///
/// Measured on the reference server: **2 challenges in 45 s** of legitimate traffic, about
/// 2.7/min. Fifty per minute leaves roughly 18× headroom. A large NAT aggregating many
/// phones can still approach it — which is why the rule is a backstop, the block is
/// temporary, and a NAT belongs in `ignoreip`.
pub const AUTH_WINDOW_SECS: u32 = 60;

/// A sliding count of the last `N` events, sized exactly to the threshold it serves.
///
/// If the oldest of `N` timestamps is still inside the window, the threshold has been
/// reached — so nothing older than the last `N` events ever needs storing. Constant memory
/// per source, no allocation, and no background sweep.
#[derive(Debug, Clone)]
pub struct SlidingCount<const N: usize> {
    stamps: [u32; N],
    len: u8,
    next: u8,
}

impl<const N: usize> Default for SlidingCount<N> {
    fn default() -> Self {
        Self {
            stamps: [0; N],
            len: 0,
            next: 0,
        }
    }
}

impl<const N: usize> SlidingCount<N> {
    /// Records an event and reports how many fall inside `span`, and whether that reached
    /// `N`.
    pub fn record(&mut self, now: u32, span: u32) -> (u32, bool) {
        self.stamps[self.next as usize] = now;
        self.next = ((self.next as usize + 1) % N) as u8;
        if (self.len as usize) < N {
            self.len += 1;
        }
        let n = self.count_within(now, span);
        (n, n as usize >= N)
    }

    /// How many events fall inside `span`, without recording one.
    pub fn count_within(&self, now: u32, span: u32) -> u32 {
        self.stamps[..self.len as usize]
            .iter()
            .filter(|s| now.saturating_sub(**s) < span)
            .count() as u32
    }

    /// Forgets everything. Called when a credential is **accepted**: a success means the
    /// earlier rejections were someone typing a password wrong, not an attack.
    pub fn clear(&mut self) {
        self.len = 0;
        self.next = 0;
    }
}

/// The distinct extensions (AORs) one source has probed with REGISTER inside a window,
/// tracked by a hash of the target user with capacity `N`.
///
/// The count is of *distinct* extensions, not raw attempts, and that is the whole safety
/// argument: a legitimate endpoint registers its own one — or, for a multi-line device, its
/// own few — AOR(s), so it never climbs however many times it retransmits or re-registers,
/// and whether or not its responses are ever captured. Only a source spraying REGISTERs
/// across many *different* extensions rises, which is the definition of enumeration.
#[derive(Debug)]
pub struct RegProbes<const N: usize> {
    ids: [u64; N],
    stamps: [u32; N],
    len: u8,
    next: u8,
}

impl<const N: usize> Default for RegProbes<N> {
    fn default() -> Self {
        Self {
            ids: [0; N],
            stamps: [0; N],
            len: 0,
            next: 0,
        }
    }
}

impl<const N: usize> RegProbes<N> {
    /// Records a probe against extension `id` (a hash of the AOR) at `now`, and returns how
    /// many *distinct* extensions fall inside `span`. A repeat of an extension already inside
    /// the window refreshes it without growing the count — so retransmissions and periodic
    /// re-registrations of the same AOR never accumulate.
    pub fn record(&mut self, id: u64, now: u32, span: u32) -> u32 {
        for i in 0..self.len as usize {
            if self.ids[i] == id && now.saturating_sub(self.stamps[i]) < span {
                self.stamps[i] = now;
                return self.count_within(now, span);
            }
        }
        self.ids[self.next as usize] = id;
        self.stamps[self.next as usize] = now;
        self.next = ((self.next as usize + 1) % N) as u8;
        if (self.len as usize) < N {
            self.len += 1;
        }
        self.count_within(now, span)
    }

    /// How many distinct extensions fall inside `span`, without recording one.
    pub fn count_within(&self, now: u32, span: u32) -> u32 {
        self.stamps[..self.len as usize]
            .iter()
            .filter(|s| now.saturating_sub(**s) < span)
            .count() as u32
    }

    /// Forgets one accepted AOR. A success for one extension must not wipe the probes of
    /// every other extension: that was the enumeration bypass.
    pub fn remove(&mut self, id: u64) {
        for i in 0..self.len as usize {
            if self.ids[i] == id {
                self.ids[i] = u64::MAX;
                self.stamps[i] = 0;
            }
        }
    }

    /// Forgets everything. Kept for tests that need a clean ring.
    pub fn clear(&mut self) {
        self.len = 0;
        self.next = 0;
    }
}

/// Failed authentications for one source, tracked **per AOR**.
///
/// A single successful login must not wipe failures recorded while guessing a *different*
/// account: an attacker holding one valid credential could otherwise alternate it with
/// guesses and keep the counter at zero forever.
///
/// The last `AUTH_FAILURES_TOTAL_TO_BLOCK` failures are kept, oldest first. That is enough
/// for both thresholds to be exact: a longer history in the window would already have
/// tripped the total. Allocated on the first failure, so the many sources that never fail
/// cost nothing, and never larger than that.
#[derive(Debug, Clone, Default)]
pub struct AuthFailures {
    entries: Vec<(u64, u32)>,
}

impl AuthFailures {
    /// Records a rejection for `aor`. Reports how many failures fall inside `span` — for that
    /// AOR, or for the whole source when that is the threshold reached — and whether either
    /// threshold was.
    pub fn record(&mut self, aor: u64, now: u32, span: u32) -> (u32, bool) {
        self.entries.retain(|(_, t)| now.saturating_sub(*t) < span);
        if self.entries.len() >= AUTH_FAILURES_TOTAL_TO_BLOCK {
            self.entries.remove(0);
        }
        self.entries.push((aor, now));
        let n = self.count_within(aor, now, span);
        if n as usize >= AUTH_FAILURES_TO_BLOCK {
            return (n, true);
        }
        let total = self.entries.len();
        if total >= AUTH_FAILURES_TOTAL_TO_BLOCK {
            return (total as u32, true);
        }
        (n, false)
    }

    /// How many failures for `aor` fall inside `span`.
    pub fn count_within(&self, aor: u64, now: u32, span: u32) -> u32 {
        self.entries
            .iter()
            .filter(|(a, t)| *a == aor && now.saturating_sub(*t) < span)
            .count() as u32
    }

    /// Forgets the failures for one accepted AOR. Its slots are freed, not blanked: blanks
    /// would push the failures of other AORs out of the history.
    pub fn clear_aor(&mut self, aor: u64) {
        self.entries.retain(|(a, _)| *a != aor);
    }

    /// Forgets everything. Kept for tests that need a clean ring.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// How many issued nonces are remembered per source.
///
/// Above `AUTH_ATTEMPTS_TO_BLOCK`, so a client that collects challenges in parallel and
/// answers them later trips the volume backstop before its nonces are forgotten. Sixteen
/// bytes each, and only sources that are challenged that often hold them all.
pub const NONCES_PER_PEER: usize = 64;

/// How long a nonce is remembered after it was last issued or used, in seconds.
///
/// Servers expire theirs in 30 to 300 s, but a phone may first reuse the one from its
/// previous registration, up to an hour earlier.
pub const NONCE_TTL_SECS: u32 = 3600;

/// The digest nonces a server recently sent to one source, as hashes.
///
/// This is what ties a rejected credential to the address it claims to come from: the
/// challenge is delivered to that address, so whoever echoes its nonce received it. A
/// spoofer does not. The strength is the server's: one that hands the same nonce to
/// several clients (derived from the time alone, for example) lets one of them echo what
/// another was sent.
#[derive(Debug, Default)]
pub struct IssuedNonces {
    /// `(hash, last issued or used)`, least recently touched first.
    seen: Vec<(u64, u32)>,
}

impl IssuedNonces {
    /// The form nonces are kept and compared in. A nonce has no agreed length limit.
    pub fn hash(nonce: &[u8]) -> u64 {
        use std::hash::Hasher;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        h.write(nonce);
        h.finish()
    }

    /// Records a nonce sent to this source. One the server reuses is refreshed, so many
    /// challenges with the same nonce take one slot.
    pub fn issued(&mut self, id: u64, now: u32) {
        if !self.touch(id, now) {
            self.seen
                .retain(|(_, at)| now.saturating_sub(*at) < NONCE_TTL_SECS);
            if self.seen.len() >= NONCES_PER_PEER {
                self.seen.remove(0);
            }
            self.seen.push((id, now));
        }
    }

    /// Was any of these sent to this source? A match is refreshed: a run of guesses on one
    /// nonce must not outlive the memory of it, since each rejection brings a new nonce.
    pub fn echoed(&mut self, ids: &[u64], now: u32) -> bool {
        ids.iter().any(|id| self.touch(*id, now))
    }

    /// The nonces remembered, with when each was last issued or used.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.seen.iter().copied()
    }

    fn touch(&mut self, id: u64, now: u32) -> bool {
        let Some(i) = self
            .seen
            .iter()
            .position(|(n, at)| *n == id && now.saturating_sub(*at) < NONCE_TTL_SECS)
        else {
            return false;
        };
        self.seen.remove(i);
        self.seen.push((id, now));
        true
    }
}

/// Authenticated attempts for one source, regardless of outcome. The volume backstop.
pub type AuthAttempts = SlidingCount<AUTH_ATTEMPTS_TO_BLOCK>;

fn matches_sig(ua: &str, sig: &str, kind: Match) -> bool {
    match kind {
        // Byte comparison, not `ua[..sig.len()]`: the User-Agent is arbitrary UTF-8 and a
        // multibyte character straddling the signature length would panic the daemon.
        Match::Prefix => {
            ua.len() >= sig.len() && ua.as_bytes()[..sig.len()].eq_ignore_ascii_case(sig.as_bytes())
        }
        Match::Exact => ua.eq_ignore_ascii_case(sig),
    }
}

/// Finds `word` in `text` as a whole word and returns the offset just past it.
///
/// A word ends where a letter or digit meets anything else. An edge of `word` that is not
/// itself a letter or digit (`@evil.example`, from a file) needs no boundary, and a
/// percent-escape is one: the `0` in `%20union` is a space, not part of the word.
fn find_word(text: &str, word: &str) -> Option<usize> {
    let (t, w) = (text.as_bytes(), word.as_bytes());
    let (first, last) = (*w.first()?, *w.last()?);
    let ends_in_escape =
        |at: usize| at >= 3 && t[at - 3] == b'%' && t[at - 2..at].iter().all(u8::is_ascii_hexdigit);
    text.match_indices(word)
        .map(|(at, _)| (at, at + w.len()))
        .find(|&(at, end)| {
            let left = !first.is_ascii_alphanumeric()
                || at == 0
                || !t[at - 1].is_ascii_alphanumeric()
                || ends_in_escape(at);
            let right = !last.is_ascii_alphanumeric()
                || t.get(end).is_none_or(|b| !b.is_ascii_alphanumeric());
            left && right
        })
        .map(|(_, end)| end)
}

/// Is this a known user-part parameter, `name` or `name=value`, with a value RFC 3966
/// allows? Text that is not one, such as a space or a second `=`, is an attack hiding
/// behind a legitimate name.
fn is_user_param(p: &str) -> bool {
    let (name, value) = p.split_once('=').unwrap_or((p, ""));
    USER_PARAMS.contains(&name)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.!~*()%[]/:&+$".contains(&b))
}

/// Does the (lower-case) user part contain `--` other than as the `xn--` that starts an
/// internationalised domain label?
fn has_sql_comment(user: &str) -> bool {
    user.match_indices("--").any(|(at, _)| {
        !user[..at]
            .strip_suffix("xn")
            .is_some_and(|before| !before.ends_with(|c: char| c.is_ascii_alphanumeric()))
    })
}

/// The `user@host` of a SIP URI, with the display name and the header parameters removed.
///
/// Everything this rule inspects passes through here. The display name is free text an
/// end-user chose; the parameters (`;tag=`, `;transport=tcp`) are structured and
/// legitimate. Injection lands in the user part or the host, and nowhere else.
fn uri_addr(value: &str) -> Option<&str> {
    // A `From`/`To` value is `[display-name] <addr-spec> *(;param)`, or a bare `addr-spec`
    // with its own `*(;param)`. The scan must reach `user@host` and nothing else.
    //
    // A **quoted** display name is the hazard the first attempt missed: it is free text the
    // caller chose and may contain a literal `sip:` or an apostrophe, so it is skipped
    // before anything else. The bracketed URI is then preferred over a bare one.
    // An escaped quote (`\"`) does not end the name: stopping there would hand the rest of
    // the caller's own text to the scan as if it were the URI.
    let after_name = match value.trim_start().strip_prefix('"') {
        Some(rest) => {
            let mut escaped = false;
            let end = rest.bytes().position(|b| {
                let closes = b == b'"' && !escaped;
                escaped = b == b'\\' && !escaped;
                closes
            });
            match end {
                Some(q) => &rest[q + 1..],
                None => rest,
            }
        }
        None => value,
    };
    let inner = match (after_name.find('<'), after_name.find('>')) {
        (Some(a), Some(b)) if b > a => &after_name[a + 1..b],
        _ => after_name,
    };
    let start = crate::sip::find_scheme(inner)?;
    let rest = &inner[start..];

    // The boundary between the address and its parameters is the `@`: a `;` *before* it is
    // userinfo — a real attack shape, `sip:a;drop@host` — and must be kept; a `;` *after*
    // the host is a legitimate URI parameter (`;transport=tcp`) and is dropped. `>` and
    // whitespace always end it; `?` never does (`sip:?=?@host` is an attack).
    let host_from = rest.find('@').map(|i| i + 1).unwrap_or(0);
    let tail = rest[host_from..]
        .find(['>', ';', ' ', '\t'])
        .map(|i| host_from + i)
        .unwrap_or(rest.len());
    Some(&rest[..tail])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_the_classic_scanners() {
        let mut f = NoiseFilter::new();
        for ua in [
            "friendly-scanner",
            "sipcli/v1.8",
            "pplsip",
            "sipvicious 0.3.3",
            "Nmap NSE",
            "VaxSIPUserAgent/3.0",
        ] {
            assert!(f.is_noise(Some(ua)).is_some(), "should catch {ua}");
        }
    }

    #[test]
    fn does_not_catch_a_legitimate_user_agent() {
        let mut f = NoiseFilter::new();
        for ua in [
            "Grandstream GXP2140 1.0.9.14",
            "Asterisk PBX 18.9.0",
            "Z 5.5.5 rv2.10.16.6",
            "OpenSIPS (3.2.0 (x86_64/linux))",
            "Cisco-SIPGateway/IOS-12.x",
            "FPBX-2.8.1(1.8.20.0)",
        ] {
            assert!(f.is_noise(Some(ua)).is_none(), "false positive on {ua}");
        }
    }

    #[test]
    fn double_anchoring_avoids_a_false_positive_on_a_real_pbx() {
        let mut f = NoiseFilter::new();
        // `^PBX$` from the 2023 TFPS: only a UA that is exactly "PBX" is a scanner.
        assert!(f.is_noise(Some("PBX")).is_some());
        assert!(f.is_noise(Some("PBX Asterisk 18")).is_none());
        assert!(f.is_noise(Some("opensip")).is_some());
        assert!(f.is_noise(Some("OpenSIPS (3.2.0)")).is_none());
    }

    #[test]
    fn a_multibyte_user_agent_does_not_panic() {
        // The prefix matcher compares bytes. An earlier `ua[..sig.len()]` panicked when a
        // multibyte character straddled a signature length; one UDP packet could abort the
        // daemon and (on restart) drop the unpinned XDP block map.
        let mut f = NoiseFilter::new();
        for ua in ["aaaaaé", "éééé", "xéxx", "Grandstream GXP2140"] {
            assert!(f.is_noise(Some(ua)).is_none(), "{ua}");
        }
        // Non-ASCII after a real signature still matches.
        assert!(f.is_noise(Some("sipcli/é")).is_some());
    }

    #[test]
    fn a_missing_user_agent_is_not_noise() {
        // The Java-era TFPS saw 6,843 legitimate INVITEs with no user-agent. Treating
        // absence as noise would discard good traffic — and poison the volume measurement.
        let mut f = NoiseFilter::new();
        assert!(f.is_noise(None).is_none());
        assert!(f.is_noise(Some("")).is_none());
        assert!(f.is_noise(Some("   ")).is_none());
    }

    #[test]
    fn case_does_not_matter() {
        let mut f = NoiseFilter::new();
        assert!(f.is_noise(Some("SIPVICIOUS")).is_some());
        assert!(f.is_noise(Some("SiVuS")).is_some());
    }

    #[test]
    fn catches_injection_in_a_uri() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1001'@pbx.com",
            "sip:admin--@pbx.com",
            "sip:x%27or%271%27=%271@pbx.com",
            "sip:?=?@pbx.com",
            "sip:1 union select@pbx.com",
            "sip:a;drop@pbx.com",
            "SIP:1001'@pbx.com",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_some(),
                "should catch injection in {uri}"
            );
        }
        assert_eq!(f.injections(), 7);
    }

    #[test]
    fn does_not_catch_a_legitimate_uri() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1001@pbx.example.com",
            "<sip:5511999998888@gw.example.com>;tag=abc123",
            "sip:200@10.0.0.5:5060;transport=udp",
            "\"Ext 200\" <sip:200@pbx.com>;tag=x",
            "sip:+5511999998888@carrier.net;user=phone",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_none(),
                "false positive on {uri}"
            );
        }
    }

    #[test]
    fn a_parameter_semicolon_is_not_injection() {
        // `;tag=`, `;transport=` and `;user=phone` are legitimate and frequent. It only
        // counts when the `;` sits in the user part, before the `@`.
        let mut f = NoiseFilter::new();
        assert!(f
            .injection_in_uri(&[Some("sip:200@pbx.com;transport=tcp")])
            .is_none());
        assert!(f.injection_in_uri(&[Some("sip:20;0@pbx.com")]).is_some());
    }

    #[test]
    fn ordinary_display_names_are_not_sql_injection() {
        // Every one of these was blocked by the first version of this rule, because it was
        // handed the whole header value. A perimeter block condemns the source IP for an
        // hour: one call from a customer called O'Brien removed their PBX from the network.
        let mut f = NoiseFilter::new();
        for from in [
            "\"O'Brien\" <sip:1001@pbx.example.com>;tag=abc",
            "\"Smith--Jones\" <sip:1002@pbx.example.com>;tag=abc",
            "\"Sébastien D'Arcy\" <sip:1003@pbx.example.com>;tag=abc",
            "\"Select Cars Ltd\" <sip:1004@pbx.example.com>;tag=abc",
            "\"Credit Union Desk\" <sip:1005@pbx.example.com>;tag=abc",
            "\"Ext == 200\" <sip:1006@pbx.example.com>;tag=abc",
            // A display name that itself contains a URI must not smuggle the scan back
            // into free text.
            "\"call sip:o'brien now\" <sip:1007@pbx.example.com>;tag=abc",
        ] {
            assert_eq!(
                f.injection_in_uri(&[Some("sip:00442039967796@pbx"), Some(from)]),
                None,
                "display name wrongly condemned: {from}"
            );
        }
    }

    #[test]
    fn a_display_name_cannot_hide_an_attack_uri_from_the_scan() {
        // The first fix scoped to the bracketed URI, which a crafted display name could
        // capture: `"<x>" <sip:...>` put the brackets inside the quoted name. These must
        // still be caught.
        let mut f = NoiseFilter::new();
        for uri in [
            "\"<unknown>\" <sip:1001'--@pbx.com>;tag=x",
            "\"Anonymous <hidden>\" <sip:x'or'1'='1@pbx.com>",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_some(),
                "attack hidden behind a display name: {uri}"
            );
        }
    }

    #[test]
    fn a_display_name_that_merely_contains_sip_is_not_an_attack() {
        // The addr-spec is the bracketed URI, not the `sip:` that happens to sit in a
        // quoted name. `"call sip:me; now" <sip:1001@pbx.com>` is a legitimate call.
        let mut f = NoiseFilter::new();
        assert_eq!(
            f.injection_in_uri(&[Some("\"call sip:me; now\" <sip:1001@pbx.com>")]),
            None
        );
    }

    #[test]
    fn a_semicolon_in_a_display_name_is_not_an_attack() {
        // The `;` check must not read the display name, or an ordinary punctuated name
        // trips it.
        let mut f = NoiseFilter::new();
        assert_eq!(
            f.injection_in_uri(&[Some("\"Reception; front desk\" <sip:1001@pbx.com>")]),
            None
        );
    }

    #[test]
    fn an_attack_in_the_user_part_still_fires_after_the_narrowing() {
        // The narrowing must not cost detection: these are the real attack shapes.
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1001'@pbx.com",
            "sip:admin--@pbx.com",
            "sip:x%27or%271%27=%271@pbx.com",
            "sip:?=?@pbx.com",
            "<sip:1 union select@pbx.com>",
            "sip:a;drop@pbx.com",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_some(),
                "attack no longer detected: {uri}"
            );
        }
    }

    #[test]
    fn self_identifying_scanners_are_caught_by_identity() {
        let mut f = NoiseFilter::new();
        // The user's real example: Censys OPTIONS, identified by From/To, not the UA.
        assert_eq!(
            f.scanner_id(&[
                Some("sip:test.echo@sip5060.net"),
                Some("<sip:censysinspect@censys.io>")
            ]),
            Some("sip5060.net")
        );
        assert!(f
            .scanner_id(&[Some("\"censysinspect\" <sip:probe@censys.io>")])
            .is_some());
        assert!(f.scanner_id(&[Some("<sip:100@shodan.io>")]).is_some());
        assert!(f
            .scanner_id(&[Some("<sip:s@internet-measurement.com>")])
            .is_some());
        assert!(f.scanner_id(&[Some("<sip:x@sipvicious.pro>")]).is_some());
        // A legitimate caller is not a scanner.
        assert!(f
            .scanner_id(&[
                Some("sip:5511999998888@carrier.com"),
                Some("<sip:1001@pbx.example.com>")
            ])
            .is_none());
        let mut g = NoiseFilter::new();
        g.add_scanner("mynewscanner.example");
        assert_eq!(
            g.scanner_id(&[Some("<sip:a@mynewscanner.example>")]),
            Some("<file>")
        );
    }

    #[test]
    fn a_caller_name_or_tag_is_not_a_scanner_identity() {
        // The caller picks the display name, the tag is random, and the source that would
        // be blocked is the carrier's trunk.
        let mut f = NoiseFilter::new();
        for field in [
            "\"AMIT TIWARI\" <sip:+15551230000@carrier.example>;tag=1",
            "\"Rapid7 Helpdesk\" <sip:+15551230000@carrier.example>;tag=1",
            "Shodan <sip:1001@carrier.example>",
            "\"x\\\" <sip:probe@censys.io>\" <sip:1001@carrier.example>;tag=1",
            "<sip:1001@carrier.example>;tag=shodan",
            "sip:1001@carrier.example;tag=iwar",
            "<sip:1001;isub=iwar@carrier.example;x=shodan?Subject=leakix>",
            "<sip:tiwari@carrier.example>",
            "<sip:1001@notshodan.example>",
        ] {
            assert_eq!(f.scanner_id(&[Some(field)]), None, "{field}");
        }
        for (field, id) in [
            ("<sip:IWAR@h.example>", "iwar"),
            ("<sip:friendly-scanner@1.1.1.1>;tag=x", "friendly-scanner"),
            ("sip:scan-01.shodan.io:5060", "shodan.io"),
            ("<sip:sipsak;npdi@h.example>", "sipsak"),
        ] {
            assert_eq!(f.scanner_id(&[Some(field)]), Some(id), "{field}");
        }
        f.add_scanner("@evil.example");
        assert!(f.scanner_id(&[Some("sip:1@evil.example")]).is_some());
        assert!(f.scanner_id(&[Some("sip:1@evil.examples")]).is_none());
    }

    #[test]
    fn telephone_parameters_and_ordinary_hosts_are_not_injection() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:+12025551212;npdi;rn=+12025550100@pbx.example.com;user=phone",
            "sip:1234;phone-context=+1@pbx.example.com;user=phone",
            "sip:1234;phone-context=xn--mnchen-3ya.example@pbx.example.com",
            "sip:1234;ext=55;isub=12%2034@pbx.example.com",
            "sip:+1202;CIC=+1-6789;tgrp=TG-1;trunk-context=example.com@gw.example",
            "tel:+12025551212;npdi;rn=+12025550100",
            "sip:100@xn--mnchen-3ya.example",
            "sip:xn--mnchen-3ya.example",
            "sip:100@pbx.creditunion.example",
            "sip:union-select.example",
            "sip:100@select.union.example:5060",
            "sip:credit-union@pbx.example.com",
            "sip:select@pbx.example.com",
            "sip:reunion.selected@pbx.example.com",
            "sip:team(selective)@pbx.example.com",
            "sip:team%28selection%29@pbx.example.com",
        ] {
            assert_eq!(f.injection_in_uri(&[Some(uri)]), None, "{uri}");
        }
        for uri in [
            "sip:a;drop@h",
            "sip:a;npdi;drop@h",
            "sip:a;ext=1 or 1=1@h",
            "sip:a;ext=1'@h",
            "sip:a;npdix@h",
            "sip:a;@h",
            "sip:1%20union%20all%20select%201@h",
            "sip:1+UNION/**/SELECT+1@h",
            "sip:1 or (select 1)@h",
            "sip:1+or+%28SELECT%201%29@h",
            "sip:adminxn--@h",
            "sip:1001@h'x",
        ] {
            assert!(f.injection_in_uri(&[Some(uri)]).is_some(), "{uri}");
        }
    }

    #[test]
    fn issued_nonces_are_bounded_and_refreshed_by_reuse() {
        let mut n = IssuedNonces::default();
        assert!(!n.echoed(&[1], 0), "nothing issued yet");
        n.issued(1, 0);
        // A run of guesses on one nonce, each answered with a new one: still remembered.
        for i in 0..1000 {
            n.issued(1000 + u64::from(i), i);
            assert!(n.echoed(&[7, 1], i), "guess {i}");
        }
        assert_eq!(n.seen.len(), NONCES_PER_PEER);
        // One nonce reused for every challenge takes one slot.
        let mut n = IssuedNonces::default();
        for i in 0..1000 {
            n.issued(1, i);
        }
        assert_eq!(n.seen.len(), 1);
        assert!(n.echoed(&[1], 999 + NONCE_TTL_SECS - 1));
        assert!(!n.echoed(&[1], 999 + 3 * NONCE_TTL_SECS), "aged out");
    }

    #[test]
    fn a_file_adds_and_never_replaces() {
        let mut f = NoiseFilter::new();
        f.add_signature("MyLocalScanner");
        f.add_signature("=ExactlyThis");
        f.add_signature("# ignored comment");
        f.add_signature("   ");

        // The new one works…
        assert!(f.is_noise(Some("MyLocalScanner/2.0")).is_some());
        assert!(f.is_noise(Some("ExactlyThis")).is_some());
        assert!(
            f.is_noise(Some("ExactlyThis and more")).is_none(),
            "= is double-anchored"
        );
        // …and the built-ins still apply. That is the point: it adds, it does not replace.
        assert!(f.is_noise(Some("friendly-scanner")).is_some());
        assert_eq!(
            f.signature_count(),
            (18, 2),
            "comments and blanks do not count"
        );
    }

    #[test]
    fn file_injection_patterns_also_add() {
        let mut f = NoiseFilter::new();
        f.add_injection("xp_cmdshell");
        assert!(f
            .injection_in_uri(&[Some("sip:a xp_cmdshell b@x")])
            .is_some());
        assert!(
            f.injection_in_uri(&[Some("sip:1001'@x")]).is_some(),
            "the built-in still fires"
        );
        assert_eq!(f.injection_count(), (11, 1));
    }

    #[test]
    fn the_legitimate_digest_challenge_does_not_fire() {
        // A phone registers every 300 s. Even across a full hour it comes nowhere close to
        // the volume backstop.
        let mut a = AuthAttempts::default();
        for cycle in 0..12u32 {
            let (_, blocks) = a.record(cycle * 300, AUTH_WINDOW_SECS);
            assert!(!blocks, "periodic legitimate registration must never block");
        }
    }

    #[test]
    fn the_volume_backstop_fires() {
        let mut a = AuthAttempts::default();
        let mut fired = false;
        for i in 0..AUTH_ATTEMPTS_TO_BLOCK as u32 {
            let (_, b) = a.record(1000 + i, AUTH_WINDOW_SECS); // one per second
            fired = b;
        }
        assert!(fired, "20 attempts in 20 s must block");
    }

    #[test]
    fn five_rejected_credentials_condemn_the_source() {
        // The rule that matters: rejections, not challenges. Five in ten minutes is the
        // fail2ban default, and a run of guesses reaches it easily.
        let mut f = AuthFailures::default();
        let mut fired = false;
        for i in 0..AUTH_FAILURES_TO_BLOCK as u32 {
            let (_, b) = f.record(1001, 1000 + i * 30, AUTH_FAILURE_WINDOW_SECS);
            fired = b;
        }
        assert!(fired, "5 rejected credentials in 10 minutes must block");
    }

    #[test]
    fn an_accepted_credential_forgets_the_earlier_rejections() {
        // Someone mistyping a password four times and then getting it right must not be
        // blocked by their next mistake an hour later. Only a *run* of failures is an
        // attack.
        let mut f = AuthFailures::default();
        for i in 0..(AUTH_FAILURES_TO_BLOCK as u32 - 1) {
            assert!(!f.record(1001, 1000 + i, AUTH_FAILURE_WINDOW_SECS).1);
        }
        f.clear_aor(1001);
        let (n, blocks) = f.record(1001, 1100, AUTH_FAILURE_WINDOW_SECS);
        assert_eq!(n, 1, "the successful login wiped the slate");
        assert!(!blocks);
    }

    #[test]
    fn alternating_aors_still_reaches_the_per_aor_threshold() {
        for aors in 2..=5u64 {
            let mut f = AuthFailures::default();
            let fired = (0..aors as u32 * AUTH_FAILURES_TO_BLOCK as u32).any(|i| {
                f.record(u64::from(i) % aors, 1000 + i, AUTH_FAILURE_WINDOW_SECS)
                    .1
            });
            assert!(fired, "{aors} AORs in turn must not hide the run");
        }
    }

    #[test]
    fn failures_spread_over_many_aors_reach_the_total() {
        let mut f = AuthFailures::default();
        for i in 1..=AUTH_FAILURES_TOTAL_TO_BLOCK as u32 {
            let (_, fired) = f.record(u64::from(i), 1000 + i, AUTH_FAILURE_WINDOW_SECS);
            assert_eq!(fired, i as usize == AUTH_FAILURES_TOTAL_TO_BLOCK, "{i}");
        }
    }

    #[test]
    fn an_own_account_cannot_push_other_failures_out_of_the_history() {
        // Fail and then succeed on an account of one's own between guesses. The cleared
        // entries must not use up the room the other failures need.
        let mut f = AuthFailures::default();
        let mut fired = false;
        for i in 0..AUTH_FAILURES_TOTAL_TO_BLOCK as u32 {
            for _ in 0..3 {
                fired |= f.record(u64::MAX - 1, 1000 + i, AUTH_FAILURE_WINDOW_SECS).1;
            }
            f.clear_aor(u64::MAX - 1);
            fired |= f.record(u64::from(i), 1000 + i, AUTH_FAILURE_WINDOW_SECS).1;
        }
        assert!(fired);
    }

    #[test]
    fn a_multi_line_device_with_a_stale_password_stays_under_the_total() {
        // Seven lines at the four failures the per-AOR rule tolerates, and nine lines
        // retrying every 200 s for an hour.
        let mut f = AuthFailures::default();
        for i in 0..28u32 {
            assert!(
                !f.record(u64::from(i % 7), 1000 + i, AUTH_FAILURE_WINDOW_SECS)
                    .1
            );
        }
        let mut f = AuthFailures::default();
        for round in 0..18u32 {
            for line in 0..9u64 {
                assert!(
                    !f.record(line, 1000 + round * 200, AUTH_FAILURE_WINDOW_SECS)
                        .1
                );
            }
        }
    }

    #[test]
    fn the_window_slides_instead_of_resetting() {
        let mut a = AuthAttempts::default();
        // 19 attempts, not enough.
        for i in 0..(AUTH_ATTEMPTS_TO_BLOCK as u32 - 1) {
            assert!(!a.record(1000 + i, AUTH_WINDOW_SECS).1);
        }
        // Much later, an isolated attempt must not add up with the old ones.
        let (n, blocks) = a.record(1000 + AUTH_WINDOW_SECS * 3, AUTH_WINDOW_SECS);
        assert_eq!(n, 1);
        assert!(!blocks);
    }

    #[test]
    fn counts_per_signature_and_reports_the_cold_ones() {
        let mut f = NoiseFilter::new();
        f.is_noise(Some("friendly-scanner"));
        f.is_noise(Some("friendly-scanner"));
        f.is_noise(Some("sipcli/v1.8"));

        let hot: Vec<_> = f.hits().filter(|(_, n)| *n > 0).collect();
        assert_eq!(hot.len(), 2);
        assert!(hot.contains(&("friendly", 2)));
        assert!(hot.contains(&("sipcli", 1)));

        // The rest never matched — that is what the report needs to say.
        assert!(f.cold_signatures().contains(&"pplsip"));
        assert!(!f.cold_signatures().contains(&"friendly"));
    }
}
