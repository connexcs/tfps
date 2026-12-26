//! Just enough SIP parsing for TFPS — and nothing beyond it.
//!
//! This module is **not a SIP stack**. It extracts from a datagram the fields the system
//! needs to decide and to forge a response, and ignores everything else. The boundary is in
//! `SPEC.md` §1: *it does not speak SIP beyond forging responses*.
//!
//! Parsing borrows from the input buffer (zero-copy) unless a header is folded or is not
//! valid UTF-8; then only that header becomes an owned string. The decision path runs per
//! international INVITE, so the common case does not allocate.
//!
//! It is deliberately **as lenient as the stacks behind it**. A message this parser refuses
//! is a message no rule judges, so every form a softswitch tolerates and this module does
//! not is a way past the perimeter.

use std::borrow::Cow;

/// SIP method. Only the ones the system observes; everything else is `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Invite,
    Register,
    Bye,
    Cancel,
    Ack,
    Options,
    Other,
}

impl Method {
    fn from_token(tok: &str) -> Self {
        // SIP methods are case-sensitive and uppercase (RFC 3261 §7.1).
        match tok {
            "INVITE" => Self::Invite,
            "REGISTER" => Self::Register,
            "BYE" => Self::Bye,
            "CANCEL" => Self::Cancel,
            "ACK" => Self::Ack,
            "OPTIONS" => Self::Options,
            _ => Self::Other,
        }
    }
}

/// A SIP request, borrowing from the original buffer.
///
/// The `via`, `from`, `to`, `call_id` and `cseq` fields are kept **raw** because forging a
/// response reuses them literally (RFC 3261 §17.1.3, and `SPEC.md` §8). Not normalising
/// here is deliberate: rewriting what you are about to copy back only creates room for
/// error.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub method: Method,
    /// Raw Request-URI, exactly as it arrived on the request line.
    pub request_uri: Cow<'a, str>,
    pub via: Option<Cow<'a, str>>,
    pub from: Option<Cow<'a, str>>,
    pub to: Option<Cow<'a, str>>,
    pub call_id: Option<Cow<'a, str>>,
    pub cseq: Option<Cow<'a, str>>,
    pub user_agent: Option<Cow<'a, str>>,
    pub p_asserted_identity: Option<Cow<'a, str>>,
    /// The credential presented. Its **presence** is the brute-force signal: a `REGISTER`
    /// carrying `Authorization` is a password attempt, whereas the `401` preceding it is
    /// just the normal challenge.
    pub authorization: Option<Cow<'a, str>>,
    /// A line continuation occurred and was joined into the header value (RFC 3261 §7.3.1).
    pub folded: bool,
    /// The first duplicated singleton header (From/To/Call-ID/CSeq/User-Agent/...); a
    /// second copy makes the message ambiguous, so the engine condemns it rather than
    /// guessing which copy the softswitch will use.
    pub duplicate: Option<&'static str>,
}

impl<'a> Request<'a> {
    /// User part of the Request-URI — the dialled number, still **not canonical**.
    pub fn request_user(&self) -> Option<&str> {
        uri_user(&self.request_uri)
    }

    /// User part of `From` — the A-number, an **unverified assertion** by the sender (see
    /// `CONTEXT.md`, entry "A-number").
    pub fn from_user(&self) -> Option<&str> {
        self.from.as_deref().and_then(uri_user)
    }

    /// User part of `To` — for a REGISTER, the extension (AOR) being registered. The
    /// registration-scan rule counts how many *distinct* ones a single source probes.
    pub fn to_user(&self) -> Option<&str> {
        self.to.as_deref().and_then(uri_user)
    }

    /// The `From` tag, needed to match a forged response.
    pub fn from_tag(&self) -> Option<&str> {
        self.from.as_deref().and_then(|v| param(v, "tag"))
    }

    /// The topmost `Via` `branch` — the transaction matcher of RFC 3261 §17.1.3.
    pub fn via_branch(&self) -> Option<&str> {
        self.via.as_deref().and_then(|v| param(v, "branch"))
    }

    /// Did this request carry a credential?
    ///
    /// **This is the whole authentication signal.** A request without one that receives a
    /// `401` is the normal digest handshake; a request *with* one that receives a `401` is
    /// a rejected password.
    pub fn is_authenticated_attempt(&self) -> bool {
        self.authorization.is_some()
    }
}

/// Extracts the user part from a SIP URI embedded in a header value.
///
/// The display name is free text and may itself contain `sip:`; it is skipped first, the
/// bracketed addr-spec is preferred, and the scheme is matched case-insensitively. Returns
/// a slice into `value`.
fn uri_user(value: &str) -> Option<&str> {
    let v = value.trim_start();
    let after_name = match v.strip_prefix('"') {
        Some(rest) => match rest.find('"') {
            Some(q) => &rest[q + 1..],
            None => rest,
        },
        None => v,
    };
    let inner = match (after_name.find('<'), after_name.find('>')) {
        (Some(a), Some(b)) if b > a => &after_name[a + 1..b],
        _ => after_name,
    };
    let start = find_scheme(inner)?;
    let rest = &inner[start..];
    let end = rest.find('@').unwrap_or_else(|| {
        rest.find(|c: char| c == '>' || c == ';' || c == '?' || c.is_whitespace())
            .unwrap_or(rest.len())
    });
    let user = &rest[..end];
    if user.is_empty() {
        None
    } else {
        Some(user)
    }
}

/// Byte offset just after a case-insensitive `sip:` / `sips:` / `tel:` scheme.
pub(crate) fn find_scheme(value: &str) -> Option<usize> {
    for scheme in ["sip:", "sips:", "tel:"] {
        if let Some(i) = find_ascii_ci(value, scheme) {
            return Some(i + scheme.len());
        }
    }
    None
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Extracts a `;name=value` parameter from a header value.
fn param<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    for part in value.split(';').skip(1) {
        let part = part.trim();
        // A valueless parameter such as `;rport` is legal and must not hide a later
        // `;branch=...`; skip it instead of abandoning the whole header.
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(name) {
            let v = v.trim();
            let end = v
                .find(|c: char| c == ',' || c == '>' || c.is_whitespace())
                .unwrap_or(v.len());
            return Some(&v[..end]);
        }
    }
    None
}

/// Matches a header name, accepting the compact form from RFC 3261 §20.
fn header_is(name: &str, long: &str, compact: Option<&str>) -> bool {
    name.eq_ignore_ascii_case(long) || compact.is_some_and(|c| name.eq_ignore_ascii_case(c))
}

/// A SIP response.
///
/// It carries `via`, `call_id` and `cseq` because a response has to be **matched back to
/// the request that provoked it**: a `401` only means "the credential was wrong" if the
/// request it answers actually carried one. Without that pairing, the challenge every
/// legitimate registration receives is indistinguishable from a failed password.
#[derive(Debug, Clone)]
pub struct Response<'a> {
    pub status: u16,
    pub call_id: Option<Cow<'a, str>>,
    /// Topmost `Via`, copied verbatim from the request by the responder.
    pub via: Option<Cow<'a, str>>,
    pub cseq: Option<Cow<'a, str>>,
}

impl<'a> Response<'a> {
    /// The `branch` of the topmost `Via` — the transaction identifier of RFC 3261 §17.1.3.
    pub fn via_branch(&self) -> Option<&str> {
        self.via.as_deref().and_then(|v| param(v, "branch"))
    }

    /// Is this a **digest challenge** — `401` from a registrar, `407` from a proxy?
    ///
    /// Named in full because `CONTEXT.md` reserves plain "challenge" for a verdict that
    /// diverts a suspicious call to voice verification. Two different things; one word
    /// between them would be a silent bug.
    pub fn is_digest_challenge(&self) -> bool {
        self.status == 401 || self.status == 407
    }

    /// Did the request succeed? Any `2xx`.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Identifies the transaction a request and its responses share.
///
/// The `branch` of the topmost `Via` is the exact identifier (RFC 3261 §17.1.3) and the
/// responder copies it verbatim, so it matches without ambiguity. `Call-ID` + `CSeq` is the
/// fallback for the pre-3261 stacks that still appear in the wild.
///
/// **`CSeq` is part of the key on purpose**: a client retrying a password keeps one
/// `Call-ID` and increments `CSeq`, so keying on `Call-ID` alone would collapse an entire
/// guessing run into a single countable failure.
pub fn transaction_key(
    branch: Option<&str>,
    call_id: Option<&str>,
    cseq: Option<&str>,
) -> Option<String> {
    // Both halves are attacker-controlled and a datagram can carry tens of kilobytes of
    // either, so the key is capped: a real RFC 3261 branch is around forty characters, and
    // an unbounded key would turn the pending-transaction ceiling into a memory multiplier.
    const MAX_KEY_LEN: usize = 128;
    let clip = |s: &str| {
        let mut end = MAX_KEY_LEN.min(s.len());
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_string()
    };
    if let Some(b) = branch {
        if !b.is_empty() {
            return Some(clip(b));
        }
    }
    let c = call_id?;
    Some(clip(&format!("{c}|{}", cseq.unwrap_or(""))))
}

/// A SIP message is either a request or a response. The distinction matters for
/// observability: counting a response as "not SIP" would make an operator conclude they
/// are capturing the wrong interface — and this whole project defines itself by not
/// failing silently.
#[derive(Debug, Clone)]
pub enum Message<'a> {
    Request(Box<Request<'a>>),
    Response(Response<'a>),
    /// The CRLF keepalive of RFC 5626 §4.4.1 — a client behind NAT sends `\r\n\r\n` and
    /// the server replies `\r\n`, purely to hold the NAT pinhole open.
    ///
    /// Its own category out of reporting honesty: on a 5060 port with residential clients
    /// **this is most of the packets**, and counting it as "not SIP" would make an operator
    /// conclude they are capturing the wrong interface.
    Keepalive,
}

/// Parses a SIP datagram, request or response.
pub fn parse(buf: &[u8]) -> Option<Message<'_>> {
    // Keepalive first: the most frequent case and the cheapest to recognise.
    if buf.len() <= 4 && !buf.is_empty() && buf.iter().all(|b| matches!(b, b'\r' | b'\n')) {
        return Some(Message::Keepalive);
    }
    let buf = skip_leading_crlf(buf);
    if is_sip_version(buf) {
        return parse_response(buf).map(Message::Response);
    }
    parse_request(buf).map(|r| Message::Request(Box::new(r)))
}

/// Drops the empty lines before a start line, which RFC 3261 §7.5 tells receivers to ignore.
fn skip_leading_crlf(buf: &[u8]) -> &[u8] {
    let start = buf
        .iter()
        .position(|b| !matches!(b, b'\r' | b'\n'))
        .unwrap_or(buf.len());
    &buf[start..]
}

/// Does this start with `SIP/`? Case-insensitive, as RFC 3261 §7.1 requires.
fn is_sip_version(token: &[u8]) -> bool {
    token
        .get(..4)
        .is_some_and(|v| v.eq_ignore_ascii_case(b"SIP/"))
}

/// The lines of a message, ended by CRLF or a bare LF.
fn lines(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    buf.split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// The tokens of a start line, separated by any run of SP or HTAB.
fn tokens(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|b| is_lws(*b)).filter(|t| !t.is_empty())
}

fn is_lws(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// Splits a header line into its name and raw value. A name that is not valid text matches
/// no header this module knows, so it is reported as empty.
fn split_header(line: &[u8]) -> Option<(&str, &[u8])> {
    let colon = line.iter().position(|b| *b == b':')?;
    let name = core::str::from_utf8(&line[..colon]).unwrap_or("").trim();
    Some((name, &line[colon + 1..]))
}

/// Marks an escaped byte in the output of `text`.
const ESCAPE: char = char::REPLACEMENT_CHARACTER;

/// A trimmed value as text, borrowed unless it holds invalid UTF-8 or `ESCAPE` itself.
///
/// An invalid byte must not hide the message, and it must not make two values equal either:
/// the extensions and transactions counted here are told apart by their text. So byte `0xNN`
/// becomes `ESCAPE` and the private-use character U+E0NN, and an `ESCAPE` that was really on
/// the wire is doubled. Every value then has a text of its own, valid ones included. The
/// characters added are neither ASCII nor whitespace, so they cannot complete a pattern or
/// cut a parameter short.
fn text(raw: &[u8]) -> Cow<'_, str> {
    let raw = raw.trim_ascii();
    if let Ok(s) = core::str::from_utf8(raw) {
        if !s.contains(ESCAPE) {
            return Cow::Borrowed(s);
        }
    }
    let mut out = String::with_capacity(raw.len() + 16);
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            out.push(c);
            if c == ESCAPE {
                out.push(ESCAPE);
            }
        }
        for b in chunk.invalid() {
            out.push(ESCAPE);
            out.extend(char::from_u32(0xE000 + u32::from(*b)));
        }
    }
    Cow::Owned(out)
}

fn parse_response(buf: &[u8]) -> Option<Response<'_>> {
    let mut lines = lines(buf);
    let mut parts = tokens(lines.next()?);
    let _version = parts.next()?;
    let status: u16 = core::str::from_utf8(parts.next()?).ok()?.parse().ok()?;

    #[derive(Clone, Copy)]
    enum Last {
        Via,
        CallId,
        CSeq,
    }

    let mut resp = Response {
        status,
        call_id: None,
        via: None,
        cseq: None,
    };
    let mut last: Option<Last> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        // A server copies the request's headers back, folding included, so a folded header
        // is joined just as it is in a request. Refusing it would let the sender of the
        // request choose which rejections are seen.
        if is_lws(line[0]) {
            let part = text(line);
            match last {
                Some(Last::Via) => append(&mut resp.via, &part),
                Some(Last::CallId) => append(&mut resp.call_id, &part),
                Some(Last::CSeq) => append(&mut resp.cseq, &part),
                None => {}
            }
            continue;
        }
        last = None;
        let Some((name, value)) = split_header(line) else {
            continue;
        };
        // Responses are not used to judge a caller, but they gate auth/completion state.
        // A duplicated transaction header is ambiguous; ignore the whole response rather
        // than let a forged copy move state. Multiple Via is legal; keep the topmost.
        if header_is(name, "Via", Some("v")) {
            if resp.via.is_none() {
                resp.via = Some(text(value));
                last = Some(Last::Via);
            }
        } else if header_is(name, "Call-ID", Some("i")) {
            if resp.call_id.is_some() {
                return None;
            }
            resp.call_id = Some(text(value));
            last = Some(Last::CallId);
        } else if header_is(name, "CSeq", None) {
            if resp.cseq.is_some() {
                return None;
            }
            resp.cseq = Some(text(value));
            last = Some(Last::CSeq);
        }
    }
    Some(resp)
}

/// Parses a SIP datagram.
///
/// Returns `None` when the buffer does not start with a plausible request line. **That is
/// not a system error and never a reason to block** — `SPEC.md` §4: whatever cannot be
/// interpreted falls out of scope and passes.
///
/// Only the header section is read. The body may be anything, and a byte that is not UTF-8
/// in one header affects that header alone.
pub fn parse_request(buf: &[u8]) -> Option<Request<'_>> {
    let mut lines = lines(skip_leading_crlf(buf));
    let mut parts = tokens(lines.next()?);
    let method = Method::from_token(core::str::from_utf8(parts.next()?).unwrap_or(""));
    let request_uri = text(parts.next()?);
    if !is_sip_version(parts.next()?) {
        return None;
    }

    let mut req = Request {
        method,
        request_uri,
        via: None,
        from: None,
        to: None,
        call_id: None,
        cseq: None,
        user_agent: None,
        p_asserted_identity: None,
        authorization: None,
        folded: false,
        duplicate: None,
    };

    #[derive(Clone, Copy)]
    enum Last {
        Via,
        From,
        To,
        CallId,
        CSeq,
        UserAgent,
        PAsserted,
        Authorization,
    }

    let mut last: Option<Last> = None;
    let mut auth_name: Option<&'static str> = None;

    for line in lines {
        if line.is_empty() {
            break; // end of headers; the body (SDP) is irrelevant
        }
        if is_lws(line[0]) {
            req.folded = true;
            let part = &text(line);
            match last {
                Some(Last::Via) => append(&mut req.via, part),
                Some(Last::From) => append(&mut req.from, part),
                Some(Last::To) => append(&mut req.to, part),
                Some(Last::CallId) => append(&mut req.call_id, part),
                Some(Last::CSeq) => append(&mut req.cseq, part),
                Some(Last::UserAgent) => append(&mut req.user_agent, part),
                Some(Last::PAsserted) => append(&mut req.p_asserted_identity, part),
                Some(Last::Authorization) => append(&mut req.authorization, part),
                None => {}
            }
            continue;
        }
        let Some((name, value)) = split_header(line) else {
            last = None;
            continue;
        };

        // Only the topmost Via matters: it is what the response reuses. A second Via is
        // legal (proxies append them), so it is ignored rather than called ambiguous.
        if header_is(name, "Via", Some("v")) {
            if req.via.is_none() {
                req.via = Some(text(value));
                last = Some(Last::Via);
            } else {
                last = None; // a continuation of the ignored Via is not the topmost one
            }
            continue;
        }

        let field = if header_is(name, "From", Some("f")) {
            Some((Last::From, "From"))
        } else if header_is(name, "To", Some("t")) {
            Some((Last::To, "To"))
        } else if header_is(name, "Call-ID", Some("i")) {
            Some((Last::CallId, "Call-ID"))
        } else if header_is(name, "CSeq", None) {
            Some((Last::CSeq, "CSeq"))
        } else if header_is(name, "User-Agent", None) {
            Some((Last::UserAgent, "User-Agent"))
        } else if header_is(name, "P-Asserted-Identity", None) {
            Some((Last::PAsserted, "P-Asserted-Identity"))
        } else {
            None
        };

        if let Some((kind, label)) = field {
            let slot = match kind {
                Last::From => &mut req.from,
                Last::To => &mut req.to,
                Last::CallId => &mut req.call_id,
                Last::CSeq => &mut req.cseq,
                Last::UserAgent => &mut req.user_agent,
                Last::PAsserted => &mut req.p_asserted_identity,
                Last::Via | Last::Authorization => unreachable!(),
            };
            if slot.is_some() {
                req.duplicate.get_or_insert(label);
                last = None;
            } else {
                *slot = Some(text(value));
                last = Some(kind);
            }
            continue;
        }

        if header_is(name, "Authorization", None) || header_is(name, "Proxy-Authorization", None) {
            let label = if header_is(name, "Authorization", None) {
                "Authorization"
            } else {
                "Proxy-Authorization"
            };
            match auth_name {
                Some(prev) if prev == label => {
                    req.duplicate.get_or_insert(label);
                    last = None;
                }
                Some(_) => {
                    // Authorization and Proxy-Authorization are different credentials and
                    // may legitimately coexist; the first is enough for presence.
                    last = None;
                }
                None if req.authorization.is_none() => {
                    req.authorization = Some(text(value));
                    auth_name = Some(label);
                    last = Some(Last::Authorization);
                }
                None => {
                    last = None;
                }
            }
            continue;
        }

        last = None;
    }

    Some(req)
}

/// Visits every digest `nonce` in the headers named by `names`.
///
/// It reads the raw datagram rather than a parsed message because it must see **all** the
/// copies: a server may issue one challenge per algorithm (RFC 8760), and a request may
/// carry `Authorization` and `Proxy-Authorization` together, of which `Request` keeps the
/// first. It is deliberately tolerant (folding, `\n` line ends, spaces round `=`, bytes
/// that are not UTF-8): a nonce missed here is a rejected password that is not counted.
pub fn for_each_nonce(buf: &[u8], names: &[&str], mut visit: impl FnMut(&[u8])) {
    let mut wanted = false;
    let mut value: Vec<u8> = Vec::new();
    let mut lines = buf
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .skip_while(|l| l.is_empty())
        .skip(1); // the request or status line
    loop {
        // The blank line ends the headers; the body never carries a credential.
        let line = lines.next().filter(|l| !l.is_empty());
        if let Some(rest) = line.filter(|l| matches!(l[0], b' ' | b'\t')) {
            if wanted {
                value.push(b' ');
                value.extend_from_slice(rest);
            }
            continue;
        }
        if wanted {
            nonces_in(&value, &mut visit);
        }
        let Some(line) = line else { return };
        value.clear();
        wanted = false;
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            let name = line[..colon].trim_ascii();
            wanted = names
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n.as_bytes()));
            if wanted {
                value.extend_from_slice(&line[colon + 1..]);
            }
        }
    }
}

/// The `nonce` parameters of one `Digest name="value", ...` header value.
///
/// Only those under the `Digest` scheme. A `nonce` in Basic or Bearer credentials is not one
/// the server compares, so echoing it there is not an answer to a challenge. One header may
/// list challenges of several schemes; a word before the parameter name starts the next.
///
/// Commas and equals signs inside a quoted string are text, so a `username` that spells
/// out `nonce=` is not one; `cnonce` is a different parameter.
fn nonces_in(value: &[u8], visit: &mut impl FnMut(&[u8])) {
    let (mut name, mut val) = (Vec::new(), Vec::new());
    let (mut quoted, mut in_value, mut digest) = (false, false, false);
    let mut bytes = value.iter().copied();
    loop {
        let b = bytes.next();
        match b {
            Some(b'"') => quoted = !quoted,
            Some(b'\\') if quoted => val.extend(bytes.next()),
            Some(c) if quoted => val.push(c),
            None | Some(b',') => {
                let mut words = name
                    .split(|c: &u8| c.is_ascii_whitespace())
                    .filter(|w| !w.is_empty());
                let (first, second) = (words.next(), words.next());
                // `scheme`, `scheme name=` or `name=`.
                let (scheme, param) = match (first, second) {
                    (Some(s), Some(p)) => (Some(s), Some(p)),
                    (s, None) if !in_value => (s, None),
                    (p, _) => (None, p),
                };
                if let Some(s) = scheme {
                    digest = s.eq_ignore_ascii_case(b"Digest");
                }
                let v = val.trim_ascii();
                let is_nonce = param.is_some_and(|p| p.eq_ignore_ascii_case(b"nonce"));
                if digest && is_nonce && !v.is_empty() {
                    visit(v);
                }
                name.clear();
                val.clear();
                in_value = false;
                if b.is_none() {
                    return;
                }
            }
            Some(b'=') if !in_value => in_value = true,
            Some(c) if in_value => val.push(c),
            Some(c) => name.push(c),
        }
    }
}

/// Joins one folded continuation (RFC 3261 §7.3.1) into the previous header value.
fn append<'a>(field: &mut Option<Cow<'a, str>>, part: &str) {
    if let Some(v) = field {
        let mut joined = String::with_capacity(v.len() + 1 + part.len());
        joined.push_str(v);
        joined.push(' ');
        joined.push_str(part);
        *field = Some(Cow::Owned(joined));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonces(msg: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        for_each_nonce(msg, &["Authorization", "Proxy-Authorization"], |n| {
            out.push(String::from_utf8_lossy(n).into_owned())
        });
        out
    }

    #[test]
    fn every_nonce_of_every_credential_header_is_read() {
        let msg = b"\r\nREGISTER sip:pbx SIP/2.0\r\n\
            authorization : Digest username=\"a, nonce=\\\"no\\\"\", cnonce=\"no\", NONCE = \"one\"\r\n\
            Proxy-Authorization: Digest nonce=two,\r\n realm=\"x\",\r\n\tnonce=\"three==\"\n\
            Subject: nonce=\"no\" \xff\r\n\
            WWW-Authenticate: Digest nonce=\"no\"\r\n\r\n\
            Authorization: Digest nonce=\"no\"\r\n";
        assert_eq!(nonces(msg), ["one", "two", "three=="]);
    }

    #[test]
    fn only_digest_nonces_are_read() {
        for (h, want) in [
            ("Basic nonce=\"no\"", &[][..]),
            ("Basic dXNlcjpw==, nonce=no", &[]),
            ("Bearer realm=\"x\", nonce=\"no\"", &[]),
            ("Bearer eyJ, nonce=no", &[]),
            ("nonce=no", &[]),
            ("dIgEsT nonce=yes", &["yes"]),
            (
                "Digest realm=\"a\", nonce=\"1\", Negotiate, nonce=\"no\", Digest nonce=\"2\"",
                &["1", "2"],
            ),
        ] {
            let msg = format!("REGISTER sip:pbx SIP/2.0\r\nAuthorization: {h}\r\n\r\n");
            assert_eq!(nonces(msg.as_bytes()), want, "{h}");
        }
    }

    #[test]
    fn a_header_without_a_nonce_yields_none() {
        for h in [
            "",
            "Authorization:",
            "Authorization: Basic dXNlcjpw",
            "Authorization: Digest nonce=\"\"",
            "Authorization: Digest username=\"unterminated, nonce=x",
        ] {
            let msg = format!("REGISTER sip:pbx SIP/2.0\r\n{h}\r\n\r\n");
            assert!(nonces(msg.as_bytes()).is_empty(), "{h}");
        }
        assert!(nonces(b"").is_empty());
    }

    const INVITE: &str = concat!(
        "INVITE sip:9011252612345678@pbx.example.com SIP/2.0\r\n",
        "Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK776asdhds;rport\r\n",
        "Max-Forwards: 70\r\n",
        "From: \"Ext 200\" <sip:200@pbx.example.com>;tag=1928301774\r\n",
        "To: <sip:9011252612345678@pbx.example.com>\r\n",
        "Call-ID: a84b4c76e66710@pc33.example.com\r\n",
        "CSeq: 314159 INVITE\r\n",
        "User-Agent: Grandstream GXP2140 1.0.9.14\r\n",
        "Content-Type: application/sdp\r\n",
        "Content-Length: 131\r\n",
        "\r\n",
        "v=0\r\no=- 53655765 2353687637 IN IP4 10.0.0.5\r\n",
    );

    #[test]
    fn extracts_the_fields_of_an_invite() {
        let r = parse_request(INVITE.as_bytes()).expect("must parse");
        assert_eq!(r.method, Method::Invite);
        assert_eq!(r.request_user(), Some("9011252612345678"));
        assert_eq!(r.from_user(), Some("200"));
        assert_eq!(r.from_tag(), Some("1928301774"));
        assert_eq!(r.via_branch(), Some("z9hG4bK776asdhds"));
        assert_eq!(
            r.call_id.as_deref(),
            Some("a84b4c76e66710@pc33.example.com")
        );
        assert_eq!(r.cseq.as_deref(), Some("314159 INVITE"));
        assert_eq!(
            r.user_agent.as_deref(),
            Some("Grandstream GXP2140 1.0.9.14")
        );
        assert!(!r.folded);
    }

    #[test]
    fn distinguishes_register_with_and_without_a_credential() {
        // Without `Authorization`: the first REGISTER, which only triggers the challenge.
        let without = "REGISTER sip:pbx SIP/2.0\r\nFrom: <sip:1@pbx>\r\n\r\n";
        assert!(parse_request(without.as_bytes())
            .unwrap()
            .authorization
            .is_none());
        // With `Authorization`: a password attempt — the thing that gets counted.
        let with = "REGISTER sip:pbx SIP/2.0\r\n\
                   From: <sip:1@pbx>\r\n\
                   Authorization: Digest username=\"1001\", response=\"abc\"\r\n\r\n";
        let r = parse_request(with.as_bytes()).unwrap();
        assert!(r.authorization.is_some());
        assert_eq!(r.method, Method::Register);
    }

    #[test]
    fn accepts_the_compact_form_and_bare_lf() {
        let msg = "INVITE sip:5511999998888@example.com SIP/2.0\n\
                   v: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bKabc\n\
                   f: <sip:1000@example.com>;tag=xyz\n\
                   t: <sip:5511999998888@example.com>\n\
                   i: call-123\n\
                   CSeq: 1 INVITE\n\
                   \n";
        let r = parse_request(msg.as_bytes()).expect("must parse");
        assert_eq!(r.from_user(), Some("1000"));
        assert_eq!(r.via_branch(), Some("z9hG4bKabc"));
        assert_eq!(r.call_id.as_deref(), Some("call-123"));
    }

    #[test]
    fn only_the_topmost_via_is_kept() {
        let msg = "INVITE sip:1@e.com SIP/2.0\r\n\
                   Via: SIP/2.0/UDP top;branch=FIRST\r\n\
                   Via: SIP/2.0/UDP bottom;branch=SECOND\r\n\
                   \r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.via_branch(), Some("FIRST"));
    }

    #[test]
    fn a_display_name_cannot_hide_the_real_aor() {
        // A valid quoted display name containing its own sip: URI is free text. The real
        // addr-spec is the bracketed one; taking the first "sip:" let an enumerator keep
        // to_user constant while varying the true To.
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   To: \"sip:constant@x\" <sip:1001@pbx>\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.to_user(), Some("1001"));
    }

    #[test]
    fn a_valueless_via_parameter_does_not_hide_the_branch() {
        // `;rport` (no '=') is legal; the parser used to abandon the whole header there,
        // falling back to Call-ID|CSeq and losing the response pairing.
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   Via: SIP/2.0/UDP 10.0.0.5;rport;branch=z9hG4bK1\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.via_branch(), Some("z9hG4bK1"));
    }

    #[test]
    fn the_uri_scheme_is_case_insensitive() {
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   To: <SIP:1001@pbx>\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.to_user(), Some("1001"));
    }

    #[test]
    fn duplicate_singleton_headers_are_flagged() {
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   From: <sip:first@pbx>;tag=a\r\n\
                   From: <sip:second@pbx>;tag=b\r\n\
                   Call-ID: first\r\n\
                   Call-ID: second\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.from_user(), Some("first"), "the first copy is kept");
        assert_eq!(r.duplicate, Some("From"), "the ambiguity is recorded");
    }

    #[test]
    fn a_folded_user_agent_is_joined() {
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   User-Agent:\r\n\
                   \tsipvicious\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert!(r.folded);
        assert_eq!(r.user_agent.as_deref().map(str::trim), Some("sipvicious"));
    }

    #[test]
    fn a_duplicate_transaction_header_in_a_response_is_ignored() {
        // Duplicating a transaction header in a response is ambiguous; ignore the response
        // rather than let a forged copy move auth/completion state. Folding the second copy
        // does not make it less of a duplicate.
        let folded = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP x;branch=z\r\nCall-ID: a\r\nCSeq: 1 INVITE\r\nCSeq:\r\n 2 INVITE\r\n\r\n";
        let duplicate = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP x;branch=z\r\nCall-ID: a\r\nCall-ID: b\r\nCSeq: 1 INVITE\r\n\r\n";
        assert!(parse(folded.as_bytes()).is_none());
        assert!(parse(duplicate.as_bytes()).is_none());
    }

    #[test]
    fn a_folded_response_is_unfolded() {
        let msg = "SIP/2.0 401 Unauthorized\r\n\
                   Via: SIP/2.0/UDP 1.2.3.4\r\n ;branch=z9hG4bK1\r\n\
                   Via: SIP/2.0/UDP 5.6.7.8\r\n ;branch=SECOND\r\n\
                   From: <sip:1001@pbx>\r\n\t;tag=t1\r\n\
                   Call-ID:\r\n c\r\n\
                   CSeq: 1\r\n REGISTER\r\n\r\n";
        let Some(Message::Response(r)) = parse(msg.as_bytes()) else {
            panic!("a folded response must parse");
        };
        assert_eq!(r.status, 401);
        assert_eq!(r.via_branch(), Some("z9hG4bK1"));
        assert_eq!(r.call_id.as_deref().map(str::trim), Some("c"));
        assert_eq!(r.cseq.as_deref(), Some("1 REGISTER"));
    }

    #[test]
    fn a_response_gets_the_same_tolerance_as_a_request() {
        let mut msg = b"\r\nsip/2.0 \t401  Nope\r\nVia: SIP/2.0/UDP h;branch=z\r\n\
                        Reason: \xff\r\nCall-ID: c\xe9\r\nCSeq: 1 REGISTER\r\n\r\n"
            .to_vec();
        msg.extend_from_slice(b"\xff\xfe");
        let Some(Message::Response(r)) = parse(&msg) else {
            panic!("must parse");
        };
        assert_eq!(r.status, 401);
        assert_eq!(r.via_branch(), Some("z"));
        assert_eq!(r.call_id.as_deref(), Some("c\u{fffd}\u{e0e9}"));
    }

    #[test]
    fn values_that_differ_only_in_an_invalid_byte_stay_different() {
        // Replacing both with U+FFFD would let one source probe many extensions, or run many
        // transactions, that this system counts as one.
        let to = |b: u8| {
            let mut m = b"REGISTER sip:pbx SIP/2.0\r\nTo: <sip:10".to_vec();
            m.push(b);
            m.extend_from_slice(b"@pbx>\r\n\r\n");
            parse_request(&m).unwrap().to_user().map(str::to_string)
        };
        assert!(to(0x80).is_some());
        assert_ne!(to(0x80), to(0x81));
    }

    #[test]
    fn no_two_wire_values_have_the_same_text() {
        // An invalid byte against the character with its number, against the escape written
        // out in valid UTF-8, and against U+FFFD; and mixtures of those.
        let mut wire: Vec<Vec<u8>> = (0x80..=0xffu8).map(|b| vec![b]).collect();
        for s in [
            "\u{ff}",
            "\u{80}",
            "\u{a0}",
            "\u{e0ff}",
            "\u{fffd}",
            "\u{fffd}\u{fffd}",
            "\u{fffd}\u{e0ff}",
            "\u{fffd}\u{fffd}\u{e0ff}",
        ] {
            wire.push(s.as_bytes().to_vec());
            wire.push([s.as_bytes(), b"\xff"].concat());
            wire.push([b"\xff", s.as_bytes()].concat());
        }
        wire.sort();
        wire.dedup();
        let texts: std::collections::HashSet<_> = wire.iter().map(|w| text(w)).collect();
        assert_eq!(texts.len(), wire.len());
    }

    #[test]
    fn an_invalid_byte_and_its_valid_lookalike_are_different_transactions() {
        let key = |branch: &[u8]| {
            let m = [b"SIP/2.0 401 X\r\nVia: h;branch=", branch, b"\r\n\r\n"].concat();
            let Some(Message::Response(r)) = parse(&m) else {
                panic!("must parse");
            };
            transaction_key(r.via_branch(), None, None).unwrap()
        };
        assert_ne!(key(b"z\xff"), key("z\u{ff}".as_bytes()));
        assert_ne!(key(b"z\xff"), key("z\u{fffd}\u{e0ff}".as_bytes()));
        // Not cut short at a byte whose character would be whitespace.
        assert_ne!(key(b"z\xa01"), key(b"z\xa02"));
    }

    #[test]
    fn a_folded_lower_via_does_not_reach_the_topmost_one() {
        // The topmost Via has no branch, so one taken from the hop below would be used.
        let msg = "SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP top\r\n\
                   Via: SIP/2.0/UDP lower\r\n ;branch=LOWER\r\n\
                   Call-ID: c\r\nCSeq: 1 REGISTER\r\n\r\n";
        let Some(Message::Response(r)) = parse(msg.as_bytes()) else {
            panic!("must parse");
        };
        assert_eq!(r.via.as_deref(), Some("SIP/2.0/UDP top"));
        assert_eq!(r.via_branch(), None);
    }

    #[test]
    fn a_valid_message_is_still_borrowed() {
        let r = parse_request(INVITE.as_bytes()).unwrap();
        assert!(matches!(r.request_uri, Cow::Borrowed(_)));
        assert!(matches!(r.from, Some(Cow::Borrowed(_))));
        assert!(matches!(r.via, Some(Cow::Borrowed(_))));
    }

    #[test]
    fn a_folded_header_is_flagged() {
        let msg = "INVITE sip:1@e.com SIP/2.0\r\n\
                   From: <sip:200@e.com>\r\n\
                   \t;tag=continuacao\r\n\
                   \r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert!(r.folded, "a line continuation must be flagged");
    }

    #[test]
    fn tel_uri_without_an_at_sign() {
        let msg = "INVITE tel:+5511999998888 SIP/2.0\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.request_user(), Some("+5511999998888"));
    }

    #[test]
    fn a_response_is_not_mistaken_for_junk() {
        // The case that showed up in the first real-traffic run: 8 of 10 packets on port
        // 5060 were responses, and the counter said "not SIP".
        let msg = "SIP/2.0 200 OK\r\n\
                   Via: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bK1\r\n\
                   Call-ID: abc-123\r\n\
                   CSeq: 1 INVITE\r\n\r\n";
        match parse(msg.as_bytes()).expect("must parse") {
            Message::Response(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(r.call_id.as_deref(), Some("abc-123"));
            }
            other => panic!("expected a response, got {other:?}"),
        }
        // And a request is still a request.
        assert!(matches!(
            parse(INVITE.as_bytes()),
            Some(Message::Request(_))
        ));
        // Junk is still junk.
        assert!(parse(b"not sip at all").is_none());
    }

    #[test]
    fn a_nat_keepalive_is_not_junk() {
        // Seen on the first deployment: 6 of 8 packets on a real 5060 were 2-byte
        // payloads. They are softphones behind NAT holding the pinhole open.
        for ka in [&b"\r\n"[..], &b"\r\n\r\n"[..], &b"\n"[..]] {
            assert!(
                matches!(parse(ka), Some(Message::Keepalive)),
                "should recognise a keepalive from {ka:?}"
            );
        }
        // An empty payload is not a keepalive; it is a packet with no content.
        assert!(parse(b"").is_none());
        // And a 4-byte payload that is not CRLF is still junk.
        assert!(parse(b"abcd").is_none());
    }

    #[test]
    fn an_error_response_is_recognised_too() {
        for (raw, code) in [
            ("SIP/2.0 403 Forbidden\r\n\r\n", 403u16),
            ("SIP/2.0 486 Busy Here\r\n\r\n", 486),
        ] {
            match parse(raw.as_bytes()).unwrap() {
                Message::Response(r) => assert_eq!(r.status, code),
                _ => panic!("expected a response"),
            }
        }
    }

    #[test]
    fn non_sip_is_rejected_without_panicking() {
        assert!(parse_request(b"binary junk \xff\xfe").is_none());
        assert!(parse_request(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"").is_none());
        assert!(parse_request(b"INVITE\r\n").is_none());
    }

    #[test]
    fn an_unknown_method_is_not_an_invite() {
        let msg = "SUBSCRIBE sip:1@e.com SIP/2.0\r\n\r\n";
        assert_eq!(parse_request(msg.as_bytes()).unwrap().method, Method::Other);
    }
}
