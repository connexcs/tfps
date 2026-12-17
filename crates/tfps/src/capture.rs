//! Packet capture in both directions.
//!
//! A packet socket bound to `ETH_P_IP` is handed **incoming** frames only: the kernel
//! copies a host's outgoing frames to `ETH_P_ALL` taps alone (`dev_queue_xmit_nit`). When
//! TFPS runs on the softswitch's own host, the softswitch's `401`s therefore never reached
//! it, and the failed-authentication rule could not fire (issue #12).
//!
//! The incoming socket is kept exactly as it was. A second, `ETH_P_ALL` socket carries a
//! classic BPF filter that lets through **outgoing IPv4 frames only**, and none on the
//! loopback, where every frame is already received once as incoming. Whatever is left
//! after that is judged by [`tfps_core::egress::EgressFilter`], which drops forwarded
//! and stacked-device copies.
//!
//! [`Merge`] keeps the two in order: every incoming frame already queued is handed out
//! before a waiting outgoing one. A forwarded frame is queued on its way in before its
//! copy is queued on the way out, so the egress filter always sees the original first.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::time::Timespec;
use socket2::{Domain, Protocol, SockFilter, Socket, Type};

/// `AF_PACKET` on Linux; `socket2` has no constant for it.
const AF_PACKET: i32 = 17;
/// `ETH_P_IP` in network order, as `socket(2)` on `AF_PACKET` expects.
const ETH_P_IP_BE: i32 = 0x0008;
/// `ETH_P_ALL` in network order.
const ETH_P_ALL_BE: i32 = 0x0300;

/// `ETH_P_IP` as the filter's `SKF_AD_PROTOCOL` load returns it (host order).
pub const ETH_P_IP: u32 = 0x0800;
/// `PACKET_OUTGOING` from `<linux/if_packet.h>`.
pub const PACKET_OUTGOING: u32 = 4;

/// Classic BPF, enough for this program (`<linux/filter.h>`).
pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JEQ_K: u16 = 0x15;
pub const BPF_RET_K: u16 = 0x06;
/// Ancillary loads (`SKF_AD_OFF` + field).
pub const SKF_AD_OFF: u32 = 0xffff_f000;
pub const SKF_AD_PROTOCOL: u32 = 0;
pub const SKF_AD_PKTTYPE: u32 = 4;
pub const SKF_AD_IFINDEX: u32 = 8;
/// `BPF_MAXINSNS`.
pub const BPF_MAXINSNS: usize = 4096;

/// One classic BPF instruction: `(code, jt, jf, k)`.
pub type Insn = (u16, u8, u8, u32);

/// Accepts outgoing IPv4 frames on any device but the loopback; drops everything else.
pub fn outgoing_ipv4_program(lo_ifindex: u32) -> Vec<Insn> {
    const ACCEPT: u32 = 0x0004_0000; // the whole frame
    vec![
        /* 0 */ (BPF_LD_W_ABS, 0, 0, SKF_AD_OFF + SKF_AD_PKTTYPE),
        /* 1 */ (BPF_JEQ_K, 0, 5, PACKET_OUTGOING), // not outgoing -> 7
        /* 2 */ (BPF_LD_W_ABS, 0, 0, SKF_AD_OFF + SKF_AD_PROTOCOL),
        /* 3 */ (BPF_JEQ_K, 0, 3, ETH_P_IP), // not IPv4 -> 7
        /* 4 */ (BPF_LD_W_ABS, 0, 0, SKF_AD_OFF + SKF_AD_IFINDEX),
        /* 5 */ (BPF_JEQ_K, 1, 0, lo_ifindex), // loopback -> 7
        /* 6 */ (BPF_RET_K, 0, 0, ACCEPT),
        /* 7 */ (BPF_RET_K, 0, 0, 0),
    ]
}

/// Parses `/sys/class/net/<dev>/ifindex`.
pub fn parse_ifindex(s: &str) -> Option<u32> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The loopback's interface index, `1` when sysfs cannot say (it is `1` on Linux in
/// practice; the read only guards against an unusual namespace).
pub fn loopback_ifindex() -> u32 {
    std::fs::read_to_string("/sys/class/net/lo/ifindex")
        .ok()
        .and_then(|s| parse_ifindex(&s))
        .unwrap_or(1)
}

/// Which way a frame was going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Incoming,
    Outgoing,
}

/// A non-blocking source of frames.
pub trait Tap {
    /// `Ok(None)` when nothing is waiting.
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;

    /// The descriptor to wait on for readiness, when the tap has one. A tap without one
    /// is waited on by short sleeps instead.
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
}

/// How many incoming frames may be handed out in a row before the outgoing tap is read
/// again. Without a bound, a sustained flood of incoming traffic would keep the outgoing
/// socket from ever being read, its buffer would overflow, and the answers a local
/// softswitch sends (the 401s failed-auth blocking needs) would be lost under load.
const BURST: usize = 64;

/// How long an outgoing frame is held back for the incoming frames queued before it was
/// read. A forwarded copy must not be counted before its original (`egress.rs`), but a
/// backlog of incoming frames this old means the host is overloaded, and a late answer is
/// worse than a possibly double-counted one. Well inside the 200 ms duplicate window.
const HOLD_MAX: Duration = Duration::from_millis(100);

/// Outgoing frames held at once. Past this the oldest goes out early.
const HELD_MAX: usize = 4096;

/// Hands out incoming and outgoing frames in an order the egress filter can rely on.
pub struct Merge<I, O> {
    incoming: I,
    outgoing: Option<O>,
    held: VecDeque<(Instant, Vec<u8>)>,
    /// Incoming frames handed out in a row since the outgoing tap was last looked at.
    streak: usize,
    hold_max: Duration,
}

impl<I: Tap, O: Tap> Merge<I, O> {
    pub fn new(incoming: I, outgoing: Option<O>) -> Self {
        Self {
            incoming,
            outgoing,
            held: VecDeque::new(),
            streak: 0,
            hold_max: HOLD_MAX,
        }
    }

    #[cfg(test)]
    fn with_hold_max(mut self, d: Duration) -> Self {
        self.hold_max = d;
        self
    }

    /// Hands out the oldest held outgoing frame.
    fn release_held(&mut self, buf: &mut [u8]) -> Option<(Direction, usize)> {
        let (_, held) = self.held.pop_front()?;
        self.streak = 0;
        let n = held.len().min(buf.len());
        buf[..n].copy_from_slice(&held[..n]);
        Some((Direction::Outgoing, n))
    }

    /// Reads one outgoing frame into the held queue. `false` when none was waiting.
    fn hold_one(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        let Some(out) = self.outgoing.as_mut() else {
            return Ok(false);
        };
        let Some(n) = out.try_recv(buf)? else {
            return Ok(false);
        };
        self.held.push_back((Instant::now(), buf[..n].to_vec()));
        Ok(true)
    }

    /// Whether outgoing frames are being captured at all.
    pub fn sees_outgoing(&self) -> bool {
        self.outgoing.is_some()
    }

    /// The next frame, or `None` when both sources are empty.
    ///
    /// An outgoing frame is held until the incoming frames queued before it was read
    /// have gone out, so the egress filter sees an original before its forwarded copy.
    /// Under a flood that wait is bounded by [`HOLD_MAX`], and the outgoing tap is still
    /// read every [`BURST`] incoming frames so its kernel buffer cannot overflow.
    pub fn poll(&mut self, buf: &mut [u8]) -> io::Result<Option<(Direction, usize)>> {
        loop {
            let overdue = self
                .held
                .front()
                .is_some_and(|(at, _)| at.elapsed() >= self.hold_max);
            if overdue || self.held.len() >= HELD_MAX {
                return Ok(self.release_held(buf));
            }
            // A long run of incoming frames: drain the outgoing tap into the queue.
            if self.streak >= BURST {
                self.streak = 0;
                for _ in 0..BURST {
                    if !self.hold_one(buf)? {
                        break;
                    }
                }
            }
            if let Some(n) = self.incoming.try_recv(buf)? {
                self.streak += 1;
                return Ok(Some((Direction::Incoming, n)));
            }
            // The incoming queue is empty, so everything queued before the held frames
            // were read has been handed out: they may go now.
            if !self.held.is_empty() {
                return Ok(self.release_held(buf));
            }
            self.streak = 0;
            // Held, not returned: look at the incoming queue once more first.
            if !self.hold_one(buf)? {
                return Ok(None);
            }
        }
    }

    /// The next frame, waiting up to `timeout`; `None` when nothing came.
    pub fn recv_timeout(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<Option<(Direction, usize)>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(got) = self.poll(buf)? {
                return Ok(Some(got));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            self.wait(deadline - now)?;
        }
    }

    /// Blocks until a tap is readable or `left` has passed, without spinning.
    fn wait(&self, left: Duration) -> io::Result<()> {
        let in_fd = self.incoming.fd();
        let out_fd = self.outgoing.as_ref().map(|o| o.fd());
        let have_all = in_fd.is_some() && out_fd.as_ref().is_none_or(|f| f.is_some());
        let (Some(in_fd), true) = (in_fd, have_all) else {
            std::thread::sleep(IDLE_STEP.min(left));
            return Ok(());
        };
        let mut fds = vec![PollFd::new(&in_fd, PollFlags::IN)];
        if let Some(Some(fd)) = out_fd.as_ref() {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        let timeout = Timespec {
            tv_sec: left.as_secs() as _,
            tv_nsec: left.subsec_nanos() as _,
        };
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(_) => Ok(()),
            // A signal is not an error: the caller re-checks its deadline.
            Err(rustix::io::Errno::INTR) => Ok(()),
            Err(e) => Err(io::Error::from(e)),
        }
    }
}

/// How long a tap without a descriptor sleeps between looks. Short against any SIP timer.
const IDLE_STEP: Duration = Duration::from_millis(2);

/// A packet socket read without blocking.
pub struct SocketTap(Socket);

impl Tap for SocketTap {
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            match self.0.read(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn fd(&self) -> Option<BorrowedFd<'_>> {
        Some(self.0.as_fd())
    }
}

/// The incoming socket, as TFPS always opened it.
pub fn open_incoming() -> io::Result<SocketTap> {
    let s = Socket::new(
        Domain::from(AF_PACKET),
        Type::DGRAM,
        Some(Protocol::from(ETH_P_IP_BE)),
    )?;
    s.set_nonblocking(true)?;
    Ok(SocketTap(s))
}

/// The outgoing socket: `ETH_P_ALL` narrowed by [`outgoing_ipv4_program`].
pub fn open_outgoing(lo_ifindex: u32) -> io::Result<SocketTap> {
    let s = Socket::new(
        Domain::from(AF_PACKET),
        Type::DGRAM,
        Some(Protocol::from(ETH_P_ALL_BE)),
    )?;
    let prog: Vec<SockFilter> = outgoing_ipv4_program(lo_ifindex)
        .into_iter()
        .map(|(code, jt, jf, k)| SockFilter::new(code, jt, jf, k))
        .collect();
    s.attach_filter(&prog)?;
    s.set_nonblocking(true)?;
    let mut tap = SocketTap(s);
    // Frames queued between socket() and the filter went in unfiltered: discard them.
    let mut scratch = vec![0u8; 65_536];
    while tap.try_recv(&mut scratch)?.is_some() {}
    Ok(tap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    /// The packet metadata the program looks at.
    struct Frame {
        pkttype: u32,
        protocol: u32,
        ifindex: u32,
    }

    /// A classic BPF interpreter for the instructions the program may use. Anything else
    /// panics, so a program that grows a new instruction must grow this too.
    fn run(prog: &[Insn], f: &Frame) -> u32 {
        let mut a = 0u32;
        let mut pc = 0usize;
        loop {
            let (code, jt, jf, k) = prog[pc];
            match code {
                BPF_LD_W_ABS => {
                    a = match k.wrapping_sub(SKF_AD_OFF) {
                        SKF_AD_PROTOCOL => f.protocol,
                        SKF_AD_PKTTYPE => f.pkttype,
                        SKF_AD_IFINDEX => f.ifindex,
                        other => panic!("unexpected load at ancillary offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JEQ_K => pc += 1 + usize::from(if a == k { jt } else { jf }),
                BPF_RET_K => return k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    fn accepts(lo: u32, pkttype: u32, protocol: u32, ifindex: u32) -> bool {
        run(
            &outgoing_ipv4_program(lo),
            &Frame {
                pkttype,
                protocol,
                ifindex,
            },
        ) > 0
    }

    const HOST: u32 = 0;
    const BROADCAST: u32 = 1;
    const MULTICAST: u32 = 2;
    const OTHERHOST: u32 = 3;

    #[test]
    fn an_outgoing_ipv4_frame_on_a_real_device_is_accepted() {
        assert!(accepts(1, PACKET_OUTGOING, ETH_P_IP, 2));
    }

    #[test]
    fn incoming_frames_of_every_kind_are_left_to_the_incoming_socket() {
        for t in [HOST, BROADCAST, MULTICAST, OTHERHOST] {
            assert!(!accepts(1, t, ETH_P_IP, 2), "pkttype {t}");
        }
    }

    #[test]
    fn outgoing_frames_that_are_not_ipv4_are_dropped() {
        for proto in [0x86DD, 0x0806, 0x8100, 0, 0xFFFF] {
            assert!(
                !accepts(1, PACKET_OUTGOING, proto, 2),
                "protocol {proto:#x}"
            );
        }
    }

    #[test]
    fn the_loopback_is_left_out_because_it_already_arrives_as_incoming() {
        assert!(!accepts(1, PACKET_OUTGOING, ETH_P_IP, 1));
    }

    #[test]
    fn the_loopback_index_is_taken_from_the_argument_not_assumed() {
        assert!(!accepts(7, PACKET_OUTGOING, ETH_P_IP, 7));
        assert!(accepts(7, PACKET_OUTGOING, ETH_P_IP, 1));
    }

    #[test]
    fn the_program_is_one_the_kernel_will_load() {
        for lo in [0, 1, u32::MAX] {
            let prog = outgoing_ipv4_program(lo);
            assert!(!prog.is_empty() && prog.len() <= BPF_MAXINSNS);
            for (pc, &(code, jt, jf, _)) in prog.iter().enumerate() {
                if code == BPF_JEQ_K {
                    assert!(
                        pc + 1 + usize::from(jt) < prog.len(),
                        "jt out of range at {pc}"
                    );
                    assert!(
                        pc + 1 + usize::from(jf) < prog.len(),
                        "jf out of range at {pc}"
                    );
                }
            }
            assert_eq!(
                prog.last().map(|i| i.0),
                Some(BPF_RET_K),
                "ends in a return"
            );
        }
    }

    #[test]
    fn an_ifindex_is_parsed_from_sysfs_text() {
        assert_eq!(parse_ifindex("1\n"), Some(1));
        assert_eq!(parse_ifindex("42"), Some(42));
        assert_eq!(parse_ifindex("4294967295\n"), Some(u32::MAX));
    }

    #[test]
    fn a_malformed_ifindex_is_rejected_not_guessed() {
        for s in [
            "",
            "\n",
            "abc",
            "-1",
            "1\0",
            "1 2",
            "\\1",
            "4294967296",
            "0x1",
            "1.0",
        ] {
            assert_eq!(parse_ifindex(s), None, "{s:?}");
        }
    }

    type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;

    /// A fake tap over a shared queue, so one tap's read can enqueue on another.
    #[derive(Clone)]
    struct Fake {
        q: Queue,
        on_read: Option<(Queue, Vec<u8>)>,
        fail: bool,
    }

    impl Fake {
        fn new(items: &[&[u8]]) -> Self {
            Self {
                q: Rc::new(RefCell::new(items.iter().map(|i| i.to_vec()).collect())),
                on_read: None,
                fail: false,
            }
        }
    }

    impl Tap for Fake {
        fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            if self.fail {
                return Err(io::Error::other("tap broke"));
            }
            let Some(item) = self.q.borrow_mut().pop_front() else {
                return Ok(None);
            };
            if let Some((other, pkt)) = self.on_read.take() {
                other.borrow_mut().push_back(pkt);
            }
            let n = item.len().min(buf.len());
            buf[..n].copy_from_slice(&item[..n]);
            Ok(Some(n))
        }
    }

    fn drain(m: &mut Merge<Fake, Fake>) -> Vec<(Direction, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        while let Some((d, n)) = m.poll(&mut buf).expect("poll") {
            out.push((d, buf[..n].to_vec()));
        }
        out
    }

    use Direction::{Incoming as In, Outgoing as Out};

    #[test]
    fn without_an_outgoing_socket_only_incoming_frames_flow() {
        let mut m = Merge::<Fake, Fake>::new(Fake::new(&[b"a", b"b"]), None);
        assert!(!m.sees_outgoing());
        assert_eq!(
            drain(&mut m),
            vec![(In, b"a".to_vec()), (In, b"b".to_vec())]
        );
    }

    #[test]
    fn both_directions_are_delivered() {
        let mut m = Merge::new(Fake::new(&[b"req"]), Some(Fake::new(&[b"401"])));
        assert!(m.sees_outgoing());
        assert_eq!(
            drain(&mut m),
            vec![(In, b"req".to_vec()), (Out, b"401".to_vec())]
        );
    }

    #[test]
    fn an_outgoing_frame_waits_for_incoming_frames_queued_before_it_was_read() {
        // Reading the outgoing copy reveals that its incoming original has been queued
        // meanwhile: the original must still come out first.
        let incoming = Fake::new(&[]);
        let mut outgoing = Fake::new(&[b"fwd"]);
        outgoing.on_read = Some((incoming.q.clone(), b"orig".to_vec()));
        let mut m = Merge::new(incoming, Some(outgoing));
        assert_eq!(
            drain(&mut m),
            vec![(In, b"orig".to_vec()), (Out, b"fwd".to_vec())]
        );
    }

    #[test]
    fn nothing_waiting_is_none_not_an_error() {
        let mut m = Merge::new(Fake::new(&[]), Some(Fake::new(&[])));
        assert_eq!(drain(&mut m), vec![]);
    }

    #[test]
    fn a_held_frame_longer_than_the_buffer_is_truncated_not_a_panic() {
        let mut m = Merge::new(Fake::new(&[]), Some(Fake::new(&[&[7u8; 100]])));
        let mut buf = [0u8; 64];
        assert_eq!(m.poll(&mut buf).expect("poll"), Some((Out, 64)));
    }

    #[test]
    fn a_failing_tap_is_an_error_not_silence() {
        let mut broken = Fake::new(&[]);
        broken.fail = true;
        let mut m = Merge::new(broken, Some(Fake::new(&[])));
        assert!(m.poll(&mut [0u8; 8]).is_err());
    }

    #[test]
    fn recv_timeout_returns_none_after_the_timeout_on_a_quiet_link() {
        let mut m = Merge::new(Fake::new(&[]), Some(Fake::new(&[])));
        let t = Instant::now();
        let got = m
            .recv_timeout(&mut [0u8; 8], Duration::from_millis(20))
            .expect("recv");
        assert_eq!(got, None);
        assert!(t.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn recv_timeout_returns_a_waiting_frame_at_once() {
        let mut m = Merge::new(Fake::new(&[b"x"]), Some(Fake::new(&[])));
        let got = m
            .recv_timeout(&mut [0u8; 8], Duration::from_secs(5))
            .expect("recv");
        assert_eq!(got, Some((In, 1)));
    }

    #[test]
    fn a_flood_of_incoming_frames_cannot_starve_the_outgoing_tap() {
        let flood: Vec<Vec<u8>> = (0..5000).map(|_| b"in".to_vec()).collect();
        let refs: Vec<&[u8]> = flood.iter().map(|v| v.as_slice()).collect();
        let out = Fake::new(&[b"401"]);
        let outq = out.q.clone();
        let mut m = Merge::new(Fake::new(&refs), Some(out)).with_hold_max(Duration::ZERO);
        let mut buf = [0u8; 8];
        let mut at = None;
        for i in 0..5000 {
            let (d, _) = m.poll(&mut buf).expect("poll").expect("frame");
            if d == Out {
                at = Some(i);
                break;
            }
        }
        let at = at.expect("the outgoing frame must come out during the flood");
        assert!(at <= 2 * BURST + 1, "came out at frame {at}");
        assert!(outq.borrow().is_empty(), "the outgoing tap was read");
    }

    #[test]
    fn under_a_flood_the_outgoing_tap_is_still_read_so_its_buffer_cannot_overflow() {
        let flood: Vec<Vec<u8>> = (0..1000).map(|_| b"in".to_vec()).collect();
        let refs: Vec<&[u8]> = flood.iter().map(|v| v.as_slice()).collect();
        let out_frames: Vec<Vec<u8>> = (0..10).map(|_| b"401".to_vec()).collect();
        let orefs: Vec<&[u8]> = out_frames.iter().map(|v| v.as_slice()).collect();
        let out = Fake::new(&orefs);
        let outq = out.q.clone();
        // Held for a long time: ordering is kept, yet the kernel side is emptied.
        let mut m = Merge::new(Fake::new(&refs), Some(out)).with_hold_max(Duration::from_secs(60));
        let mut buf = [0u8; 8];
        for _ in 0..200 {
            let _ = m.poll(&mut buf).expect("poll");
        }
        assert!(outq.borrow().is_empty());
    }

    #[test]
    fn an_original_is_delivered_before_its_copy_while_the_backlog_is_young() {
        let incoming = Fake::new(&[b"a", b"b", b"c"]);
        let mut outgoing = Fake::new(&[b"copy"]);
        outgoing.on_read = Some((incoming.q.clone(), b"orig".to_vec()));
        let mut m = Merge::new(incoming, Some(outgoing));
        let got = drain(&mut m);
        let pos = |x: &[u8]| got.iter().position(|(_, p)| p == x).expect("present");
        assert!(pos(b"orig") < pos(b"copy"));
    }

    #[test]
    fn every_frame_is_delivered_exactly_once_across_a_flood() {
        let flood: Vec<Vec<u8>> = (0..300).map(|_| b"in".to_vec()).collect();
        let refs: Vec<&[u8]> = flood.iter().map(|v| v.as_slice()).collect();
        let mut m = Merge::new(Fake::new(&refs), Some(Fake::new(&[b"a", b"b", b"c"])));
        let got = drain(&mut m);
        assert_eq!(got.iter().filter(|(d, _)| *d == In).count(), 300);
        assert_eq!(got.iter().filter(|(d, _)| *d == Out).count(), 3);
    }
}
