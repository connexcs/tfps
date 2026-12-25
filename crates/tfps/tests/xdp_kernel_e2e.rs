use std::net::Ipv4Addr;
use std::path::Path;

use tfps::xdp::{Blocklist, Enforcer};

#[test]
#[ignore = "requires root, CAP_BPF/CAP_NET_ADMIN, a clang-built tfps_xdp.o and an XDP-capable interface; set TFPS_XDP_OBJ and optionally TFPS_XDP_IFACE"]
fn a_block_reaches_the_kernel_map_and_can_be_lifted() {
    let obj = std::env::var("TFPS_XDP_OBJ").expect("set TFPS_XDP_OBJ to a clang-built tfps_xdp.o");
    let iface = std::env::var("TFPS_XDP_IFACE").unwrap_or_else(|_| "lo".to_string());
    let ip = Ipv4Addr::new(198, 51, 100, 42);

    let mut enforcer =
        Enforcer::attach(None, Path::new(&obj), &iface, &[5999], false).expect("attach XDP");
    enforcer.block(ip, 60).expect("block in the kernel map");
    assert_eq!(enforcer.blocked_count(), 1, "one source is condemned");

    // As the daemon publishes it and `tfps_ctl` finds it.
    let state = std::env::temp_dir().join(format!("tfps-e2e-{}.json", std::process::id()));
    let (pid, pid_start) = tfps::state::this_process();
    tfps::state::write(
        &state,
        &tfps::state::State {
            pid,
            pid_start,
            started_at: 1,
            map: enforcer.active_map().expect("our own map"),
            counters: enforcer.counters_id(),
            mode: None,
            interface: None,
        },
    )
    .expect("publish the state");
    let mut live = Blocklist::open_from_state(&state).expect("open the live map");
    let _ = std::fs::remove_file(&state);
    let entries = live.entries().expect("list the live map");
    assert!(
        entries.iter().any(|(candidate, _)| *candidate == ip),
        "the block is visible from the live map: {entries:?}"
    );
    assert!(
        live.remove(ip).expect("lift the block"),
        "the source was there"
    );
    assert!(
        !live
            .entries()
            .expect("list the live map")
            .iter()
            .any(|(candidate, _)| *candidate == ip),
        "the source is gone after unban"
    );
}
