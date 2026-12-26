//! A configuration that cannot be read stops the daemon instead of being replaced by the
//! defaults, which exempt nobody.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn the_daemon_refuses_to_start_on_a_broken_configuration() {
    let dir = std::env::temp_dir().join(format!("tfps-broken-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let (cfg, db) = (dir.join("config.json"), dir.join("tfps.db"));
    // A trailing comma, and a misspelt key: each used to discard `ignoreip` with the rest.
    for text in [
        r#"{"ignoreip": ["10.0.0.0/8"],}"#,
        r#"{"ignoreips": ["10.0.0.0/8"]}"#,
    ] {
        std::fs::write(&cfg, text).expect("write");
        let mut child = Command::new(env!("CARGO_BIN_EXE_tfps"))
            .args(["--no-enforce", "--config"])
            .arg(&cfg)
            .arg("--db")
            .arg(&db)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start tfps");
        // A daemon that starts anyway never ends by itself.
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().expect("wait").is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("tfps started with a broken configuration: {text}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child.wait_with_output().expect("output");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains(cfg.to_str().unwrap()), "names the file: {err}");
        assert!(err.contains("line 1"), "and the parse error: {err}");
        assert!(!db.exists(), "nothing was touched");
        assert!(out.stdout.is_empty(), "no startup report");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
