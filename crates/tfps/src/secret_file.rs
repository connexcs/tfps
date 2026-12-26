//! Reading a file that holds a secret: the API's bearer token, the HEP key.
//!
//! A secret another local user can read is not a secret, and one they can write or
//! replace is theirs, so the file must be a regular file, owned by the user this
//! process runs as or by root, with no access for group or others.

use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

/// The bytes of the secret file `path`, untrimmed.
///
/// The file is opened once, and what is checked is the open file itself, so it
/// cannot be swapped for another between the check and the read.
///
/// # Errors
///
/// A message naming the file and what is wrong with it.
pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    let named = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        // Opening a FIFO would otherwise wait for a writer, before it can be refused.
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
        .map_err(|e| named(&e))?;
    let meta = file.metadata().map_err(|e| named(&e))?;
    let me = rustix::process::geteuid().as_raw();
    check(meta.is_file(), meta.uid(), meta.mode(), me).map_err(|e| named(&e))?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|e| named(&e))?;
    Ok(raw)
}

/// Whether a file with these attributes may hold a secret for user `me`.
fn check(regular: bool, owner: u32, mode: u32, me: u32) -> Result<(), String> {
    if !regular {
        return Err("the secret must be in a regular file".into());
    }
    if owner != me && owner != 0 {
        return Err(format!(
            "the secret file belongs to uid {owner}; it must belong to root or to the user \
             reading it (uid {me}): chown it"
        ));
    }
    if mode & 0o077 != 0 {
        return Err(format!(
            "the secret is accessible to other users (mode {:04o}); chmod 600 it",
            mode & 0o7777
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn only_a_private_regular_file_of_ours_or_roots_is_accepted() {
        assert_eq!(check(true, 1000, 0o100_600, 1000), Ok(()));
        assert_eq!(check(true, 0, 0o100_400, 1000), Ok(()), "root's is trusted");
        let e = check(true, 1001, 0o100_600, 1000).expect_err("another user's");
        assert!(e.contains("uid 1001"), "{e}");
        assert!(check(true, 1001, 0o100_600, 0).is_err(), "even for root");
        let e = check(true, 0, 0o100_640, 0).expect_err("group-readable");
        assert!(e.contains("0640") && e.contains("chmod 600"), "{e}");
        assert!(check(false, 0, 0o600, 0).is_err());
    }

    #[test]
    fn the_open_file_is_what_is_checked_and_read() {
        let dir = std::env::temp_dir().join(format!("tfps-secret-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key");
        std::fs::write(&file, b" \xff\xfe\n").unwrap();
        let mode = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o600);
        assert_eq!(read(&file).as_deref(), Ok(&b" \xff\xfe\n"[..]));
        mode(0o604);
        assert!(read(&file).unwrap_err().contains("other users"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read(&dir).unwrap_err().contains("regular file"));
        assert!(read(&dir.join("absent")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
