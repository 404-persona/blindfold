//! Linux och Mac.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// `statfs`-typer för ett filsystem i minnet.
const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// Filer från [`create_new`] kan bara läsas och skrivas av ägaren (`0600`).
pub const OWNER_ONLY_FILES: bool = true;

/// Whether `path` is on tmpfs or ramfs (memory, emptied when the computer
/// restarts). `None` when that cannot be told.
pub fn is_ram_fs(path: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c` is a NUL-terminated path and `st` a buffer of the right
    // type; statfs only writes into it.
    let rc = unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: statfs returned 0, so it filled `st`.
    // `f_type` is i64 on x86_64 glibc but another integer elsewhere.
    #[allow(clippy::unnecessary_cast)]
    let t = unsafe { st.assume_init() }.f_type as i64;
    Some(t == TMPFS_MAGIC || t == RAMFS_MAGIC)
}

/// Skapar `path` för skrivning med `0600`. Fel om filen redan finns.
pub fn create_new(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

/// Gör en befintlig fil privat (`0600`) om andra än ägaren har någon
/// rättighet till den.
pub fn ensure_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let private = std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 == 0);
    if private {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// fsync av katalogen `dir`.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir).and_then(|d| d.sync_all())
}
