//! macOS: uttagen på port 53 från launchd.
//!
//! På macOS får en process utan root inte binda en port under 1024 till en
//! bestämd adress som 127.0.0.1 eller ::1 (XNU:s `in_pcbbind` och
//! `in6_pcbbind` kräver `PRIV_NETINET_RESERVEDPORT` när adressen inte är
//! jokeradressen). Tjänsten kör därför som en egen användare utan root, och
//! launchd, som kör som root, binder uttagen enligt `Sockets` i tjänstens
//! plist (`deploy/macos/se.404haven.blindfold.plist`) och lämnar över dem
//! med `launch_activate_socket(3)`. Daemonen binder då ingenting själv.

use std::ffi::{c_char, c_int, CString};
use std::os::fd::{FromRawFd, OwnedFd};

extern "C" {
    /// `launch_activate_socket` i `<launch.h>` (libSystem, macOS 10.10 och
    /// senare). `fds` är en lista som anroparen frigör med `free(3)`.
    fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, cnt: *mut usize) -> c_int;
}

/// Uttagen under `name` i tjänstens `Sockets`. Ett fel när processen inte
/// startades av launchd eller när plisten saknar namnet.
pub fn launchd_sockets(name: &str) -> Result<Vec<OwnedFd>, String> {
    let c = CString::new(name).map_err(|_| "uttagens namn innehåller NUL".to_string())?;
    let mut fds: *mut c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;
    // SAFETY: `c` is a NUL-terminated string, `fds` and `cnt` are valid out
    // pointers. On success launchd hands over `cnt` descriptors in a heap
    // array that is ours to free.
    let r = unsafe { launch_activate_socket(c.as_ptr(), &mut fds, &mut cnt) };
    if r != 0 {
        return Err(match r {
            libc::ENOENT => format!("launchd har inga uttag med namnet {name} (Sockets i tjänstens plist)"),
            libc::ESRCH => "--launchd: daemonen startades inte av launchd".to_string(),
            libc::EALREADY => format!("uttagen {name} är redan hämtade"),
            e => format!("uttagen från launchd kunde inte hämtas: {}", std::io::Error::from_raw_os_error(e)),
        });
    }
    let mut out = Vec::with_capacity(cnt);
    if !fds.is_null() {
        for i in 0..cnt {
            // SAFETY: launchd returned an array of `cnt` ints at `fds`.
            let fd = unsafe { *fds.add(i) };
            if fd >= 0 {
                // SAFETY: each descriptor is handed over to this process and
                // owned by nothing else here.
                out.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
        // SAFETY: the array was allocated by launchd with malloc.
        unsafe { libc::free(fds.cast()) };
    }
    Ok(out)
}
