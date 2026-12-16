use std::ffi::{CStr, CString, OsStr};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

const PASSWD_BUFFER_LEN: usize = 16 * 1024;

/// The user who ran `sudo`, when this process is root because of it.
fn sudo_invoker() -> Option<(libc::uid_t, libc::gid_t)> {
    // SAFETY: `geteuid` is thread-safe, takes no arguments, and has no failure mode.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let uid = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    (uid != 0).then_some((uid, gid))
}

/// Returns the home directory of the user who ran `sudo`, which `sudo` may have replaced in `HOME`.
pub fn sudo_invoker_home() -> Option<PathBuf> {
    let (uid, _) = sudo_invoker()?;
    let mut passwd = MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0 as libc::c_char; PASSWD_BUFFER_LEN];
    let mut result = ptr::null_mut();
    // SAFETY: every pointer refers to a live local of the size passed alongside it.
    let code = unsafe {
        libc::getpwuid_r(
            uid,
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() {
        return None;
    }
    // SAFETY: on success `result` points at `passwd`, whose `pw_dir` is a NUL-terminated
    // string inside `buffer`, which is still alive.
    let home = unsafe { CStr::from_ptr((*result).pw_dir) };
    Some(PathBuf::from(OsStr::from_bytes(home.to_bytes())))
}

/// Gives `path` back to the user who ran `sudo`, so a file written as root stays theirs.
pub fn restore_invoker_ownership(path: &Path) {
    let Some((uid, gid)) = sudo_invoker() else {
        return;
    };
    let Ok(raw_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: `raw_path` is a valid NUL-terminated string for the duration of the call.
    unsafe { libc::chown(raw_path.as_ptr(), uid, gid) };
}
