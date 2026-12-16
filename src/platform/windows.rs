use std::collections::HashSet;
use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::mem::offset_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::IntoRawHandle;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA,
    ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, ERROR_SUCCESS, FWP_E_ALREADY_EXISTS,
    FWP_E_FILTER_NOT_FOUND, HANDLE, NTSTATUS, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Console::{
    AttachConsole, CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT, FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetConsoleCtrlHandler, SetStdHandle,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcess, OpenProcessToken,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{BOOL, GUID, PCWSTR, PWSTR};

use crate::core::model::{ActiveConnection, PlatformInfo, parse_subnet_prefix};
use crate::platform::unsupported::{DryRunBlocker, NoopProcessHelper};
use crate::platform::{
    BlockerCapabilities, ConnectionMonitor, PlatformBackend, PlatformError, ProcessHelper,
    RouteBlocker,
};

const IPPROTO_TCP_U8: u8 = 6;
const SUBLAYER_WEIGHT: u16 = 0x7FFF;
const WFP_SUBLAYER_NAME: &str = "routeopt";
const WFP_SUBLAYER_DESCRIPTION: &str = "Route Optimizer dynamic application-scoped CDN blocking";
const ROUTEOPT_SUBLAYER_KEY: GUID = GUID::from_u128(0x7d8a3c4e_91b2_4f6a_a5c8_3e2f1d0b9a87);
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const HRESULT_ACCESS_DENIED: u32 = 0x8007_0005;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
}

/// RAII wrapper for Win32 kernel handles closed via `CloseHandle`.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 handle opened by the caller and has not been closed yet.
            let _ = unsafe { CloseHandle(self.0) };
            self.0 = HANDLE::default();
        }
    }
}

/// RAII wrapper for a dynamic Windows Filtering Platform engine handle.
#[derive(Debug)]
struct WfpEngineHandle(HANDLE);

// SAFETY: A WFP engine handle is an opaque kernel session handle; `WindowsBlocker`
// only accesses it under exclusive `&mut self` ownership or during `Drop`.
unsafe impl Send for WfpEngineHandle {}

impl WfpEngineHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }

    fn close(mut self) -> Result<(), PlatformError> {
        if self.0.is_invalid() {
            return Ok(());
        }
        let handle = self.0;
        self.0 = HANDLE::default();
        // SAFETY: `handle` was returned by `FwpmEngineOpen0` and is closed at most once.
        let code = unsafe { FwpmEngineClose0(handle) };
        if code != ERROR_SUCCESS.0 {
            return Err(map_wfp_error("FwpmEngineClose0", code, None));
        }
        Ok(())
    }
}

impl Drop for WfpEngineHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let handle = self.0;
            self.0 = HANDLE::default();
            // SAFETY: `handle` was returned by `FwpmEngineOpen0` and has not been closed yet.
            let _ = unsafe { FwpmEngineClose0(handle) };
        }
    }
}

/// RAII wrapper for an `FWP_BYTE_BLOB` allocated by `FwpmGetAppIdFromFileName0`.
struct WfpAppIdBlob(*mut FWP_BYTE_BLOB);

impl WfpAppIdBlob {
    fn from_path(path: &Path) -> Result<Self, PlatformError> {
        let wide = to_wide_null(path.as_os_str());
        let mut ptr: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `ptr` is a valid out-pointer.
        let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut ptr) };
        if code != ERROR_SUCCESS.0 {
            return Err(map_wfp_error(
                "FwpmGetAppIdFromFileName0",
                code,
                Some(&path.display().to_string()),
            ));
        }
        if ptr.is_null() {
            return Err(PlatformError::OsError(format!(
                "FwpmGetAppIdFromFileName0 returned null app ID for {}",
                path.display()
            )));
        }
        Ok(Self(ptr))
    }

    fn as_ptr(&self) -> *mut FWP_BYTE_BLOB {
        self.0
    }
}

impl Drop for WfpAppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut raw = self.0.cast::<c_void>();
            // SAFETY: `self.0` was allocated by `FwpmGetAppIdFromFileName0` and must be
            // freed with `FwpmFreeMemory0`.
            unsafe { FwpmFreeMemory0(&mut raw) };
            self.0 = ptr::null_mut();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockTarget {
    V4 { addr: Ipv4Addr, prefix_len: u8 },
    V6 { addr: Ipv6Addr, prefix_len: u8 },
}

impl BlockTarget {
    fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(addr) => Self::V4 {
                addr,
                prefix_len: 32,
            },
            IpAddr::V6(addr) => Self::V6 {
                addr,
                prefix_len: 128,
            },
        }
    }

    fn from_subnet(subnet: &str) -> Result<Self, PlatformError> {
        let trimmed = subnet.trim();
        let (addr, prefix_len) = parse_subnet_prefix(trimmed)
            .ok_or_else(|| PlatformError::InvalidInput(format!("invalid CIDR subnet: {subnet}")))?;
        match addr {
            IpAddr::V4(v4) => {
                let mask = ipv4_prefix_mask(prefix_len)?;
                let network = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(Self::V4 {
                    addr: network,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let network = mask_ipv6_addr(v6, prefix_len)?;
                Ok(Self::V6 {
                    addr: network,
                    prefix_len,
                })
            }
        }
    }

    fn normalized_key(&self) -> String {
        match *self {
            Self::V4 { addr, prefix_len } => format!("{addr}/{prefix_len}"),
            Self::V6 { addr, prefix_len } => format!("{addr}/{prefix_len}"),
        }
    }
}

/// Returns `true` when the current Windows process holds an elevated administrator token.
pub fn is_process_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle and `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let _token_guard = OwnedHandle::new(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut return_len = 0u32;
    // SAFETY: `token` is an open handle with `TOKEN_QUERY`, and `elevation` is a writable
    // buffer of size `size_of::<TOKEN_ELEVATION>()`.
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        )
    };
    result.is_ok() && elevation.TokenIsElevated != 0
}

/// Runs another copy of this program with `args` behind a UAC prompt and returns its exit code.
///
/// The copy starts without a window; it is expected to move onto this process's console with
/// [`attach_console`]. Fails when the user declines the prompt or the copy cannot be started.
pub fn relaunch_elevated(args: &[OsString]) -> Result<u32, PlatformError> {
    let exe = to_wide_null(std::env::current_exe()?.as_os_str());
    let directory = to_wide_null(std::env::current_dir()?.as_os_str());
    let verb = to_wide_null_str("runas");
    let mut parameters = Vec::new();
    for arg in args {
        append_quoted_arg(&mut parameters, arg);
    }
    parameters.push(0);

    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        lpDirectory: PCWSTR(directory.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: `info` is fully initialized and every string it points at is NUL-terminated and
    // outlives the call.
    unsafe { ShellExecuteExW(&mut info) }
        .map_err(|err| PlatformError::OsError(format!("could not restart elevated: {err}")))?;

    let mut exit_code = 1;
    // SAFETY: `SEE_MASK_NOCLOSEPROCESS` hands back a process handle this function owns.
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(ignore_interrupts), true);
        WaitForSingleObject(info.hProcess, INFINITE);
        let _ = GetExitCodeProcess(info.hProcess, &mut exit_code);
        let _ = CloseHandle(info.hProcess);
        let _ = SetConsoleCtrlHandler(Some(ignore_interrupts), false);
    }
    Ok(exit_code)
}

/// Leaves Ctrl+C and Ctrl+Break to the copy that has taken over the console.
unsafe extern "system" fn ignore_interrupts(ctrl_type: u32) -> BOOL {
    BOOL::from(matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT))
}

/// Blocks until process `pid` exits. Returns `false` at once when it cannot be watched.
pub fn wait_for_exit(pid: u32) -> bool {
    // SAFETY: the handle is only used when `OpenProcess` returned one, and is closed afterwards.
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
            return false;
        };
        WaitForSingleObject(process, INFINITE);
        let _ = CloseHandle(process);
    }
    true
}

/// Moves this process onto the console of process `pid`, leaving the one it started with.
pub fn attach_console(pid: u32) -> Result<(), PlatformError> {
    // SAFETY: neither call takes a pointer.
    unsafe {
        let _ = FreeConsole();
        AttachConsole(pid)
    }
    .map_err(|err| PlatformError::OsError(format!("could not attach to the console: {err}")))?;

    // The standard handles still name the console this process left.
    for (device, slots) in [
        ("CONIN$", &[STD_INPUT_HANDLE][..]),
        ("CONOUT$", &[STD_OUTPUT_HANDLE, STD_ERROR_HANDLE][..]),
    ] {
        let handle = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(device)?
            .into_raw_handle();
        for &slot in slots {
            // SAFETY: `handle` is an open console handle that is never closed.
            unsafe { SetStdHandle(slot, HANDLE(handle)) }.map_err(|err| {
                PlatformError::OsError(format!("could not attach to the console: {err}"))
            })?;
        }
    }
    Ok(())
}

/// Appends `arg` to a command line, quoted so `CommandLineToArgvW` reads it back unchanged.
fn append_quoted_arg(command_line: &mut Vec<u16>, arg: &OsStr) {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    if !command_line.is_empty() {
        command_line.push(u16::from(b' '));
    }
    let units: Vec<u16> = arg.encode_wide().collect();
    let plain = !units.is_empty()
        && !units
            .iter()
            .any(|&unit| unit == u16::from(b' ') || unit == u16::from(b'\t') || unit == QUOTE);
    if plain {
        command_line.extend(units);
        return;
    }

    // Backslashes are literal unless they run up to a quote, where each needs doubling.
    command_line.push(QUOTE);
    let mut backslashes = 0;
    for unit in units {
        if unit == BACKSLASH {
            backslashes += 1;
        } else {
            if unit == QUOTE {
                command_line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
            }
            backslashes = 0;
        }
        command_line.push(unit);
    }
    command_line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    command_line.push(QUOTE);
}

struct ConsoleCloseState {
    on_close: Box<dyn Fn() + Send + Sync>,
    shutdown_done: Arc<(Mutex<bool>, Condvar)>,
    timeout: Duration,
}

static CONSOLE_CLOSE_STATE: Mutex<Option<Arc<ConsoleCloseState>>> = Mutex::new(None);
static CONSOLE_HANDLER_REGISTERED: AtomicBool = AtomicBool::new(false);

fn is_console_close_event(ctrl_type: u32) -> bool {
    matches!(
        ctrl_type,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    )
}

fn handle_console_close(state: &ConsoleCloseState) {
    (state.on_close)();
    let (lock, cvar) = &*state.shutdown_done;
    let guard = lock.lock().unwrap_or_else(|err| err.into_inner());
    let _ = cvar.wait_timeout_while(guard, state.timeout, |done| !*done);
}

unsafe extern "system" fn console_close_handler(ctrl_type: u32) -> BOOL {
    if !is_console_close_event(ctrl_type) {
        return BOOL::from(false);
    }

    let state = {
        let guard = CONSOLE_CLOSE_STATE
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        guard.clone()
    };

    if let Some(state) = state {
        let _ = catch_unwind(AssertUnwindSafe(|| handle_console_close(&state)));
    }
    BOOL::from(true)
}

/// Registers a Windows console control handler that blocks `CTRL_CLOSE_EVENT`,
/// `CTRL_LOGOFF_EVENT`, and `CTRL_SHUTDOWN_EVENT` until `shutdown_done` is signaled
/// or `timeout` elapses, while leaving `CTRL_C_EVENT` and `CTRL_BREAK_EVENT` to other handlers.
///
/// Register after `ctrlc::set_handler` so LIFO handler dispatch invokes this handler first.
pub fn install_console_close_handler(
    on_close: impl Fn() + Send + Sync + 'static,
    shutdown_done: Arc<(Mutex<bool>, Condvar)>,
    timeout: Duration,
) -> Result<(), PlatformError> {
    let state = Arc::new(ConsoleCloseState {
        on_close: Box::new(on_close),
        shutdown_done,
        timeout,
    });

    let mut slot = CONSOLE_CLOSE_STATE
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let previous = slot.replace(state);

    if !CONSOLE_HANDLER_REGISTERED.load(Ordering::Acquire) {
        // SAFETY: `console_close_handler` matches `PHANDLER_ROUTINE`, catches panics before
        // returning across FFI, and accesses only synchronized static state.
        if let Err(err) = unsafe { SetConsoleCtrlHandler(Some(console_close_handler), true) } {
            *slot = previous;
            return Err(PlatformError::OsError(format!(
                "SetConsoleCtrlHandler failed: {err}"
            )));
        }
        CONSOLE_HANDLER_REGISTERED.store(true, Ordering::Release);
    }

    Ok(())
}

fn to_wide_null(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn to_wide_null_str(value: &str) -> Vec<u16> {
    to_wide_null(OsStr::new(value))
}

fn wide_cstr_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn normalize_process_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn matches_process_name(exe_name: &str, target_process: &str) -> bool {
    let target = normalize_process_name(target_process);
    if target.is_empty() {
        return false;
    }
    normalize_process_name(exe_name) == target
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn normalize_windows_path(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_verbatim_prefix(canonical)
}

fn validate_port(port: u16) -> Result<(), PlatformError> {
    if port == 0 {
        return Err(PlatformError::InvalidInput(
            "port must be greater than 0".to_string(),
        ));
    }
    Ok(())
}

fn winsock_port_to_u16(raw_port: u32) -> u16 {
    u16::from_be((raw_port & 0xFFFF) as u16)
}

fn ipv4_prefix_mask(prefix_len: u8) -> Result<u32, PlatformError> {
    match prefix_len {
        0 => Ok(0),
        1..=32 => Ok(!0u32 << (32 - prefix_len)),
        _ => Err(PlatformError::InvalidInput(format!(
            "invalid IPv4 prefix length: {prefix_len}"
        ))),
    }
}

fn build_v4_addr_and_mask(
    addr: Ipv4Addr,
    prefix_len: u8,
) -> Result<FWP_V4_ADDR_AND_MASK, PlatformError> {
    let mask = ipv4_prefix_mask(prefix_len)?;
    Ok(FWP_V4_ADDR_AND_MASK {
        addr: u32::from(addr) & mask,
        mask,
    })
}

fn mask_ipv6_addr(addr: Ipv6Addr, prefix_len: u8) -> Result<Ipv6Addr, PlatformError> {
    if prefix_len > 128 {
        return Err(PlatformError::InvalidInput(format!(
            "invalid IPv6 prefix length: {prefix_len}"
        )));
    }
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix_len)
    };
    Ok(Ipv6Addr::from(u128::from(addr) & mask))
}

fn build_v6_addr_and_mask(
    addr: Ipv6Addr,
    prefix_len: u8,
) -> Result<FWP_V6_ADDR_AND_MASK, PlatformError> {
    let masked = mask_ipv6_addr(addr, prefix_len)?;
    Ok(FWP_V6_ADDR_AND_MASK {
        addr: masked.octets(),
        prefixLength: prefix_len,
    })
}

fn derive_filter_guid(
    app_path: Option<&Path>,
    normalized_target: &str,
    port: u16,
    protocol: &str,
) -> GUID {
    let mut hasher = Sha256::new();
    hasher.update(b"routeopt-wfp-v1\0");
    if let Some(path) = app_path {
        let normalized = strip_verbatim_prefix(path.to_path_buf());
        hasher.update(normalized.to_string_lossy().to_ascii_lowercase().as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(normalized_target.as_bytes());
    hasher.update(b"\0");
    hasher.update(port.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(protocol.as_bytes());

    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0F) | 0x50;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    GUID::from_u128(u128::from_be_bytes(bytes))
}

fn map_wfp_error(operation: &str, code: u32, detail: Option<&str>) -> PlatformError {
    let context = match detail {
        Some(extra) => format!("{operation} ({extra}) failed with WFP error 0x{code:08x} ({code})"),
        None => format!("{operation} failed with WFP error 0x{code:08x} ({code})"),
    };
    if code == ERROR_ACCESS_DENIED.0 || code == HRESULT_ACCESS_DENIED {
        PlatformError::PermissionDenied(format!(
            "{context}; run from an elevated Administrator terminal"
        ))
    } else {
        PlatformError::OsError(context)
    }
}

fn is_active_tcp_state(state: u32) -> bool {
    state == MIB_TCP_STATE_ESTAB.0 as u32 || state == MIB_TCP_STATE_SYN_SENT.0 as u32
}

fn fetch_tcp_table_buffer(address_family: u32) -> Result<Vec<u64>, PlatformError> {
    let mut size = 0u32;
    // SAFETY: Passing `None` queries the required byte size into `size`.
    let initial = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            address_family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if initial == ERROR_NO_DATA.0
        || (address_family == AF_INET6.0 as u32 && initial == ERROR_NOT_SUPPORTED.0)
        || (initial == ERROR_SUCCESS.0 && size == 0)
    {
        return Ok(Vec::new());
    }
    if initial != ERROR_INSUFFICIENT_BUFFER.0 && initial != ERROR_SUCCESS.0 {
        return Err(PlatformError::OsError(format!(
            "GetExtendedTcpTable(af={address_family}) size query failed with error {initial}"
        )));
    }

    for _ in 0..8 {
        let required_bytes = (size as usize).max(size_of::<u64>());
        let word_count = required_bytes.div_ceil(size_of::<u64>());
        let mut buffer = vec![0u64; word_count];
        let mut byte_len = (word_count * size_of::<u64>()) as u32;

        // SAFETY: `buffer` is 8-byte aligned (meeting alignment for both TCP table structs)
        // and has capacity for `byte_len` bytes.
        let code = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr().cast()),
                &mut byte_len,
                false,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if code == ERROR_SUCCESS.0 {
            return Ok(buffer);
        }
        if code == ERROR_NO_DATA.0
            || (address_family == AF_INET6.0 as u32 && code == ERROR_NOT_SUPPORTED.0)
        {
            return Ok(Vec::new());
        }
        if code == ERROR_INSUFFICIENT_BUFFER.0 {
            size = byte_len.max(size.saturating_mul(2));
            continue;
        }
        return Err(PlatformError::OsError(format!(
            "GetExtendedTcpTable(af={address_family}) failed with error {code}"
        )));
    }

    Err(PlatformError::OsError(format!(
        "GetExtendedTcpTable(af={address_family}) buffer kept growing after retries"
    )))
}

fn parse_ipv4_tcp_table(
    buffer: &[u64],
    target_name: &str,
    app_path: Option<&Path>,
    pid_set: &HashSet<u32>,
    ports: &[u16],
    out: &mut Vec<ActiveConnection>,
) {
    let byte_len = size_of_val(buffer);
    let table_offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    if byte_len < table_offset {
        return;
    }

    const {
        assert!(align_of::<MIB_TCPTABLE_OWNER_PID>() <= align_of::<u64>());
        assert!(align_of::<MIB_TCPROW_OWNER_PID>() <= align_of::<u64>());
        assert!(
            offset_of!(MIB_TCPTABLE_OWNER_PID, table)
                .is_multiple_of(align_of::<MIB_TCPROW_OWNER_PID>())
        );
    }

    let base = buffer.as_ptr().cast::<u8>();
    // SAFETY: `buffer` is 8-byte aligned and contains at least `table_offset >= size_of::<u32>()` bytes.
    let declared_count = unsafe { *buffer.as_ptr().cast::<u32>() } as usize;
    let max_rows = (byte_len - table_offset) / size_of::<MIB_TCPROW_OWNER_PID>();
    let count = declared_count.min(max_rows);
    if count == 0 {
        return;
    }

    // SAFETY: `base.add(table_offset)` is aligned for `MIB_TCPROW_OWNER_PID` and stays within
    // `buffer` for all `count` elements.
    let rows = unsafe {
        let rows_ptr = base.add(table_offset).cast::<MIB_TCPROW_OWNER_PID>();
        std::slice::from_raw_parts(rows_ptr, count)
    };

    for row in rows {
        if !pid_set.contains(&row.dwOwningPid) || !is_active_tcp_state(row.dwState) {
            continue;
        }
        let remote_port = winsock_port_to_u16(row.dwRemotePort);
        if !ports.contains(&remote_port) {
            continue;
        }
        out.push(ActiveConnection {
            target_name: target_name.to_string(),
            pid: row.dwOwningPid,
            app_path: app_path.map(Path::to_path_buf),
            local_port: winsock_port_to_u16(row.dwLocalPort),
            remote_ip: IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
            remote_port,
            is_ipv6: false,
        });
    }
}

fn parse_ipv6_tcp_table(
    buffer: &[u64],
    target_name: &str,
    app_path: Option<&Path>,
    pid_set: &HashSet<u32>,
    ports: &[u16],
    out: &mut Vec<ActiveConnection>,
) {
    let byte_len = size_of_val(buffer);
    let table_offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    if byte_len < table_offset {
        return;
    }

    const {
        assert!(align_of::<MIB_TCP6TABLE_OWNER_PID>() <= align_of::<u64>());
        assert!(align_of::<MIB_TCP6ROW_OWNER_PID>() <= align_of::<u64>());
        assert!(
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table)
                .is_multiple_of(align_of::<MIB_TCP6ROW_OWNER_PID>())
        );
    }

    let base = buffer.as_ptr().cast::<u8>();
    // SAFETY: `buffer` is 8-byte aligned and contains at least `table_offset >= size_of::<u32>()` bytes.
    let declared_count = unsafe { *buffer.as_ptr().cast::<u32>() } as usize;
    let max_rows = (byte_len - table_offset) / size_of::<MIB_TCP6ROW_OWNER_PID>();
    let count = declared_count.min(max_rows);
    if count == 0 {
        return;
    }

    // SAFETY: `base.add(table_offset)` is aligned for `MIB_TCP6ROW_OWNER_PID` and stays within
    // `buffer` for all `count` elements.
    let rows = unsafe {
        let rows_ptr = base.add(table_offset).cast::<MIB_TCP6ROW_OWNER_PID>();
        std::slice::from_raw_parts(rows_ptr, count)
    };

    for row in rows {
        if !pid_set.contains(&row.dwOwningPid) || !is_active_tcp_state(row.dwState) {
            continue;
        }
        let remote_port = winsock_port_to_u16(row.dwRemotePort);
        if !ports.contains(&remote_port) {
            continue;
        }
        let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)).to_canonical();
        out.push(ActiveConnection {
            target_name: target_name.to_string(),
            pid: row.dwOwningPid,
            app_path: app_path.map(Path::to_path_buf),
            local_port: winsock_port_to_u16(row.dwLocalPort),
            remote_ip,
            remote_port,
            is_ipv6: matches!(remote_ip, IpAddr::V6(_)),
        });
    }
}

fn query_process_image_path(handle: HANDLE) -> Option<PathBuf> {
    let mut capacity = 1024usize;
    for _ in 0..6 {
        let mut buf = vec![0u16; capacity];
        let mut len = buf.len() as u32;
        // SAFETY: `handle` is opened with `PROCESS_QUERY_LIMITED_INFORMATION` and `buf` is
        // writable for `len` UTF-16 code units.
        match unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        } {
            Ok(()) => {
                if len == 0 {
                    return None;
                }
                let path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
                return Some(normalize_windows_path(&path));
            }
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                capacity = capacity.saturating_mul(2);
            }
            Err(_) => return None,
        }
    }
    None
}

fn query_process_command_line(handle: HANDLE) -> Option<String> {
    let mut return_len = 0u32;
    // SAFETY: Passing a null buffer queries the required byte length for `ProcessCommandLineInformation`.
    let initial = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            ptr::null_mut(),
            0,
            &mut return_len,
        )
    };
    if initial != STATUS_INFO_LENGTH_MISMATCH
        && initial != STATUS_BUFFER_TOO_SMALL
        && initial != STATUS_BUFFER_OVERFLOW
    {
        return None;
    }
    if (return_len as usize) < size_of::<UNICODE_STRING>() {
        return None;
    }

    for _ in 0..4 {
        let word_count = (return_len as usize).div_ceil(size_of::<u64>());
        let mut buffer = vec![0u64; word_count];
        let buf_bytes = (word_count * size_of::<u64>()) as u32;
        let mut needed = 0u32;

        // SAFETY: `buffer` is 8-byte aligned (meeting `UNICODE_STRING` alignment) and writable
        // for `buf_bytes` bytes.
        let status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                buf_bytes,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH
            || status == STATUS_BUFFER_TOO_SMALL
            || status == STATUS_BUFFER_OVERFLOW
        {
            return_len = needed.max(return_len.saturating_mul(2));
            continue;
        }
        if status.0 < 0 {
            return None;
        }

        const {
            assert!(align_of::<UNICODE_STRING>() <= align_of::<u64>());
        }
        let buf_start = buffer.as_ptr() as usize;
        let buf_end = buf_start + size_of_val(buffer.as_slice());
        // SAFETY: `buffer` is aligned and at least `size_of::<UNICODE_STRING>()` bytes long.
        let unicode = unsafe { &*buffer.as_ptr().cast::<UNICODE_STRING>() };
        let byte_len = unicode.Length as usize;
        let str_start = unicode.Buffer.0 as usize;
        if byte_len == 0
            || !byte_len.is_multiple_of(2)
            || unicode.Buffer.is_null()
            || !str_start.is_multiple_of(align_of::<u16>())
            || str_start < buf_start
            || str_start
                .checked_add(byte_len)
                .is_none_or(|end| end > buf_end)
        {
            return None;
        }

        // SAFETY: `unicode.Buffer` is aligned for `u16` and verified to reside inside `buffer`
        // for all `byte_len / 2` elements.
        let slice = unsafe { std::slice::from_raw_parts(unicode.Buffer.0, byte_len / 2) };
        return Some(String::from_utf16_lossy(slice));
    }

    None
}

fn is_chromium_network_service_cmdline(cmdline: &str) -> bool {
    let mut has_utility = false;
    let mut has_network_service = false;

    for raw_token in cmdline.split_whitespace() {
        let token = raw_token.trim_matches('"');
        if let Some((flag, value)) = token.split_once('=') {
            let value = value.trim_matches('"');
            if flag.eq_ignore_ascii_case("--type") && value.eq_ignore_ascii_case("utility") {
                has_utility = true;
            } else if flag.eq_ignore_ascii_case("--utility-sub-type")
                && value.eq_ignore_ascii_case("network.mojom.NetworkService")
            {
                has_network_service = true;
            }
        }
    }

    has_utility && has_network_service
}

fn open_dynamic_wfp_session() -> Result<WfpEngineHandle, PlatformError> {
    let mut name = to_wide_null_str(WFP_SUBLAYER_NAME);
    let mut description = to_wide_null_str("Route Optimizer dynamic foreground session");
    let session = FWPM_SESSION0 {
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(description.as_mut_ptr()),
        },
        ..Default::default()
    };

    let mut handle = HANDLE::default();
    // SAFETY: `session` references valid NUL-terminated UTF-16 strings for the call duration
    // and `handle` is a valid out-pointer.
    let code = unsafe {
        FwpmEngineOpen0(
            PCWSTR::null(),
            RPC_C_AUTHN_DEFAULT as u32,
            None,
            Some(&session),
            &mut handle,
        )
    };
    if code != ERROR_SUCCESS.0 {
        return Err(map_wfp_error("FwpmEngineOpen0", code, None));
    }
    if handle.is_invalid() {
        return Err(PlatformError::OsError(
            "FwpmEngineOpen0 succeeded but returned an invalid handle".to_string(),
        ));
    }
    Ok(WfpEngineHandle(handle))
}

fn ensure_dynamic_sublayer(engine: &WfpEngineHandle) -> Result<(), PlatformError> {
    let mut name = to_wide_null_str(WFP_SUBLAYER_NAME);
    let mut description = to_wide_null_str(WFP_SUBLAYER_DESCRIPTION);
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: ROUTEOPT_SUBLAYER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(description.as_mut_ptr()),
        },
        weight: SUBLAYER_WEIGHT,
        ..Default::default()
    };

    // SAFETY: `engine` holds a live WFP handle and `sublayer` points to valid wide strings
    // for the duration of the call.
    let code = unsafe { FwpmSubLayerAdd0(engine.raw(), &sublayer, None) };
    if code != ERROR_SUCCESS.0 && code != FWP_E_ALREADY_EXISTS.0 as u32 {
        return Err(map_wfp_error("FwpmSubLayerAdd0", code, None));
    }
    Ok(())
}

/// Windows TCP connection and process monitor backed by IP Helper and ToolHelp APIs.
#[derive(Debug, Default)]
pub struct WindowsMonitor;

impl ConnectionMonitor for WindowsMonitor {
    fn find_target_pids(&self, target_process: &str) -> Result<Vec<u32>, PlatformError> {
        if normalize_process_name(target_process).is_empty() {
            return Ok(Vec::new());
        }

        // SAFETY: `TH32CS_SNAPPROCESS` with PID 0 takes a read-only process snapshot.
        let snapshot =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|err| {
                PlatformError::OsError(format!("CreateToolhelp32Snapshot failed: {err}"))
            })?;
        let snapshot = OwnedHandle::new(snapshot);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // SAFETY: `snapshot` is a valid ToolHelp snapshot handle and `entry.dwSize` is initialized.
        if let Err(err) = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } {
            if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                return Ok(Vec::new());
            }
            return Err(PlatformError::OsError(format!(
                "Process32FirstW failed: {err}"
            )));
        }

        let mut pids = Vec::new();
        loop {
            let exe_name = wide_cstr_to_string(&entry.szExeFile);
            if matches_process_name(&exe_name, target_process) {
                pids.push(entry.th32ProcessID);
            }

            // SAFETY: `snapshot` is valid and `entry.dwSize` remains initialized.
            if unsafe { Process32NextW(snapshot.raw(), &mut entry) }.is_err() {
                break;
            }
        }

        pids.sort_unstable();
        pids.dedup();
        Ok(pids)
    }

    fn find_target_executable(
        &self,
        target_process: &str,
        override_path: Option<&Path>,
    ) -> Result<Option<PathBuf>, PlatformError> {
        if let Some(path) = override_path
            && path.is_file()
        {
            return Ok(Some(normalize_windows_path(path)));
        }

        for pid in self.find_target_pids(target_process)? {
            // SAFETY: Opening a process with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
            let opened = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
            let Ok(handle) = opened else {
                continue;
            };
            let handle = OwnedHandle::new(handle);
            if let Some(path) = query_process_image_path(handle.raw()) {
                return Ok(Some(path));
            }
        }

        Ok(None)
    }

    fn list_tcp_connections(
        &self,
        target_name: &str,
        pids: &[u32],
        app_path: Option<&Path>,
        ports: &[u16],
    ) -> Result<Vec<ActiveConnection>, PlatformError> {
        if pids.is_empty() || ports.is_empty() {
            return Ok(Vec::new());
        }

        let pid_set: HashSet<u32> = pids.iter().copied().collect();
        let mut connections = Vec::new();

        let v4_buf = fetch_tcp_table_buffer(AF_INET.0 as u32)?;
        parse_ipv4_tcp_table(
            &v4_buf,
            target_name,
            app_path,
            &pid_set,
            ports,
            &mut connections,
        );

        let v6_buf = fetch_tcp_table_buffer(AF_INET6.0 as u32)?;
        parse_ipv6_tcp_table(
            &v6_buf,
            target_name,
            app_path,
            &pid_set,
            ports,
            &mut connections,
        );

        Ok(connections)
    }
}

/// Windows Filtering Platform (WFP) dynamic session route blocker.
#[derive(Debug, Default)]
pub struct WindowsBlocker {
    engine: Option<WfpEngineHandle>,
}

impl WindowsBlocker {
    fn open_and_setup_session(&mut self) -> Result<(), PlatformError> {
        let engine = open_dynamic_wfp_session()?;
        ensure_dynamic_sublayer(&engine)?;
        self.engine = Some(engine);
        Ok(())
    }

    fn delete_filter_by_key(
        &self,
        engine: &WfpEngineHandle,
        key: &GUID,
    ) -> Result<(), PlatformError> {
        // SAFETY: `engine` is a live WFP handle and `key` points to a valid `GUID`.
        let code = unsafe { FwpmFilterDeleteByKey0(engine.raw(), key) };
        if code != ERROR_SUCCESS.0 && code != FWP_E_FILTER_NOT_FOUND.0 as u32 {
            return Err(map_wfp_error("FwpmFilterDeleteByKey0", code, None));
        }
        Ok(())
    }

    fn add_block_target(
        &mut self,
        app_path: Option<&Path>,
        target: BlockTarget,
        port: u16,
    ) -> Result<(), PlatformError> {
        validate_port(port)?;
        let engine = self.engine.as_ref().ok_or_else(|| {
            PlatformError::OsError("Windows WFP blocker is not initialized".to_string())
        })?;

        let normalized_app = app_path.map(normalize_windows_path);
        let normalized = target.normalized_key();
        let key = derive_filter_guid(normalized_app.as_deref(), &normalized, port, "tcp");

        // Replace any existing rule with the same deterministic key cleanly.
        self.delete_filter_by_key(engine, &key)?;

        let app_blob = match normalized_app.as_deref() {
            Some(path) => Some(WfpAppIdBlob::from_path(path)?),
            None => None,
        };

        let mut v4_mask;
        let mut v6_mask;
        let (layer_key, addr_condition) = match target {
            BlockTarget::V4 { addr, prefix_len } => {
                v4_mask = build_v4_addr_and_mask(addr, prefix_len)?;
                (
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: &mut v4_mask,
                            },
                        },
                    },
                )
            }
            BlockTarget::V6 { addr, prefix_len } => {
                v6_mask = build_v6_addr_and_mask(addr, prefix_len)?;
                (
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: &mut v6_mask,
                            },
                        },
                    },
                )
            }
        };

        let mut conditions = Vec::with_capacity(4);
        if let Some(blob) = &app_blob {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: blob.as_ptr(),
                    },
                },
            });
        }
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint8: IPPROTO_TCP_U8,
                },
            },
        });
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
            },
        });
        conditions.push(addr_condition);

        let mut name = to_wide_null_str(&format!("{WFP_SUBLAYER_NAME} block {normalized}:{port}"));
        let mut description = to_wide_null_str("Dynamic foreground CDN route block");
        let filter = FWPM_FILTER0 {
            filterKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            layerKey: layer_key,
            subLayerKey: ROUTEOPT_SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_EMPTY,
                ..Default::default()
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };

        // SAFETY: `engine` is live; `name`, `description`, `conditions`, `v4_mask`/`v6_mask`,
        // and `app_blob` remain alive and valid for the duration of `FwpmFilterAdd0`.
        let code = unsafe { FwpmFilterAdd0(engine.raw(), &filter, None, None) };
        if code != ERROR_SUCCESS.0 {
            return Err(map_wfp_error(
                "FwpmFilterAdd0",
                code,
                Some(&format!("{normalized}:{port}")),
            ));
        }
        Ok(())
    }

    fn remove_block_target(
        &mut self,
        app_path: Option<&Path>,
        target: BlockTarget,
        port: u16,
    ) -> Result<(), PlatformError> {
        validate_port(port)?;
        let Some(engine) = self.engine.as_ref() else {
            return Ok(());
        };
        let normalized_app = app_path.map(normalize_windows_path);
        let normalized = target.normalized_key();
        let key = derive_filter_guid(normalized_app.as_deref(), &normalized, port, "tcp");
        self.delete_filter_by_key(engine, &key)
    }
}

impl RouteBlocker for WindowsBlocker {
    fn probe(&self) -> Result<BlockerCapabilities, PlatformError> {
        let session = open_dynamic_wfp_session()?;
        session.close()?;
        Ok(self.capabilities())
    }

    fn initialize(&mut self, _ports: &[u16]) -> Result<(), PlatformError> {
        if self.engine.is_some() {
            return Ok(());
        }
        self.open_and_setup_session()
    }

    fn block_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.add_block_target(app_path, BlockTarget::from_ip(ip.to_canonical()), port)
    }

    fn unblock_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.remove_block_target(app_path, BlockTarget::from_ip(ip.to_canonical()), port)
    }

    fn block_subnet(
        &mut self,
        app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        let target = BlockTarget::from_subnet(subnet)?;
        self.add_block_target(app_path, target, port)
    }

    fn unblock_subnet(
        &mut self,
        app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        let target = BlockTarget::from_subnet(subnet)?;
        self.remove_block_target(app_path, target, port)
    }

    fn clear_all(&mut self) -> Result<(), PlatformError> {
        if self.engine.is_none() {
            return Ok(());
        }
        self.shutdown()?;
        self.open_and_setup_session()
    }

    fn shutdown(&mut self) -> Result<(), PlatformError> {
        if let Some(engine) = self.engine.take() {
            engine.close()?;
        }
        Ok(())
    }

    fn capabilities(&self) -> BlockerCapabilities {
        BlockerCapabilities {
            backend_name: "windows-wfp".to_string(),
            is_elevated: is_process_elevated(),
            per_app_blocking: true,
            supports_ipv6: true,
            supports_subnet_blocking: true,
        }
    }
}

impl Drop for WindowsBlocker {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Windows process helper for restarting target Chromium network utility subprocesses.
#[derive(Debug, Default)]
pub struct WindowsProcessHelper;

impl ProcessHelper for WindowsProcessHelper {
    fn restart_network_service(
        &self,
        target_process: &str,
        pids: &[u32],
    ) -> Result<usize, PlatformError> {
        if pids.is_empty() || normalize_process_name(target_process).is_empty() {
            return Ok(0);
        }

        let current_pid = std::process::id();
        let mut restarted = 0usize;

        for &pid in pids {
            if pid == 0 || pid == current_pid {
                continue;
            }

            // SAFETY: Opening with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
            let opened = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
            let Ok(query_handle) = opened else {
                continue;
            };
            let query_handle = OwnedHandle::new(query_handle);

            // Guard against PID reuse by verifying the process still matches `target_process`.
            let Some(image_path) = query_process_image_path(query_handle.raw()) else {
                continue;
            };
            let Some(file_name) = image_path.file_name().and_then(OsStr::to_str) else {
                continue;
            };
            if !matches_process_name(file_name, target_process) {
                continue;
            }

            let Some(cmdline) = query_process_command_line(query_handle.raw()) else {
                continue;
            };
            if !is_chromium_network_service_cmdline(&cmdline) {
                continue;
            }
            drop(query_handle);

            // SAFETY: PID has been verified to belong to the target's Chromium network utility subprocess.
            let opened_term = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) };
            let Ok(term_handle) = opened_term else {
                continue;
            };
            let term_handle = OwnedHandle::new(term_handle);
            // SAFETY: `term_handle` was opened with `PROCESS_TERMINATE` for the verified utility subprocess.
            if unsafe { TerminateProcess(term_handle.raw(), 1) }.is_ok() {
                restarted += 1;
            }
        }

        Ok(restarted)
    }
}

/// Creates the Windows [`PlatformBackend`].
pub fn create_backend(dry_run: bool) -> PlatformBackend {
    let blocker: Box<dyn RouteBlocker> = if dry_run {
        Box::new(DryRunBlocker::default())
    } else {
        Box::new(WindowsBlocker::default())
    };
    let process_helper: Box<dyn ProcessHelper> = if dry_run {
        Box::new(NoopProcessHelper)
    } else {
        Box::new(WindowsProcessHelper)
    };
    let caps = blocker.capabilities();
    let is_elevated = is_process_elevated();
    PlatformBackend {
        monitor: Box::new(WindowsMonitor),
        blocker,
        process_helper,
        info: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            backend_name: caps.backend_name,
            is_elevated,
            per_app_blocking: caps.per_app_blocking,
            supports_ipv6: caps.supports_ipv6,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod filter_guid {
        use super::*;

        #[test]
        fn is_deterministic_and_normalizes_case_and_verbatim_prefix() {
            let p1 = Path::new(r"C:\Program Files\DemoApp\DemoApp.exe");
            let p2 = Path::new(r"\\?\c:\program files\demoapp\demoapp.exe");

            let g1 = derive_filter_guid(Some(p1), "110.242.68.66/32", 443, "tcp");
            let g2 = derive_filter_guid(Some(p2), "110.242.68.66/32", 443, "tcp");

            assert_eq!(g1, g2);
            assert_ne!(g1, GUID::zeroed());
        }

        #[test]
        fn distinguishes_apps_ports_targets_and_protocols() {
            let app_a = Path::new(r"C:\Program Files\AppA\AppA.exe");
            let app_b = Path::new(r"C:\Program Files\AppB\AppB.exe");

            let base = derive_filter_guid(Some(app_a), "110.242.68.66/32", 443, "tcp");
            let other_app = derive_filter_guid(Some(app_b), "110.242.68.66/32", 443, "tcp");
            let no_app = derive_filter_guid(None, "110.242.68.66/32", 443, "tcp");
            let port_8443 = derive_filter_guid(Some(app_a), "110.242.68.66/32", 8443, "tcp");
            let port_80 = derive_filter_guid(Some(app_a), "110.242.68.66/32", 80, "tcp");
            let subnet = derive_filter_guid(Some(app_a), "110.242.68.0/24", 443, "tcp");
            let v6 = derive_filter_guid(Some(app_a), "2408:8000:1234::/48", 443, "tcp");
            let other_proto = derive_filter_guid(Some(app_a), "110.242.68.66/32", 443, "udp");

            let keys = [
                base,
                other_app,
                no_app,
                port_8443,
                port_80,
                subnet,
                v6,
                other_proto,
            ];
            for (i, a) in keys.iter().enumerate() {
                for b in &keys[i + 1..] {
                    assert_ne!(a, b);
                }
            }
        }
    }

    mod address_masks {
        use super::*;

        #[test]
        fn computes_ipv4_host_order_masks_for_32_24_and_0() {
            let ip = Ipv4Addr::new(110, 242, 68, 66);

            let slash32 = build_v4_addr_and_mask(ip, 32).unwrap();
            assert_eq!(slash32.mask, 0xFFFF_FFFF);
            assert_eq!(slash32.addr, u32::from(ip));

            let slash24 = build_v4_addr_and_mask(ip, 24).unwrap();
            assert_eq!(slash24.mask, 0xFFFF_FF00);
            assert_eq!(slash24.addr, u32::from(Ipv4Addr::new(110, 242, 68, 0)));

            let slash0 = build_v4_addr_and_mask(ip, 0).unwrap();
            assert_eq!(slash0.mask, 0);
            assert_eq!(slash0.addr, 0);

            assert!(matches!(
                build_v4_addr_and_mask(ip, 33),
                Err(PlatformError::InvalidInput(_))
            ));
        }

        #[test]
        fn builds_ipv6_addr_and_mask_for_128_48_and_0() {
            let ip: Ipv6Addr = "2408:8000:1234:abcd::55".parse().unwrap();

            let slash128 = build_v6_addr_and_mask(ip, 128).unwrap();
            assert_eq!(slash128.addr, ip.octets());
            assert_eq!(slash128.prefixLength, 128);

            let slash48 = build_v6_addr_and_mask(ip, 48).unwrap();
            let expected_v6: Ipv6Addr = "2408:8000:1234::".parse().unwrap();
            assert_eq!(slash48.addr, expected_v6.octets());
            assert_eq!(slash48.prefixLength, 48);

            let slash0 = build_v6_addr_and_mask(ip, 0).unwrap();
            assert_eq!(slash0.addr, [0u8; 16]);
            assert_eq!(slash0.prefixLength, 0);

            assert!(matches!(
                build_v6_addr_and_mask(ip, 129),
                Err(PlatformError::InvalidInput(_))
            ));
        }

        #[test]
        fn normalizes_block_targets_and_ipv4_mapped_ipv6() {
            let v4 = BlockTarget::from_subnet("110.242.68.66/24").unwrap();
            assert_eq!(v4.normalized_key(), "110.242.68.0/24");

            let v6 = BlockTarget::from_subnet("2408:8000:1234:abcd::1/48").unwrap();
            assert_eq!(v6.normalized_key(), "2408:8000:1234::/48");

            let mapped_v6: IpAddr = "::ffff:110.242.68.66".parse().unwrap();
            let plain_v4: IpAddr = "110.242.68.66".parse().unwrap();
            assert_eq!(
                BlockTarget::from_ip(mapped_v6),
                BlockTarget::from_ip(plain_v4)
            );
            assert_eq!(
                BlockTarget::from_ip(mapped_v6).normalized_key(),
                "110.242.68.66/32"
            );

            assert!(matches!(
                BlockTarget::from_subnet("invalid"),
                Err(PlatformError::InvalidInput(_))
            ));
        }
    }

    mod process_and_ports {
        use super::*;

        #[test]
        fn normalizes_and_matches_target_process_names() {
            assert_eq!(normalize_process_name("demoapp"), "demoapp");
            assert_eq!(normalize_process_name("DemoApp.exe"), "demoapp");
            assert_eq!(normalize_process_name("DEMOAPP.EXE"), "demoapp");

            assert!(matches_process_name("DemoApp.exe", "demoapp"));
            assert!(matches_process_name("demoapp.EXE", "DemoApp.exe"));
            assert!(matches_process_name("demoapp", "demoapp.exe"));
            assert!(!matches_process_name("demoapp_helper.exe", "demoapp"));
            assert!(!matches_process_name("DemoApp.exe", ""));
            assert!(!matches_process_name("DemoApp.exe", ".exe"));
        }

        #[test]
        fn converts_winsock_ports_from_network_byte_order() {
            // Port 443 (0x01BB) stored in network byte order in the low 16 bits is 0xBB01.
            assert_eq!(winsock_port_to_u16(0x0000_BB01), 443);
            assert_eq!(winsock_port_to_u16(0xABCD_BB01), 443);
            // Port 8443 (0x20FB) -> 0xFB20 in low 16 bits.
            assert_eq!(winsock_port_to_u16(0x0000_FB20), 8443);
            // Port 80 (0x0050) -> 0x5000 in low 16 bits.
            assert_eq!(winsock_port_to_u16(0x0000_5000), 80);
            assert_eq!(winsock_port_to_u16(0), 0);
            assert_eq!(winsock_port_to_u16(0xFFFF_FFFF), 65535);
        }

        #[test]
        fn identifies_chromium_network_service_command_lines() {
            let net_cmd = r#""C:\Program Files\DemoApp\DemoApp.exe" --type=utility --utility-sub-type=network.mojom.NetworkService --lang=en-US"#;
            let quoted_cmd = r#""C:\Program Files\DemoApp\DemoApp.exe" --type="utility" --utility-sub-type="network.mojom.NetworkService""#;
            let main_cmd = r#""C:\Program Files\DemoApp\DemoApp.exe" --enable-logging"#;
            let audio_cmd = r#""C:\Program Files\DemoApp\DemoApp.exe" --type=utility --utility-sub-type=audio.mojom.AudioService"#;
            let gpu_cmd = r#""C:\Program Files\DemoApp\DemoApp.exe" --type=gpu-process"#;

            assert!(is_chromium_network_service_cmdline(net_cmd));
            assert!(is_chromium_network_service_cmdline(quoted_cmd));
            assert!(!is_chromium_network_service_cmdline(main_cmd));
            assert!(!is_chromium_network_service_cmdline(audio_cmd));
            assert!(!is_chromium_network_service_cmdline(gpu_cmd));
        }

        #[test]
        fn strips_windows_verbatim_prefixes() {
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from(r"\\?\C:\Program Files\DemoApp\DemoApp.exe")),
                PathBuf::from(r"C:\Program Files\DemoApp\DemoApp.exe")
            );
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\DemoApp.exe")),
                PathBuf::from(r"\\server\share\DemoApp.exe")
            );
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from(r"C:\DemoApp\DemoApp.exe")),
                PathBuf::from(r"C:\DemoApp\DemoApp.exe")
            );
        }

        #[test]
        fn monitor_and_uninitialized_blocker_behave_safely() {
            let monitor = WindowsMonitor;
            assert!(
                monitor
                    .list_tcp_connections("demoapp", &[], None, &[443])
                    .unwrap()
                    .is_empty()
            );
            assert!(
                monitor
                    .list_tcp_connections("demoapp", &[1234], None, &[])
                    .unwrap()
                    .is_empty()
            );

            let mut blocker = WindowsBlocker::default();
            let ip: IpAddr = "1.1.1.1".parse().unwrap();
            blocker.shutdown().unwrap();
            blocker.clear_all().unwrap();
            blocker.unblock_ip(None, ip, 443).unwrap();
            blocker.unblock_subnet(None, "1.1.1.0/24", 443).unwrap();
            assert!(matches!(
                blocker.block_ip(None, ip, 0),
                Err(PlatformError::InvalidInput(_))
            ));
            assert!(matches!(
                blocker.unblock_ip(None, ip, 0),
                Err(PlatformError::InvalidInput(_))
            ));
            assert!(matches!(
                blocker.block_ip(None, ip, 443),
                Err(PlatformError::OsError(_))
            ));
        }
    }

    mod tcp_table_parsing {
        use super::*;

        fn pack_aligned<T: Copy>(count: u32, rows: &[T], table_offset: usize) -> Vec<u64> {
            let total_bytes = table_offset + std::mem::size_of_val(rows);
            let mut buffer = vec![0u64; total_bytes.div_ceil(size_of::<u64>())];
            let base = buffer.as_mut_ptr().cast::<u8>();
            // SAFETY: `buffer` is 8-byte aligned and sized for `table_offset + rows`.
            unsafe {
                ptr::write(base.cast::<u32>(), count);
                if !rows.is_empty() {
                    ptr::copy_nonoverlapping(
                        rows.as_ptr(),
                        base.add(table_offset).cast::<T>(),
                        rows.len(),
                    );
                }
            }
            buffer
        }

        #[test]
        fn parses_ipv4_table_rows_with_pid_state_and_port_filters() {
            let app = Path::new(r"C:\Program Files\DemoApp\DemoApp.exe");
            let rows = [
                MIB_TCPROW_OWNER_PID {
                    dwState: MIB_TCP_STATE_ESTAB.0 as u32,
                    dwLocalAddr: u32::from_ne_bytes([192, 168, 1, 10]),
                    dwLocalPort: 0x0000_D431, // 0x31D4
                    dwRemoteAddr: u32::from_ne_bytes([110, 242, 68, 66]),
                    dwRemotePort: 0xABCD_BB01, // 443 with dirty high 16 bits
                    dwOwningPid: 4242,
                },
                MIB_TCPROW_OWNER_PID {
                    dwState: MIB_TCP_STATE_SYN_SENT.0 as u32,
                    dwLocalAddr: u32::from_ne_bytes([192, 168, 1, 10]),
                    dwLocalPort: 0x0000_5000, // 80
                    dwRemoteAddr: u32::from_ne_bytes([1, 1, 1, 1]),
                    dwRemotePort: 0x0000_FB20, // 8443
                    dwOwningPid: 4242,
                },
                // Non-matching remote port (80): filtered out.
                MIB_TCPROW_OWNER_PID {
                    dwState: MIB_TCP_STATE_ESTAB.0 as u32,
                    dwLocalAddr: u32::from_ne_bytes([192, 168, 1, 10]),
                    dwLocalPort: 0x0000_5000,
                    dwRemoteAddr: u32::from_ne_bytes([9, 9, 9, 9]),
                    dwRemotePort: 0x0000_5000, // 80
                    dwOwningPid: 4242,
                },
                // Wrong state (LISTEN = 2): filtered out.
                MIB_TCPROW_OWNER_PID {
                    dwState: 2,
                    dwLocalAddr: 0,
                    dwLocalPort: 0x0000_BB01,
                    dwRemoteAddr: u32::from_ne_bytes([8, 8, 8, 8]),
                    dwRemotePort: 0x0000_BB01,
                    dwOwningPid: 4242,
                },
                // Wrong PID: filtered out.
                MIB_TCPROW_OWNER_PID {
                    dwState: MIB_TCP_STATE_ESTAB.0 as u32,
                    dwLocalAddr: 0,
                    dwLocalPort: 0x0000_BB01,
                    dwRemoteAddr: u32::from_ne_bytes([8, 8, 4, 4]),
                    dwRemotePort: 0x0000_BB01,
                    dwOwningPid: 9999,
                },
            ];

            // Declare more rows than allocated to verify bounds clamping.
            let buf = pack_aligned(99, &rows, offset_of!(MIB_TCPTABLE_OWNER_PID, table));
            let pids = HashSet::from([4242]);
            let mut out = Vec::new();
            parse_ipv4_tcp_table(&buf, "demoapp", Some(app), &pids, &[443, 8443], &mut out);

            assert_eq!(out.len(), 2);
            assert_eq!(
                out[0],
                ActiveConnection {
                    target_name: "demoapp".to_string(),
                    pid: 4242,
                    app_path: Some(app.to_path_buf()),
                    local_port: 0x31D4,
                    remote_ip: IpAddr::V4(Ipv4Addr::new(110, 242, 68, 66)),
                    remote_port: 443,
                    is_ipv6: false,
                }
            );
            assert_eq!(
                out[1],
                ActiveConnection {
                    target_name: "demoapp".to_string(),
                    pid: 4242,
                    app_path: Some(app.to_path_buf()),
                    local_port: 80,
                    remote_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    remote_port: 8443,
                    is_ipv6: false,
                }
            );
        }

        #[test]
        fn parses_ipv6_table_rows_with_pid_state_and_port_filters() {
            let remote_v6: Ipv6Addr = "2408:8000:1234::1".parse().unwrap();
            let rows = [
                MIB_TCP6ROW_OWNER_PID {
                    ucLocalAddr: Ipv6Addr::LOCALHOST.octets(),
                    dwLocalScopeId: 0,
                    dwLocalPort: 0x0000_5000, // 80
                    ucRemoteAddr: remote_v6.octets(),
                    dwRemoteScopeId: 0,
                    dwRemotePort: 0x0000_FB20, // 8443
                    dwState: MIB_TCP_STATE_ESTAB.0 as u32,
                    dwOwningPid: 7777,
                },
                // Non-matching remote port (80): filtered out.
                MIB_TCP6ROW_OWNER_PID {
                    ucLocalAddr: Ipv6Addr::LOCALHOST.octets(),
                    dwLocalScopeId: 0,
                    dwLocalPort: 0x0000_5000,
                    ucRemoteAddr: remote_v6.octets(),
                    dwRemoteScopeId: 0,
                    dwRemotePort: 0x0000_5000, // 80
                    dwState: MIB_TCP_STATE_ESTAB.0 as u32,
                    dwOwningPid: 7777,
                },
                // TIME_WAIT: filtered out.
                MIB_TCP6ROW_OWNER_PID {
                    ucLocalAddr: Ipv6Addr::LOCALHOST.octets(),
                    dwLocalScopeId: 0,
                    dwLocalPort: 0x0000_5000,
                    ucRemoteAddr: remote_v6.octets(),
                    dwRemoteScopeId: 0,
                    dwRemotePort: 0x0000_BB01,
                    dwState: 11,
                    dwOwningPid: 7777,
                },
            ];

            let buf = pack_aligned(3, &rows, offset_of!(MIB_TCP6TABLE_OWNER_PID, table));
            let pids = HashSet::from([7777]);
            let mut out = Vec::new();
            parse_ipv6_tcp_table(&buf, "demoapp", None, &pids, &[443, 8443], &mut out);

            assert_eq!(out.len(), 1);
            assert_eq!(
                out[0],
                ActiveConnection {
                    target_name: "demoapp".to_string(),
                    pid: 7777,
                    app_path: None,
                    local_port: 80,
                    remote_ip: IpAddr::V6(remote_v6),
                    remote_port: 8443,
                    is_ipv6: true,
                }
            );
        }

        #[test]
        fn canonicalizes_ipv4_mapped_ipv6_rows_to_ipv4() {
            let mapped_v6: Ipv6Addr = "::ffff:110.242.68.66".parse().unwrap();
            let app = Path::new(r"C:\DemoApp\DemoApp.exe");
            let rows = [MIB_TCP6ROW_OWNER_PID {
                ucLocalAddr: Ipv6Addr::LOCALHOST.octets(),
                dwLocalScopeId: 0,
                dwLocalPort: 0x0000_5000, // 80
                ucRemoteAddr: mapped_v6.octets(),
                dwRemoteScopeId: 0,
                dwRemotePort: 0x0000_BB01, // 443
                dwState: MIB_TCP_STATE_ESTAB.0 as u32,
                dwOwningPid: 8888,
            }];

            let buf = pack_aligned(1, &rows, offset_of!(MIB_TCP6TABLE_OWNER_PID, table));
            let pids = HashSet::from([8888]);
            let mut out = Vec::new();
            parse_ipv6_tcp_table(&buf, "demoapp", Some(app), &pids, &[443], &mut out);

            assert_eq!(out.len(), 1);
            assert_eq!(
                out[0],
                ActiveConnection {
                    target_name: "demoapp".to_string(),
                    pid: 8888,
                    app_path: Some(app.to_path_buf()),
                    local_port: 80,
                    remote_ip: IpAddr::V4(Ipv4Addr::new(110, 242, 68, 66)),
                    remote_port: 443,
                    is_ipv6: false,
                }
            );
        }
    }

    mod elevated_relaunch {
        #[test]
        #[ignore = "raises a UAC prompt; the Live Blocking CI job runs it where there is none"]
        fn live_relaunch_returns_the_exit_code_of_the_copy() {
            // The copy is this test binary, which succeeds at listing its tests.
            assert_eq!(relaunch_elevated(&["--list".into()]).unwrap(), 0);
            assert_ne!(relaunch_elevated(&["--no-such-option".into()]).unwrap(), 0);
        }

        use super::*;
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::UI::Shell::CommandLineToArgvW;

        /// Splits a command line the way the relaunched process will.
        fn split(command_line: &[u16]) -> Vec<OsString> {
            let mut wide: Vec<u16> = "routeopt.exe ".encode_utf16().collect();
            wide.extend_from_slice(command_line);
            wide.push(0);
            let mut count = 0;
            // SAFETY: `wide` is NUL-terminated and `count` is a valid out-pointer.
            let argv = unsafe { CommandLineToArgvW(PCWSTR(wide.as_ptr()), &mut count) };
            assert!(!argv.is_null());
            // SAFETY: on success `argv` points at `count` NUL-terminated strings.
            let args = (1..count as usize)
                .map(|idx| OsString::from_wide(unsafe { (*argv.add(idx)).as_wide() }))
                .collect();
            // SAFETY: `argv` came from `CommandLineToArgvW`, which allocates with `LocalAlloc`.
            unsafe { LocalFree(Some(HLOCAL(argv.cast()))) };
            args
        }

        #[test]
        fn quoted_arguments_survive_the_round_trip() {
            let args: Vec<OsString> = [
                "--target",
                "douyin",
                "--config-dir",
                r"C:\Users\Some One\App Data\",
                "--app-path",
                r#"app=C:\dir with "quotes"\app.exe"#,
                "",
                r"trailing\\",
                r#"\\"mixed\"#,
                "tab\there",
            ]
            .into_iter()
            .map(OsString::from)
            .collect();

            let mut command_line = Vec::new();
            for arg in &args {
                append_quoted_arg(&mut command_line, arg);
            }

            assert_eq!(split(&command_line), args);
        }
    }

    mod console_close {
        use std::sync::atomic::AtomicUsize;
        use std::time::Instant;

        use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};

        use super::*;

        #[test]
        fn classifies_close_events_and_leaves_ctrl_c_and_break_alone() {
            assert!(is_console_close_event(CTRL_CLOSE_EVENT));
            assert!(is_console_close_event(CTRL_LOGOFF_EVENT));
            assert!(is_console_close_event(CTRL_SHUTDOWN_EVENT));
            assert!(!is_console_close_event(CTRL_C_EVENT));
            assert!(!is_console_close_event(CTRL_BREAK_EVENT));
        }

        #[test]
        fn invokes_callback_and_unblocks_when_shutdown_completes() {
            let calls = Arc::new(AtomicUsize::new(0));
            let shutdown_done = Arc::new((Mutex::new(false), Condvar::new()));

            let calls_clone = Arc::clone(&calls);
            let done_clone = Arc::clone(&shutdown_done);
            let state = ConsoleCloseState {
                on_close: Box::new(move || {
                    calls_clone.fetch_add(1, Ordering::SeqCst);
                    let notify = Arc::clone(&done_clone);
                    std::thread::spawn(move || {
                        let (lock, cvar) = &*notify;
                        let mut done = lock.lock().unwrap();
                        *done = true;
                        cvar.notify_all();
                    });
                }),
                shutdown_done,
                timeout: Duration::from_secs(2),
            };

            let start = Instant::now();
            handle_console_close(&state);

            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(start.elapsed() < Duration::from_secs(1));
        }

        #[test]
        fn returns_after_timeout_if_shutdown_is_not_signaled() {
            let shutdown_done = Arc::new((Mutex::new(false), Condvar::new()));
            let state = ConsoleCloseState {
                on_close: Box::new(|| {}),
                shutdown_done,
                timeout: Duration::from_millis(25),
            };

            let start = Instant::now();
            handle_console_close(&state);

            assert!(start.elapsed() >= Duration::from_millis(15));
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }
}
