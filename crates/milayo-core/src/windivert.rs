//! Optional WinDivert integration (Windows only).
//!
//! WinDivert is a third-party LGPLv3/GPLv2 packet-filtering driver
//! (https://www.reqrypt.org/windivert.html). It is NOT bundled with Mila YO: the user stages
//! `WinDivert.dll` + `WinDivert64.sys` (see `scripts/fetch-windivert.ps1`, which verifies pinned
//! SHA-256 hashes) and the runtime is loaded dynamically at call time.
//!
//! This module currently provides the dynamic FFI loader and a read-only self-test that opens a
//! `WINDIVERT_FLAG_SNIFF` handle to prove the driver works on the host. Per-app split tunneling
//! (flow-layer PID tracking + redirect) builds on top of this loader.
#![cfg(windows)]

use std::ffi::CString;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW};

type Handle = *mut core::ffi::c_void;
type WinDivertOpenFn = unsafe extern "system" fn(*const i8, u32, i16, u64) -> Handle;
type WinDivertRecvFn =
    unsafe extern "system" fn(Handle, *mut u8, u32, *mut u32, *mut WinDivertAddress) -> i32;
type WinDivertCloseFn = unsafe extern "system" fn(Handle) -> i32;
type WinDivertSetParamFn = unsafe extern "system" fn(Handle, u32, u64) -> i32;

const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
const MAX_PACKET: usize = 65_535;

/// `WINDIVERT_ADDRESS` from windivert.h 2.2.x:
/// `INT64 Timestamp; UINT32 (Layer:8, Event:8, flags:16); UINT32 Reserved2; UINT8 Data[64];`
/// = 8 + 4 + 4 + 64 = 80 bytes, 8-byte aligned.
#[repr(C, align(8))]
struct WinDivertAddress {
    timestamp: i64,
    flags: u32,
    reserved2: u32,
    data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

impl WinDivertAddress {
    fn zeroed() -> Self {
        Self {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            data: [0u8; 64],
        }
    }
    #[allow(dead_code)]
    fn layer(&self) -> u8 {
        (self.flags & 0xff) as u8
    }
    #[allow(dead_code)]
    fn outbound(&self) -> bool {
        (self.flags & (1 << 17)) != 0
    }
    #[allow(dead_code)]
    fn ipv6(&self) -> bool {
        (self.flags & (1 << 20)) != 0
    }
}

pub struct WinDivertApi {
    _module: *mut core::ffi::c_void,
    open: WinDivertOpenFn,
    recv: WinDivertRecvFn,
    close: WinDivertCloseFn,
    set_param: WinDivertSetParamFn,
    pub dll_path: PathBuf,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl Drop for WinDivertApi {
    fn drop(&mut self) {
        // The module stays loaded for the lifetime of the process (WinDivert handles are closed
        // separately). Intentionally not calling FreeLibrary avoids unloading the driver DLL while
        // any other thread might still be inside a WinDivert call.
        let _ = self._module;
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

impl WinDivertApi {
    /// Loads `WinDivert.dll` from `dir` (with `WinDivert64.sys` expected beside it).
    pub fn load(dir: &Path) -> Result<Self, String> {
        let dll_path = dir.join("WinDivert.dll");
        let sys_path = dir.join("WinDivert64.sys");
        if !dll_path.is_file() {
            return Err(format!(
                "WinDivert.dll not found in {} (run scripts/fetch-windivert.ps1)",
                dir.display()
            ));
        }
        if !sys_path.is_file() {
            return Err(format!(
                "WinDivert64.sys not found in {} (run scripts/fetch-windivert.ps1)",
                dir.display()
            ));
        }
        if !crate::tun_win::verify_authenticode(&sys_path) {
            return Err(format!(
                "WinDivert64.sys in {} failed Authenticode verification",
                dir.display()
            ));
        }
        let wide_path = wide(&dll_path);
        let module = unsafe {
            LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
        if module.is_null() {
            return Err(format!(
                "LoadLibraryExW({}) failed: {}",
                dll_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let sym = |name: &[u8]| -> Result<*const core::ffi::c_void, String> {
            let ptr = unsafe { GetProcAddress(module, name.as_ptr()) };
            ptr.map(|f| f as *const () as *const core::ffi::c_void)
                .ok_or_else(|| {
                    format!(
                        "WinDivert.dll is missing export {}",
                        String::from_utf8_lossy(&name[..name.len() - 1])
                    )
                })
        };
        let open: WinDivertOpenFn = unsafe { std::mem::transmute(sym(b"WinDivertOpen\0")?) };
        let recv: WinDivertRecvFn = unsafe { std::mem::transmute(sym(b"WinDivertRecv\0")?) };
        let close: WinDivertCloseFn = unsafe { std::mem::transmute(sym(b"WinDivertClose\0")?) };
        let set_param: WinDivertSetParamFn =
            unsafe { std::mem::transmute(sym(b"WinDivertSetParam\0")?) };
        Ok(Self {
            _module: module,
            open,
            recv,
            close,
            set_param,
            dll_path,
        })
    }

    fn open_handle(
        &self,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> Result<Handle, String> {
        let cfilter = CString::new(filter).map_err(|_| "filter contains NUL".to_owned())?;
        let handle = unsafe { (self.open)(cfilter.as_ptr(), layer, priority, flags) };
        if handle.is_null() {
            return Err(format!(
                "WinDivertOpen('{filter}') failed: {} (run elevated?)",
                std::io::Error::last_os_error()
            ));
        }
        Ok(handle)
    }

    fn close_handle(&self, handle: Handle) {
        unsafe {
            let _ = (self.close)(handle);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinDivertSelfTest {
    pub ok: bool,
    pub dll_path: String,
    pub filter: String,
    pub packets: u64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub note: String,
}

/// Read-only self-test: opens a sniffing WinDivert handle on the network layer, counts outbound
/// non-loopback packets for `timeout_ms` and closes the handle. Does not modify or drop traffic.
pub fn run_selftest(dir: &Path, timeout_ms: u64) -> Result<WinDivertSelfTest, String> {
    let started = Instant::now();
    let api = Arc::new(WinDivertApi::load(dir)?);
    let filter = "outbound and !loopback";
    let handle = api.open_handle(filter, WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF)?;
    // Short queue time so the handle does not buffer stale packets while sniffing.
    unsafe {
        let _ = (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_TIME, 200);
    }

    let packets = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let recv_handle = handle as usize;
    let api_thread = Arc::clone(&api);
    let p_thread = Arc::clone(&packets);
    let b_thread = Arc::clone(&bytes);
    let s_thread = Arc::clone(&stop);
    let worker = std::thread::Builder::new()
        .name("milayo-windivert-selftest".to_owned())
        .spawn(move || {
            let handle = recv_handle as Handle;
            let mut buf = vec![0u8; MAX_PACKET];
            while !s_thread.load(Ordering::Relaxed) {
                let mut addr = WinDivertAddress::zeroed();
                let mut recv_len: u32 = 0;
                let ok = unsafe {
                    (api_thread.recv)(
                        handle,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut recv_len,
                        &mut addr,
                    )
                };
                if ok == 0 {
                    break;
                }
                p_thread.fetch_add(1, Ordering::Relaxed);
                b_thread.fetch_add(recv_len as u64, Ordering::Relaxed);
            }
        })
        .map_err(|e| format!("failed to spawn WinDivert sniffer thread: {e}"))?;

    std::thread::sleep(Duration::from_millis(timeout_ms.clamp(200, 10_000)));
    stop.store(true, Ordering::Relaxed);
    // Closing the handle unblocks the pending WinDivertRecv call in the worker thread.
    api.close_handle(handle);
    let _ = worker.join();

    let packets = packets.load(Ordering::Relaxed);
    let bytes = bytes.load(Ordering::Relaxed);
    Ok(WinDivertSelfTest {
        ok: true,
        dll_path: api.dll_path.display().to_string(),
        filter: filter.to_owned(),
        packets,
        bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
        note: "read-only SNIFF handle (no packets dropped or modified)".to_owned(),
    })
}
