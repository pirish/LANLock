//! Thin WebAssembly C-ABI bridge exposing `lanlock-workers-core` to Cloudflare Workers
//! ES Modules with zero external `worker-build` or `wasm-bindgen-cli` tooling (`FR-070`).

#![allow(unsafe_code)]

use std::{alloc::Layout, slice};

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    /// Host-provided CSPRNG backed by Cloudflare Workers `crypto.getRandomValues`.
    fn fill_random(ptr: *mut u8, len: usize) -> i32;
}

#[cfg(target_arch = "wasm32")]
fn custom_getrandom(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    if dest.is_empty() {
        return Ok(());
    }
    // SAFETY: `dest` is a valid mutable slice in WASM linear memory for the duration of this call;
    // the JS host `fill_random` writes exactly `dest.len()` random bytes via `crypto.getRandomValues`.
    let rc = unsafe { fill_random(dest.as_mut_ptr(), dest.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(getrandom::Error::UNSUPPORTED)
    }
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(custom_getrandom);

/// Allocate `len` bytes in WASM linear memory for JS-to-Rust input copying.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size and alignment 1.
    unsafe { std::alloc::alloc(layout) }
}

/// Free `len` bytes previously allocated by `alloc` or returned by a dispatch function.
///
/// # Safety
/// `ptr` must be null or a valid allocation of `len` bytes created by `alloc` or a dispatch call.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        // SAFETY: `ptr` and `len` match an allocation created with `alloc` or `into_packed_output`.
        unsafe { std::alloc::dealloc(ptr, layout) };
    }
}

fn into_packed_output(out: String) -> u64 {
    let bytes = out.into_bytes();
    let len = bytes.len();
    if len == 0 {
        return 0;
    }
    let ptr = alloc(len);
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: `ptr` points to a fresh `len`-byte allocation from `alloc(len)`.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
    }
    ((ptr as u64) << 32) | (len as u64)
}

fn read_input_str(ptr: *const u8, len: usize) -> Result<String, String> {
    if ptr.is_null() || len == 0 {
        return Err("empty input buffer".to_string());
    }
    // SAFETY: Caller passes a valid JS-copied buffer `(ptr, len)` inside linear memory.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes)
        .map(|s| s.to_string())
        .map_err(|e| format!("invalid utf-8 input: {e}"))
}

/// Dispatch one Cloudflare Workers Beacon request (`BeaconDispatchInput` JSON -> `WorkerDispatchOutput` JSON).
#[no_mangle]
pub extern "C" fn beacon_dispatch(ptr: *const u8, len: usize) -> u64 {
    let out = match read_input_str(ptr, len) {
        Ok(json) => lanlock_workers_core::beacon_dispatch_json(&json),
        Err(e) => format!(r#"{{"http_response":{{"status":400,"headers":{{"content-type":"application/json"}},"body_b64":""}},"error":"{e}"}}"#),
    };
    into_packed_output(out)
}

/// Dispatch one Cloudflare Workers Watchdog HTTP request, alarm tick, or delivery result batch.
#[no_mangle]
pub extern "C" fn watchdog_dispatch(ptr: *const u8, len: usize) -> u64 {
    let out = match read_input_str(ptr, len) {
        Ok(json) => lanlock_workers_core::watchdog_dispatch_json(&json),
        Err(e) => format!(r#"{{"http_response":{{"status":400,"headers":{{"content-type":"application/json"}},"body_b64":""}},"error":"{e}"}}"#),
    };
    into_packed_output(out)
}
