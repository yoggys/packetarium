//! Makes sure the Windows wait/wake functions come from the right DLL.
//!
//! Rust's standard library parks threads (mutexes, read-write locks, channels)
//! with `WaitOnAddress`, `WakeByAddressSingle` and `WakeByAddressAll`. Since
//! Rust 1.100 it no longer names the DLL they live in, so the linker takes the
//! first import library that lists them. An old `windows-sys` version pulled in
//! by the `pcap` crate lists them under `vertdll.dll` (a DLL for secure
//! enclaves) first, and the app then crashes the first time a thread waits on
//! a lock. Declaring them here, from the system DLL they really belong to,
//! gives the linker the right definition before it reaches that library.
//!
//! The release workflows check the built program for `vertdll.dll` so this
//! can't silently come back.

use std::ffi::c_void;

#[link(name = "api-ms-win-core-synch-l1-2-0", kind = "raw-dylib")]
extern "system" {
    fn WaitOnAddress(address: *const c_void, compare: *const c_void, size: usize, millis: u32) -> i32;
    fn WakeByAddressSingle(address: *const c_void);
    fn WakeByAddressAll(address: *const c_void);
}

/// Uses each function once, so the linker keeps these imports. Harmless: the
/// wait returns at once because the values differ, and nothing waits on
/// `value`, so the wakes do nothing.
pub fn bind() {
    let value: u32 = 0;
    let other: u32 = 1;
    let addr = &value as *const u32 as *const c_void;
    // SAFETY: both pointers are valid 4-byte values that live for the call.
    unsafe {
        WaitOnAddress(addr, &other as *const u32 as *const c_void, 4, 0);
        WakeByAddressSingle(addr);
        WakeByAddressAll(addr);
    }
}
