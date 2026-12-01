//! How much memory the computer has left, so a long capture can drop its
//! oldest packets before the system runs out.

/// True when the computer is low on memory. False when unknown.
pub fn low() -> bool {
    imp::low()
}

/// Memory this app is using now, in bytes (what it has allocated on Windows,
/// what's in RAM elsewhere). None when the system doesn't say.
pub fn app_usage() -> Option<u64> {
    usage::current()
}

/// Windows and Linux: less than 10% of the memory is free (at most 1 GiB is
/// asked for, at least 256 MiB). `status` gives total and available bytes.
#[cfg(any(windows, target_os = "linux"))]
fn below_threshold(status: Option<(u64, u64)>) -> bool {
    status.is_some_and(|(total, available)| available < (total / 10).clamp(256 << 20, 1 << 30))
}

#[cfg(windows)]
mod imp {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    }

    pub fn low() -> bool {
        super::below_threshold(status())
    }

    fn status() -> Option<(u64, u64)> {
        let mut s = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        // SAFETY: `s` is a properly sized MEMORYSTATUSEX with `length` set.
        if unsafe { GlobalMemoryStatusEx(&mut s) } == 0 {
            return None;
        }
        // Windows also fails allocations when the commit limit (RAM plus page
        // file) is used up, so count whichever runs out first.
        Some((s.total_phys, s.avail_phys.min(s.avail_page_file)))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    pub fn low() -> bool {
        super::below_threshold(status())
    }

    fn status() -> Option<(u64, u64)> {
        let info = std::fs::read_to_string("/proc/meminfo").ok()?;
        let field = |name: &str| -> Option<u64> {
            let line = info.lines().find(|l| l.starts_with(name))?;
            let kib: u64 = line[name.len()..].trim().trim_end_matches("kB").trim().parse().ok()?;
            Some(kib * 1024)
        };
        Some((field("MemTotal:")?, field("MemAvailable:")?))
    }
}

/// macOS keeps memory full of cache and compresses or swaps the rest, so free
/// memory says little. It reports a memory pressure level instead, the same
/// signal it uses to ask apps to free memory.
#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{c_char, c_int, c_void};

    extern "C" {
        fn sysctlbyname(name: *const c_char, old: *mut c_void, old_len: *mut usize, new: *mut c_void, new_len: usize) -> c_int;
    }

    /// 1 = normal, 2 = warning, 4 = critical.
    const WARNING: c_int = 2;

    pub fn low() -> bool {
        let mut level: c_int = 0;
        let mut len = std::mem::size_of::<c_int>();
        // SAFETY: the name is NUL-terminated and `level`/`len` describe a valid c_int buffer.
        let ok = unsafe {
            sysctlbyname(
                c"kern.memorystatus_vm_pressure_level".as_ptr(),
                &mut level as *mut c_int as *mut c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } == 0;
        ok && level >= WARNING
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    /// Not checked on this system; the "Keep in memory" limit still applies.
    pub fn low() -> bool {
        false
    }
}

#[cfg(windows)]
mod usage {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(process: *mut c_void, counters: *mut ProcessMemoryCountersEx, size: u32) -> i32;
    }

    pub fn current() -> Option<u64> {
        let mut c = ProcessMemoryCountersEx { cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32, ..Default::default() };
        // SAFETY: `c` is a properly sized PROCESS_MEMORY_COUNTERS_EX with `cb` set.
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) } != 0;
        ok.then_some(c.private_usage as u64)
    }
}

#[cfg(target_os = "linux")]
mod usage {
    pub fn current() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
        let kib: u64 = line["VmRSS:".len()..].trim().trim_end_matches("kB").trim().parse().ok()?;
        Some(kib * 1024)
    }
}

#[cfg(target_os = "macos")]
mod usage {
    /// mach_task_basic_info.
    #[repr(C)]
    #[derive(Default)]
    struct TaskBasicInfo {
        virtual_size: u64,
        resident_size: u64,
        resident_size_max: u64,
        user_time: [i32; 2],
        system_time: [i32; 2],
        policy: i32,
        suspend_count: i32,
    }

    const MACH_TASK_BASIC_INFO: i32 = 20;

    extern "C" {
        static mach_task_self_: u32;
        fn task_info(task: u32, flavor: i32, info: *mut TaskBasicInfo, count: *mut u32) -> i32;
    }

    pub fn current() -> Option<u64> {
        let mut info = TaskBasicInfo::default();
        let mut count = (std::mem::size_of::<TaskBasicInfo>() / 4) as u32;
        // SAFETY: `info` is a mach_task_basic_info and `count` its size in 32-bit words.
        let ok = unsafe { task_info(mach_task_self_, MACH_TASK_BASIC_INFO, &mut info, &mut count) } == 0;
        ok.then_some(info.resident_size)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod usage {
    pub fn current() -> Option<u64> {
        None
    }
}
