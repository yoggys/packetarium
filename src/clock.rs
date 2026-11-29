//! Local wall-clock time for timestamps (the packet list's clock time formats
//! and file names).

use std::sync::OnceLock;

/// Offset of local time from UTC in seconds (taken once, at first use).
pub fn local_offset_secs() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(system_offset)
}

#[cfg(windows)]
fn system_offset() -> i64 {
    #[repr(C)]
    struct SystemTime([u16; 8]);
    #[repr(C)]
    struct TimeZoneInformation {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformation(info: *mut TimeZoneInformation) -> u32;
    }
    let mut tz = TimeZoneInformation {
        bias: 0,
        standard_name: [0; 32],
        standard_date: SystemTime([0; 8]),
        standard_bias: 0,
        daylight_name: [0; 32],
        daylight_date: SystemTime([0; 8]),
        daylight_bias: 0,
    };
    // SAFETY: `tz` is a correctly laid out, writable TIME_ZONE_INFORMATION.
    let r = unsafe { GetTimeZoneInformation(&mut tz) };
    let extra = match r {
        1 => tz.standard_bias,
        2 => tz.daylight_bias,
        _ => 0,
    };
    // Bias is "UTC = local + bias", in minutes.
    -((tz.bias + extra) as i64) * 60
}

#[cfg(not(windows))]
fn system_offset() -> i64 {
    std::process::Command::new("date")
        .arg("+%z")
        .output()
        .ok()
        .and_then(|o| parse_offset(String::from_utf8_lossy(&o.stdout).trim()))
        .unwrap_or(0)
}

/// "+0130" / "-0500" → seconds.
#[cfg_attr(windows, allow(dead_code))]
fn parse_offset(s: &str) -> Option<i64> {
    let (sign, digits) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    if digits.len() != 4 {
        return None;
    }
    let h: i64 = digits[..2].parse().ok()?;
    let m: i64 = digits[2..].parse().ok()?;
    Some(sign * (h * 3600 + m * 60))
}

/// "YYYY-MM-DD HH:MM:SS.ffffff" in local time.
pub fn date_time(ts: f64) -> String {
    let s = crate::decode::fmt_utc(ts + local_offset_secs() as f64);
    s.trim_end_matches(" UTC").to_string()
}

/// "HH:MM:SS.ffffff" in local time.
pub fn time_of_day(ts: f64) -> String {
    let s = date_time(ts);
    s.get(11..).unwrap_or(&s).to_string()
}

/// "YYYY-MM-DD_HH-MM-SS" in local time, for file names.
pub fn file_stamp(ts: f64) -> String {
    let s = date_time(ts);
    s.get(..19).unwrap_or(&s).replace(' ', "_").replace(':', "-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets() {
        assert_eq!(parse_offset("+0100"), Some(3600));
        assert_eq!(parse_offset("-0530"), Some(-(5 * 3600 + 30 * 60)));
        assert_eq!(parse_offset("UTC"), None);
        assert_eq!(file_stamp(0.0).len(), 19);
        assert!(time_of_day(0.25).ends_with(".250000"));
    }
}
