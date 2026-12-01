#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| packetarium_fuzz::formats(data));
