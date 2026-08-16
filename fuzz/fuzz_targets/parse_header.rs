#![no_main]
use libfuzzer_sys::fuzz_target;
use sidvault_core::vault::header::Header;

fuzz_target!(|data: &[u8]| {
    let _ = Header::decode(data);
});
