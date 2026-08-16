#![no_main]
use libfuzzer_sys::fuzz_target;
use sidvault_core::LockedVault;

// Le fichier coffre peut avoir été entièrement fabriqué : son analyse doit
// se solder par une erreur, jamais par une panique ou un débordement.
fuzz_target!(|data: &[u8]| {
    let _ = LockedVault::parse(data);
});
