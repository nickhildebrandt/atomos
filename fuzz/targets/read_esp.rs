// SPDX-License-Identifier: Apache-2.0

//! What PID 1 reads to find the ESP it booted from and the machine's ID on
//! it (§7: every parser boundary; Q-130): the firmware's variable, a disk's
//! GPT, the file on the ESP, and the module tables of the image's kernel.
//! Whatever a firmware, a disk or a person put there, each reading ends in an
//! answer or in nothing -- never in a panic, which in PID 1 is a machine that
//! stops before it can say why.

use atomos_init::esp;

/// One run: every reader, on the same bytes.
fn exercise(data: &[u8]) {
    let _ = esp::partition_guid(data);
    for block in [512, 4096] {
        if let Some(entries) = esp::entries(data, block) {
            let _ = entries.length();
        }
    }
    let wanted: [u8; 16] = data
        .get(..16)
        .and_then(|head| head.try_into().ok())
        .unwrap_or([0; 16]);
    for size in [128, 256] {
        let _ = esp::partition_number(data, size, wanted);
    }
    let _ = esp::machine_id(data);
    let _ = esp::fresh_machine_id(wanted);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = esp::guid(text);
        let _ = esp::holds_storage(text);
        for (pattern, module) in esp::aliases(text) {
            let _ = esp::matches(&pattern, text);
            let _ = esp::matches(text, &pattern);
            let _ = esp::load_order(text, &module);
        }
        // A line split in two -- a pattern and what it is matched against --
        // reaches what no file of aliases has.
        if let Some((pattern, against)) = text.split_once('\n') {
            let _ = esp::matches(pattern, against);
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_esp: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
