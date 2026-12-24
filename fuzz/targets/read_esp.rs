// SPDX-License-Identifier: Apache-2.0

//! What PID 1 reads to find the ESP it booted from and the machine's ID on
//! it (§7: every parser boundary; Q-130): the firmware's variable, a disk's
//! GPT, the file on the ESP, and the module tables of the image's kernel --
//! and what `atomos-pools` reads with the same table reader as the check of
//! a pool's members (Q-370): a table's entries, a partition's name, the
//! labels at the start of a member, whose pool their configuration says
//! they are of, the signatures of other formats, the arguments its units
//! give it, the GUIDs it keeps on the ESP, and the list of members there.
//! Whatever a firmware, a disk or a person put there, each reading ends in an
//! answer or in nothing -- never in a panic, which in PID 1 is a machine that
//! stops before it can say why.

use atomos_init::esp;
use atomos_pools as pools;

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
    for size in [0, 128, 256] {
        for number in [0, 1, 2, 128] {
            let _ = pools::entry(data, size, number);
        }
    }
    // The labels of a member: the bytes as each of the four, and split in
    // four, as ZFS writes one at each place.
    let _ = pools::content(&[(0, data)]);
    let quarter = data.len() / 4;
    let labels: Vec<(u64, &[u8])> = data
        .chunks(quarter.max(1))
        .enumerate()
        .map(|(index, label)| ((index as u64) * pools::LABEL, label))
        .collect();
    let _ = pools::content(&labels);
    // Whose pool a label's configuration says it is of.
    let _ = pools::configuration::identity(data);
    // The bytes as a member, of their own length and of the length their
    // first eight bytes say -- past their end, which is said, not a panic.
    let length = data.len() as u64;
    let _ = pools::signatures::on(&mut std::io::Cursor::new(data), length);
    let size = data
        .get(..8)
        .and_then(|head| head.try_into().ok())
        .map_or(0, u64::from_le_bytes);
    let _ = pools::label_places(size);
    let _ = pools::signatures::on(&mut std::io::Cursor::new(data), size);
    let _ = esp::machine_id(data);
    let _ = esp::fresh_machine_id(wanted);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = esp::guid(text);
        let _ = esp::holds_storage(text);
        let _ = pools::member_of(text);
        let arguments: Vec<String> = text.split(' ').map(str::to_owned).collect();
        if let Ok(pool) = pools::Pool::of(&arguments) {
            let _ = pools::laid_out(
                &arguments,
                atomos_hardware::redundancy::Layout::of(pool.disks, pool.survives),
            );
        }
        let _ = pools::Asked::of(&arguments);
        // The GUIDs of the pools the machine created, as kept on the ESP.
        let _ = pools::record::read(text);
        // The partitions it may create them on, as listed there.
        let _ = pools::members::read(text);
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
