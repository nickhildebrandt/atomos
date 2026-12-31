// SPDX-License-Identifier: Apache-2.0

//! The kernel command line, read by PID 1 at every boot and held to the
//! image's own (§7: every parser boundary; Q-102, decision 0102). Whatever
//! the bootloader, the firmware or the person at it wrote there, the reading
//! ends in options or in a message -- never in a panic, which in PID 1 is a
//! machine that stops before it can say why.
//!
//! Checksums: none.

/// One run: the input split at its first nought into the image's line and
/// the kernel's -- where it has none, the same line both -- held to each
/// other and read, and atomos Setup's start on its own, which is read even
/// when another parameter is wrong; and the sentence a boot that cannot
/// start says of it; and whether a test's parts are laid, found or not.
fn exercise(data: &[u8]) {
    let (image, effective) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, data),
    };
    let (image, effective) = (
        atomos_boot_disk::boot::text(image),
        atomos_boot_disk::boot::text(effective),
    );
    match atomos_init::boot::read(&image, &effective) {
        Ok(options) => {
            let _ = options.upper_size.mount_option();
            let _ = options.laid(true);
            let _ = options.laid(false);
        }
        Err(error) => {
            let _ = atomos_init::boot::cannot_start(
                "holding the kernel's command line to the image's own",
                &error.to_string(),
                &atomos_init::boot::NextStep::Menu,
            );
        }
    }
    let _ = atomos_boot_disk::boot::asks_for_setup(&effective);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
