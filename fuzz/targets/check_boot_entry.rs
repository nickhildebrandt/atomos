// SPDX-License-Identifier: Apache-2.0

//! The entry systemd-boot says it started, read by PID 1 at every boot from
//! its EFI variables (§7: every parser boundary; decision 0078): the name of
//! a file on the ESP, which whoever reaches the ESP chooses. Whatever the
//! variable holds, the reading ends in a version or a refusal -- never in a
//! panic, which in PID 1 is a machine that stops before it can say why --
//! and a version is taken only from a name that is exactly a version's
//! UKI's, or one of its profiles' entries (`<file>@<ID>`).

/// One run: the version of the entry, and the file a boot is counted in.
fn exercise(data: &[u8]) {
    if let Ok(version) = atomos_init::slot::version(data) {
        assert!(!version.is_empty());
        assert!(
            version
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        );
        let entry = atomos_init::slot::text(data)
            .unwrap_or_default()
            .to_ascii_lowercase();
        // A profile's entry after the first: the file, `@`, the profile's
        // `ID=` (decision 0260).
        let file = entry
            .split_once('@')
            .map_or(entry.as_str(), |(file, _)| file);
        assert!(file.starts_with("atomos_") && file.ends_with(".efi"));
        assert!(file.contains(&version.to_ascii_lowercase()));
    }
    if let Some(file) = atomos_init::slot::counted_file(data) {
        assert!(!file.name.is_empty() && !file.name.contains(['\\', '/']));
        assert!(!file.directory.contains('\\'));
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
        eprintln!("check_boot_entry: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
