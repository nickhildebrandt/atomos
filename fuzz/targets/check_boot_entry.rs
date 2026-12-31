// SPDX-License-Identifier: Apache-2.0

//! The entry systemd-boot says it started, read by PID 1 at every boot from
//! its EFI variables (§7: every parser boundary; decision 0078): the name of
//! a file on the ESP, which whoever reaches the ESP chooses. Whatever the
//! variable holds, the reading ends in a version or a refusal -- never in a
//! panic, which in PID 1 is a machine that stops before it can say why --
//! and a version is taken only from a name that is exactly a version's
//! UKI's, or one of its profiles' entries (`<file>@<ID>`).
//!
//! Checksums: none.

/// One run: the version of the entry, and the file a boot is counted in,
/// each of the variable efivarfs reads out as the input.
fn exercise(data: &[u8]) {
    let Ok(Some(variable)) = atomos_uefi_variables::Value::read(data) else {
        return;
    };
    if let Ok(version) = atomos_boot_disk::slot::version(&variable) {
        assert!(atomos_boot_disk::esp::is_version(&version));
        let entry = variable.text().unwrap_or_default().to_ascii_lowercase();
        // A profile's entry after the first: the file, `@`, the profile's
        // `ID=` (decision 0260).
        let file = entry
            .split_once('@')
            .map_or(entry.as_str(), |(file, _)| file);
        assert!(file.starts_with("atomos_") && file.ends_with(".efi"));
        assert!(file.contains(&version));
    }
    if let Some(file) = atomos_boot_disk::slot::counted_file(&variable) {
        assert!(!file.name.is_empty() && !file.name.contains(['\\', '/']));
        assert!(!file.directory.contains('\\'));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
