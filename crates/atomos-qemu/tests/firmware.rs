// SPDX-License-Identifier: Apache-2.0

//! No machine starts on firmware that enforces no Secure Boot (decision
//! 0063): the firmware [`atomos_qemu::firmware`] names is OVMF built for it,
//! and nothing else in the project names a firmware a machine could start
//! on -- not Debian's plain OVMF, not a store as it ships, enrolling
//! nothing.

use std::path::{Path, PathBuf};

use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, firmware};

/// Where Debian's `ovmf` puts its files.
const OVMF: &str = "/usr/share/OVMF/";

/// What QEMU calls a firmware's code: the first flash, read-only.
const CODE: &str = "unit=0";

/// Every Rust and shell source under `directory`, past nothing generated.
fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(directory).unwrap_or_else(|why| panic!("{}: {why}", directory.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            sources(&path, found);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "rs" || extension == "sh")
        {
            found.push(path);
        }
    }
}

/// Every source of the project's crates and of its pipeline, as text.
fn every_source() -> Vec<(PathBuf, String)> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    sources(&here.join("../../crates"), &mut found);
    sources(&here.join("../../ci"), &mut found);
    found
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|why| panic!("{}: {why}", path.display()));
            (path, text)
        })
        .collect()
}

#[test]
fn every_machine_starts_on_ovmf_built_for_secure_boot_on_q35() {
    assert_eq!(
        firmware().join(" "),
        format!(
            "-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on -drive \
             if=pflash,format=raw,{CODE},readonly=on,file={SECURE_FIRMWARE}"
        )
    );
    assert!(SECURE_FIRMWARE.ends_with(".secboot.fd"));
}

#[test]
fn no_source_names_a_firmware_but_the_one_built_for_secure_boot_and_the_store_it_enrols() {
    let sources = every_source();
    assert!(
        sources.len() > 100,
        "the project's sources were not found: {}",
        sources.len()
    );
    let mut named = Vec::new();
    for (path, text) in &sources {
        for (at, _) in text.match_indices(OVMF) {
            let file: String = text[at..]
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || "/._-".contains(c))
                .collect();
            // The directory alone is where the tests of the store's reader
            // find Debian's stores to read, which nothing starts on.
            if file != OVMF && file != SECURE_FIRMWARE && file != VARIABLES {
                named.push(format!("{}: {file}", path.display()));
            }
        }
    }
    assert!(
        named.is_empty(),
        "OVMF that no machine may start on is named:\n{}",
        named.join("\n")
    );
}

#[test]
fn no_source_but_atomos_qemu_gives_a_machine_its_firmware_s_code() {
    let own = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .expect("this crate");
    let elsewhere: Vec<String> = every_source()
        .into_iter()
        .filter(|(path, text)| {
            let path = path.canonicalize().expect("a source found");
            !path.starts_with(&own) && text.contains(CODE)
        })
        .map(|(path, _)| path.display().to_string())
        .collect();
    assert!(
        elsewhere.is_empty(),
        "a firmware's code is chosen outside atomos_qemu::firmware:\n{}",
        elsewhere.join("\n")
    );
}
