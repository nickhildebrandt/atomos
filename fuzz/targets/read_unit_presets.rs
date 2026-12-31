// SPDX-License-Identifier: Apache-2.0

//! An image's presets and a unit's `[Install]` section, read and applied by
//! the build (§7: every parser boundary; Q-398). Every preset file a package
//! ships is read with atomos's own, and every unit a package ships is read
//! for the links enabling it makes: whatever a package wrote there, the
//! reading ends in rules or in a refusal naming its line, and applying them
//! ends in links or in a refusal -- never in a panic. The presets are
//! applied as `systemctl preset` would apply them, and a unit is refused
//! exactly where the one reader of systemd's unit files refuses it
//! (roadmap M3.340).
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_modulekit::preset::{self, Install, Presets};
use atomos_modulekit::rootfs::{Rootfs, UnitGrant};

/// One run: the input split at its first nought into a preset file and a
/// unit's text -- where it has none, the same text both -- the preset read
/// and said back, the unit's `[Install]` read or refused as the one reader
/// of unit files (`atomos_unit_file`) refuses the unit, and the preset
/// applied to the unit in an image that holds both: a tree open to systemd's directories,
/// as a package's is, whose links the unit builder's grant makes and takes.
#[expect(
    clippy::disallowed_methods,
    reason = "a package's preset and unit are laid as a package's tree lays them, and applied with the unit builder's grant (ci/owners.tsv)"
)]
fn exercise(data: &[u8]) {
    let (preset_text, unit_text) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, data),
    };
    let preset_text = String::from_utf8_lossy(preset_text);
    let unit_text = String::from_utf8_lossy(unit_text);
    if let Ok(rules) = preset::read(&preset_text) {
        // What is said back reads back the same.
        let said: String = rules
            .iter()
            .map(|rule| format!("{}\n", rule.line()))
            .collect();
        assert_eq!(preset::read(&said).ok().as_ref(), Some(&rules));
    }
    // A unit systemd loads nothing of is refused, its place named; one it
    // loads is applied under its first alias.
    let install = Install::read(&unit_text);
    // Refused exactly where the one reader of unit files refuses the unit,
    // at the same place.
    assert_eq!(
        install.as_ref().err(),
        atomos_unit_file::UnitFile::read(&unit_text).err().as_ref()
    );
    if let Ok(install) = &install {
        let _ = install.links();
    }
    let mut image = Rootfs::payload();
    let unit = install
        .ok()
        .and_then(|install| install.alias.into_iter().next())
        .filter(|name| !name.contains('/') && !name.is_empty())
        .unwrap_or_else(|| "fuzzed.service".to_owned());
    let written = image
        .write(
            "/usr/lib/systemd/system-preset/00-atomos.preset",
            preset_text.as_bytes(),
            0o644,
        )
        .and_then(|()| {
            image.write(
                &format!("/usr/lib/systemd/system/{unit}"),
                unit_text.as_bytes(),
                0o644,
            )
        });
    if written.is_err() {
        return;
    }
    if let Ok(presets) = Presets::of_image(&image) {
        let _ = presets.verdict(&unit);
        let _ = preset::apply(
            &mut image,
            &presets,
            &BTreeSet::from([unit]),
            UnitGrant::issue(),
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
