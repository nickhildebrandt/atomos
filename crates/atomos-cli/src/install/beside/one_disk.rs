// SPDX-License-Identifier: Apache-2.0

//! What a configuration is to be installed beside another system: the one
//! disk it shares with that system, and nothing beyond it -- no pool, and a
//! boot set of that disk alone.

use std::path::Path;

use anyhow::Error;

/// A configuration installed beside another system is one disk's, the
/// other system's: no pool -- whose members are whole partitions the
/// machine creates it on (Q-370), and a disk shared with another system has
/// none to give -- and a boot set of that one disk, `boot.disks: 1` (Q-508):
/// an image that says its boot region is on two or three disks would
/// declare a set the machine does not have.
pub(super) fn on_one_disk(config: &atomos_config::schema::Config, at: &Path) -> Result<(), Error> {
    if let Some(pool) = config.pools.first() {
        anyhow::bail!(
            "the configuration declares the pool {}, whose members are disks of its own, and {} \
             holds another system: install the machine onto its pools' disks with --disk, or \
             beside the other system without a pool",
            pool.name.value,
            at.display()
        );
    }
    let level = config.boot_level();
    if level != atomos_hardware::roles::Level::Single {
        anyhow::bail!(
            "the configuration's boot set is {} disks, {}, and beside another system the \
             machine starts from {} alone: write `boot:` with `disks: 1` in it, acknowledged, or \
             install the machine onto disks of its own with --disk",
            level.disks(),
            level.said(),
            at.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_output::Output;

    use super::super::prepared;
    use super::super::tests::{a_disk_beside_another_system, assigned, laptop, no_firmware};
    use crate::reading;

    #[test]
    fn a_boot_set_of_more_than_the_one_disk_is_refused_beside_another_system() {
        // Q-508: beside another system the machine is that one disk, and an
        // image of the standard's two boot disks would declare a set it does
        // not have. Technique: the partition of levels past one; oracle:
        // the refusal's words.
        let directory = tempfile::tempdir().expect("a directory");
        let (_, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        for (written, said) in [
            ("", "2 disks, mirrored boot"),
            ("boot:\n  disks: 3\n", "3 disks, three-way mirrored boot"),
        ] {
            std::fs::write(
                directory.path().join("laptop.atomos.yaml"),
                format!("{written}users:\n  - name: nick\n    service: false\n"),
            )
            .expect("a machine");
            atomos_config::recommended::write(directory.path()).expect("its choices written");
            // Read anew: a place assembles its project once.
            let [place] = reading::places(Some(&directory.path().join("laptop.atomos.yaml")))
                .expect("a machine")
                .try_into()
                .expect("one");
            let refused = format!(
                "{:#}",
                prepared(
                    assigned(&place, &settings),
                    (&disk, None),
                    (true, &no_firmware(), &Output::new(false))
                )
                .expect_err("refused")
            );
            assert!(
                refused.starts_with(&format!(
                    "the configuration's boot set is {said}, and beside another system"
                )),
                "{refused}"
            );
        }
    }
}
