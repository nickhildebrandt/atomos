// SPDX-License-Identifier: Apache-2.0

//! The boot set: how many of the machine's disks carry the boot region --
//! the ESP and both slots -- apart from its pools (Q-508; decisions 0003
//! and 0061 as amended 2026-12-20; roadmap M19.30).
//!
//! ```yaml
//! boot:
//!   disks: 1
//! ```
//!
//! A standard (decision 0100, reading 1, the owner's): two disks, mirrored
//! boot, where the image says nothing, and never written as such; one, a
//! single boot disk, written only with its acknowledgement
//! (`boot-without-redundancy`, or `single-disk-machine` where the machine's
//! pools fit the one disk too); three, written as a strengthening; four and
//! more refused, as nothing gains by them. A virtual machine's one disk is
//! the installer's ([decision 0141]): `boot` is refused there, its
//! redundancy the hypervisor's. Which disks they are, the image does not
//! say: the machine's settings name them by serial, in `boot`, as whoever
//! installs it writes them -- Setup's proposal of them, the storage
//! design's §3.4, is roadmap M19.32's.
//!
//! [decision 0141]: ../../../../docs/decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md

use atomos_hardware::roles::Level;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::registry::{Absence, Block, Described, Field, Kind};
use super::{Error, Target, at};

/// The boot set, as an image writes it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Boot {
    /// How many disks carry the boot region: `1` or `3`; two, the
    /// standard, is never written.
    pub disks: Spanned<u32>,
}

impl Described for Boot {
    const BLOCK: &'static Block = {
        let (disks,) = match None::<&Self> {
            Some(Self { disks }) => (Some(disks),),
            None => (None,),
        };
        &Block {
            name: "Boot",
            help: "The `boot` block: how many of the machine's disks carry the boot region -- the \
                ESP and both slots -- apart from its pools (Q-508), written only to depart from \
                the standard's two.",
            closed: true,
            fields: &[Field::of(
                disks,
                "disks",
                Kind::Fact,
                Absence::Refused(
                    "the block's one field, how many disks carry the boot region: `boot` is \
                        written only to depart from the standard's two -- `1`, a single boot \
                        disk, held until acknowledged as `boot-without-redundancy`, or as \
                        `single-disk-machine` where the machine's pools fit that one disk too; \
                        `3`, three-way mirrored boot, a strengthening --; two written, none, and \
                        four and more are turned away, and `boot` on `target: vm` is, whose one \
                        disk the installer writes (decision 0141)",
                ),
                "How many disks carry the boot region: `1` or `3`.",
            )],
        }
    };
}

/// The field the level is written in.
pub const DISKS: &str = "boot.disks";

/// The boot set's level of a machine whose image writes `boot`, for
/// `target`: what it writes, the standard where it writes nothing -- and a
/// virtual machine's one disk, whose redundancy is the hypervisor's
/// (decision 0141).
#[must_use]
pub fn level(boot: Option<&Spanned<Boot>>, target: Target) -> Level {
    match (target, boot) {
        (Target::Vm, _) => Level::Single,
        (Target::Installation, None) => Level::STANDARD,
        (Target::Installation, Some(boot)) => {
            Level::of(boot.value.disks.value).unwrap_or(Level::STANDARD)
        }
    }
}

/// Check `boot` as written for `target`: none on a virtual machine, one to
/// three disks, and never the standard written.
///
/// # Errors
///
/// [`Error::Invalid`] naming the line.
pub(super) fn validate(
    path: &str,
    boot: Option<&Spanned<Boot>>,
    target: &Spanned<Target>,
) -> Result<(), Error> {
    let Some(boot) = boot else {
        return Ok(());
    };
    let disks = &boot.value.disks;
    let refused = |problem: String, expected: &str, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(disks),
            field: DISKS.to_owned(),
            problem,
            expected: expected.to_owned(),
            found: format!("{DISKS}: {}", disks.value),
            remedy: remedy.to_owned(),
        }
        .at())
    };
    if target.value == Target::Vm {
        return refused(
            "a boot set on a virtual machine, whose one disk the installer writes and whose \
             redundancy is the hypervisor's"
                .to_owned(),
            "no `boot` on `target: vm`",
            "take `boot` out: a virtual machine starts from its one disk (decision 0141), and \
             the hypervisor keeps that disk on redundant storage or does not",
        );
    }
    match Level::of(disks.value) {
        None => refused(
            format!("a boot set of {} disk(s)", disks.value),
            "`1`, acknowledged, or `3`; two, the standard, is left out",
            "one to three disks carry the boot region (Q-508): four and more start the \
             machine no more surely and cost an update a copy each",
        ),
        Some(Level::STANDARD) => refused(
            format!(
                "the standard written: a machine has {} without it",
                Level::STANDARD.said()
            ),
            "no `boot`, or `disks: 1` or `disks: 3` to depart from it",
            "take it out: atomos's standard is written only to depart from it (Q-508, \
             decision 0100)",
        ),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use atomos_hardware::roles::Level;
    use atomos_text_location::Location;
    use atomos_yaml::Spanned;

    use super::{Boot, Target, level, validate};

    fn written(disks: u32) -> Spanned<Boot> {
        Spanned::new(
            Boot {
                disks: Spanned::new(disks, Location::new(1, 1, 0)),
            },
            Location::new(1, 1, 0),
        )
    }

    #[test]
    fn a_boot_set_of_one_or_three_is_taken_and_two_is_the_standard_unwritten() {
        // M19.30: absent is two; `1` and `3` written; `2` refused as the
        // standard written (decision 0100); 0 and 4 and more refused; any on
        // `vm` refused (decision 0141). Technique: partition of `disks` by
        // target; oracle: the storage design's §5.1 row for `boot.disks`.
        let installation = Spanned::new(Target::Installation, Location::new(1, 1, 0));
        let vm = Spanned::new(Target::Vm, Location::new(1, 1, 0));
        assert!(validate("m.yaml", None, &installation).is_ok());
        assert!(validate("m.yaml", None, &vm).is_ok());
        let taken: Vec<u32> = (0..=5)
            .filter(|disks| validate("m.yaml", Some(&written(*disks)), &installation).is_ok())
            .collect();
        assert_eq!(taken, [1, 3]);
        for disks in 0..=5 {
            assert!(validate("m.yaml", Some(&written(disks)), &vm).is_err());
        }
        let said = |disks: u32, target: &Spanned<Target>| {
            validate("m.yaml", Some(&written(disks)), target)
                .expect_err("refused")
                .to_string()
        };
        assert!(said(2, &installation).contains("the standard written"));
        assert!(said(4, &installation).contains("a boot set of 4 disk(s)"));
        assert!(said(0, &installation).contains("a boot set of 0 disk(s)"));
        assert!(said(1, &vm).contains("decision 0141"));
    }

    #[test]
    fn the_level_is_the_written_one_the_standard_or_a_virtual_machine_s_one_disk() {
        // Technique: decision table over (target, written); oracle: §3.1.
        let one = written(1);
        let three = written(3);
        assert_eq!(level(None, Target::Installation), Level::Mirrored);
        assert_eq!(level(Some(&one), Target::Installation), Level::Single);
        assert_eq!(level(Some(&three), Target::Installation), Level::ThreeWay);
        assert_eq!(level(None, Target::Vm), Level::Single);
        assert_eq!(level(Some(&three), Target::Vm), Level::Single);
    }
}
