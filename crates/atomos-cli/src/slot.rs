// SPDX-License-Identifier: Apache-2.0

//! The system a build wrote beside a UKI, for a disk's slot A: what `atomos
//! test` boots a UKI with and what `atomos install` writes onto every disk
//! (decision 0061).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};

/// Whether a UKI's command line names its system's slot by a root hash
/// (decision 0061); one that names none carries the system in its initramfs,
/// as a machine booted over the network does (Q-404).
pub(crate) fn named(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|word| word.starts_with("roothash="))
}

/// The UKI at `path` -- the file itself, or what the disk around it holds
/// where the firmware looks -- and the system its build wrote beside it, for
/// a disk's slot A, as its command line names it: nothing for one that names
/// none ([`Slot::beside`]).
pub(crate) fn read(path: &Path) -> Result<(Vec<u8>, Option<Slot>)> {
    let uki = atomos_image::read::image(path)
        .with_context(|| format!("reading the UKI out of {}", path.display()))?
        .uki;
    let cmdline = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline)
        .with_context(|| format!("reading the command line of {}", path.display()))?;
    let system = Slot::beside(path, &String::from_utf8_lossy(cmdline))?;
    Ok((uki, system))
}

/// A system image and its verity partition, as a build wrote them beside its
/// UKI, and what the UKI's command line holds the one to with the other.
pub(crate) struct Slot {
    image: Vec<u8>,
    verity: Vec<u8>,
    held: atomos_image::verity::Verity,
}

impl Slot {
    /// The system beside the UKI at `path` its command line `cmdline` names,
    /// as `atomos build` writes it: `<name>.root.raw` and
    /// `<name>.root-verity.raw`. Nothing for a line that names none.
    pub(crate) fn beside(path: &Path, cmdline: &str) -> Result<Option<Self>> {
        if !named(cmdline) {
            return Ok(None);
        }
        let read = |file: PathBuf| {
            std::fs::read(&file).with_context(|| {
                format!(
                    "reading {}, the system the UKI {} names, which its build wrote beside it",
                    file.display(),
                    path.display()
                )
            })
        };
        let (image, verity) = (
            read(path.with_extension("root.raw"))?,
            read(path.with_extension("root-verity.raw"))?,
        );
        let held = atomos_image::verity::named(cmdline, &verity).ok_or_else(|| {
            anyhow!(
                "{}: its command line does not say how its system is held, as a build of atomos \
                 writes it",
                path.display()
            )
        })?;
        Ok(Some(Self {
            image,
            verity,
            held,
        }))
    }

    /// As a disk's slot A carries it.
    pub(crate) fn in_its_slot(&self) -> atomos_image::disk::System<'_> {
        atomos_image::disk::System {
            image: &self.image,
            verity: &self.verity,
            held: self.held,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_image::uki::{Payload, Section, open};

    use super::{Slot, named, read};

    /// A stub of systemd's at its least, with room in its headers for the
    /// four sections a UKI's tests add.
    pub(crate) fn stub() -> Vec<u8> {
        let mut stub = vec![0u8; 1024];
        stub[0..2].copy_from_slice(b"MZ");
        stub[0x3C..0x40].copy_from_slice(&128u32.to_le_bytes());
        stub[128..132].copy_from_slice(b"PE\0\0");
        stub[148..150].copy_from_slice(&240u16.to_le_bytes());
        stub[152..154].copy_from_slice(&0x20Bu16.to_le_bytes());
        stub[184..188].copy_from_slice(&4096u32.to_le_bytes());
        stub[188..192].copy_from_slice(&512u32.to_le_bytes());
        stub[212..216].copy_from_slice(&1024u32.to_le_bytes());
        stub
    }

    /// A UKI of nothing but `last`, a section saying `said`.
    pub(crate) fn a_uki_of(last: Section, said: &str) -> Vec<u8> {
        let (mut uki, opened) = open(&stub(), &[] as &[Payload<'_>], last).expect("opened");
        uki.extend_from_slice(said.as_bytes());
        opened.close(uki).expect("closed")
    }

    #[test]
    fn a_uki_is_read_with_the_system_its_command_line_names_beside_it() {
        // Decision 0061: what `atomos install` writes onto every disk -- the
        // UKI, and in slot A the system its build wrote beside it.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("gw.efi");
        let missing = read(&path).err().expect("no UKI there");
        assert!(
            format!("{missing:#}").starts_with("reading the UKI out of"),
            "{missing:#}"
        );
        // One without a command line is no UKI a build of atomos writes.
        std::fs::write(&path, a_uki_of(Section::Claims, "")).expect("written");
        let unsaid = read(&path).err().expect("no command line");
        assert!(
            format!("{unsaid:#}").starts_with("reading the command line of"),
            "{unsaid:#}"
        );
        // A machine booted over the network carries its system (Q-404).
        let carrying = a_uki_of(Section::Cmdline, "quiet\0");
        std::fs::write(&path, &carrying).expect("written");
        let (uki, system) = read(&path).expect("read");
        assert_eq!(uki, carrying);
        assert!(system.is_none());
        // Every other has it beside it.
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
        let naming = a_uki_of(Section::Cmdline, &written.verity.cmdline());
        std::fs::write(&path, &naming).expect("written");
        std::fs::write(directory.path().join("gw.root.raw"), &image).expect("written");
        std::fs::write(
            directory.path().join("gw.root-verity.raw"),
            &written.partition,
        )
        .expect("written");
        let (uki, system) = read(&path).expect("read");
        assert_eq!(uki, naming);
        assert_eq!(system.expect("a system").in_its_slot().held, written.verity);
    }

    #[test]
    fn a_uki_s_system_is_read_from_beside_it_as_its_command_line_names_it() {
        // Decision 0061: the system its build wrote beside a UKI, held as its
        // command line says.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("gw.efi");
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
        let line = format!("quiet {}", written.verity.cmdline());
        assert!(Slot::beside(&path, "quiet").expect("none").is_none());
        let missing = Slot::beside(&path, &line).err().expect("nothing beside it");
        assert!(
            format!("{missing:#}").contains("gw.root.raw"),
            "{missing:#}"
        );
        std::fs::write(directory.path().join("gw.root.raw"), &image).expect("written");
        let missing = Slot::beside(&path, &line)
            .err()
            .expect("no verity beside it");
        assert!(
            format!("{missing:#}").contains("gw.root-verity.raw"),
            "{missing:#}"
        );
        std::fs::write(
            directory.path().join("gw.root-verity.raw"),
            &written.partition,
        )
        .expect("written");
        let slot = Slot::beside(&path, &line).expect("read").expect("a system");
        assert_eq!(slot.in_its_slot().held, written.verity);
        assert_eq!(slot.in_its_slot().image, image.as_slice());
        assert_eq!(slot.in_its_slot().verity, written.partition.as_slice());
        assert!(Slot::beside(&path, "roothash=00 systemd.verity_root_options=").is_err());
    }

    #[test]
    fn a_command_line_names_a_slot_by_its_root_hash_alone() {
        assert!(named("quiet roothash=00ff"));
        assert!(!named("quiet atomos.upper_size=50%"));
        // A word that only contains it is another word.
        assert!(!named("quiet atomos.roothash=00ff"));
    }
}
