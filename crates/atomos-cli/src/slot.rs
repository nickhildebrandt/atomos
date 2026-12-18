// SPDX-License-Identifier: Apache-2.0

//! The system a build wrote beside a UKI, for a disk's slot A: what `atomos
//! test` boots a UKI with and what `atomos install` writes onto every disk
//! (decision 0061).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};

/// The UKI at `path` -- the file itself, or what the disk around it holds
/// where the firmware looks -- and the system its build wrote beside it, for
/// a disk's slot A, as its command line names it ([`Slot::beside`]).
pub(crate) fn read(path: &Path) -> Result<(Vec<u8>, Slot)> {
    let uki = atomos_image::read::image(path)
        .with_context(|| format!("reading the UKI out of {}", path.display()))?
        .uki;
    let cmdline = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline)
        .with_context(|| format!("reading the command line of {}", path.display()))?;
    let system = Slot::beside(path, &String::from_utf8_lossy(cmdline))?;
    Ok((uki, system))
}

/// A system image and its verity partition, as a build wrote them beside its
/// UKI, what the UKI's command line holds the one to with the other, the
/// version its record names, the boot loader it wrote beside them, and the
/// manifest that proves the version, where it wrote one.
pub(crate) struct Slot {
    image: Vec<u8>,
    verity: Vec<u8>,
    held: atomos_image::verity::Verity,
    version: String,
    loader: Vec<u8>,
    proof: Option<Vec<u8>>,
}

impl Slot {
    /// The system beside the UKI at `path` its command line `cmdline` names,
    /// as `atomos build` writes it: `<name>.root.raw`,
    /// `<name>.root-verity.raw`, `<name>.loader.efi`, its version in
    /// `<name>.manifest.json`, and -- for a machine that takes updates --
    /// the manifest that proves the version, `<name>.update-manifest`
    /// (decision 0078).
    ///
    /// # Errors
    ///
    /// A line that names no slot -- every machine reads its system from one
    /// (decision 0063) -- or names it otherwise than a build writes it, a
    /// file beside it that is not there or says no version, and a manifest
    /// that is there and does not read.
    pub(crate) fn beside(path: &Path, cmdline: &str) -> Result<Self> {
        if !cmdline
            .split_ascii_whitespace()
            .any(|word| word.starts_with("roothash="))
        {
            anyhow::bail!(
                "{}: its command line names no slot, and every machine reads its system from \
                 one (decision 0063): it is no UKI a build of atomos writes",
                path.display()
            );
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
        let (image, verity, loader, record) = (
            read(path.with_extension("root.raw"))?,
            read(path.with_extension("root-verity.raw"))?,
            read(path.with_extension("loader.efi"))?,
            read(path.with_extension("manifest.json"))?,
        );
        let version = atomos_engine::manifest::version(&String::from_utf8_lossy(&record))
            .ok_or_else(|| {
                anyhow!(
                    "{}: the record beside it names no version, as a build of atomos writes one \
                     (Q-325)",
                    path.with_extension("manifest.json").display()
                )
            })?;
        let proven = path.with_extension(crate::placing::PROOF);
        let proof = match std::fs::read(&proven) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "reading {}, the manifest that proves the version of {}",
                        proven.display(),
                        path.display()
                    )
                });
            }
        };
        let held = atomos_image::verity::named(cmdline, &verity).ok_or_else(|| {
            anyhow!(
                "{}: its command line does not say how its system is held, as a build of atomos \
                 writes it",
                path.display()
            )
        })?;
        Ok(Self {
            image,
            verity,
            held,
            version,
            loader,
            proof,
        })
    }

    /// The boot loader its build wrote beside it, which starts its UKI.
    pub(crate) fn loader(&self) -> &[u8] {
        &self.loader
    }

    /// As a disk's slot A carries it, with the manifest that proves its
    /// version beside the UKI where its build wrote one (decision 0078). A
    /// machine holds that manifest to the root hash the command line of the
    /// UKI it started names, never to the UKI's bytes
    /// ([`atomos_update::proof::proven`]): it proves the version under a
    /// test's UKI, the daemon fitted into it, as under the one that ships,
    /// and a test's disk is anchored as an installed one is. An installation
    /// holds it to the UKI's bytes as well before it lays it
    /// ([`crate::install::proof_beside`]).
    pub(crate) fn in_its_slot(&self) -> atomos_image::disk::System<'_> {
        atomos_image::disk::System {
            image: &self.image,
            verity: &self.verity,
            held: self.held,
            version: &self.version,
            loader: &self.loader,
            proof: self.proof.as_deref(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_image::uki::{Payload, Section, open};

    use super::{Slot, read};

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
        // One that names no slot carries no system of its own: no machine
        // boots so (decision 0063).
        std::fs::write(&path, a_uki_of(Section::Cmdline, "quiet\0")).expect("written");
        let slotless = read(&path).err().expect("no slot");
        assert!(
            format!("{slotless:#}").contains("names no slot"),
            "{slotless:#}"
        );
        // Every UKI has it beside it.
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
        booted_beside(directory.path(), "gw", (&naming, &written.verity));
        let (uki, system) = read(&path).expect("read");
        assert_eq!(uki, naming);
        assert_eq!(system.in_its_slot().held, written.verity);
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
        assert!(Slot::beside(&path, "quiet").is_err());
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
        std::fs::write(directory.path().join("gw.loader.efi"), b"MZ").expect("written");
        let missing = Slot::beside(&path, &line)
            .err()
            .expect("no record beside it");
        assert!(
            format!("{missing:#}").contains("gw.manifest.json"),
            "{missing:#}"
        );
        for unversioned in [&b"{}"[..], b"not JSON", br#"{"version": "a b"}"#] {
            std::fs::write(directory.path().join("gw.manifest.json"), unversioned)
                .expect("written");
            let unnamed = Slot::beside(&path, &line).err().expect("no version");
            assert!(
                format!("{unnamed:#}").contains("names no version"),
                "{unnamed:#}"
            );
        }
        booted_beside(
            directory.path(),
            "gw",
            (&a_uki_of(Section::Cmdline, &line), &written.verity),
        );
        let slot = Slot::beside(&path, &line).expect("read");
        assert_eq!(slot.in_its_slot().version, "20261209T0130Z");
        assert_eq!(slot.in_its_slot().loader, b"MZ, systemd-boot");
        assert_eq!(slot.in_its_slot().held, written.verity);
        assert_eq!(slot.in_its_slot().image, image.as_slice());
        assert_eq!(slot.in_its_slot().verity, written.partition.as_slice());
        // A machine that takes no updates has no manifest beside it.
        assert_eq!(slot.in_its_slot().proof, None);
        assert!(Slot::beside(&path, "roothash=00 systemd.verity_root_options=").is_err());
        // One that takes them carries the one its build wrote into its
        // slot, a test's disk as much as an installed one.
        let proof = directory.path().join("gw.update-manifest");
        std::fs::write(&proof, b"atomos update manifest").expect("written");
        let slot = Slot::beside(&path, &line).expect("read");
        assert_eq!(
            slot.in_its_slot().proof,
            Some(&b"atomos update manifest"[..])
        );
        // One that is there and does not read is said, not passed over.
        std::fs::remove_file(&proof).expect("removed");
        std::fs::create_dir(&proof).expect("a directory in its place");
        let unread = Slot::beside(&path, &line).err().expect("unread");
        assert!(
            atomos_journal::said(unread.as_ref()).starts_with(&format!(
                "reading {}, the manifest that proves the version of {}",
                proof.display(),
                path.display()
            )),
            "{}",
            atomos_journal::said(unread.as_ref())
        );
    }

    /// The version a test's finished build is of, and the Debian release
    /// its root was laid from.
    pub(crate) const RECORDED: (&str, &str) = ("20261209T0130Z", "trixie");

    /// The record of a finished build of the machine `of` -- a machine
    /// alone in its project -- of `version` and `release`, its UKI `uki`
    /// holding its system to `verity`, naming `outputs`: begun as `atomos
    /// build` begins every record ([`atomos_engine::manifest::Manifest::of`]),
    /// so that a test's record says all a build's says of the image. Never
    /// written by hand: stage 3 at 0dd5b3f5 found one that said nothing of
    /// what its image needs.
    pub(crate) fn a_record(
        of: &str,
        (version, release): (&str, &str),
        uki: (&[u8], &atomos_image::verity::Verity),
        outputs: Vec<atomos_engine::manifest::Output>,
    ) -> atomos_engine::manifest::Manifest {
        let config = atomos_config::recommended::alone(&format!("{of}.atomos.yaml"), of, "")
            .expect("a machine alone");
        let moment = atomos_engine::moment::of_version(version).expect("a version");
        atomos_engine::manifest::Manifest {
            release: release.to_owned(),
            ..atomos_engine::manifest::Manifest::of(&config, (moment, version), uki, outputs)
        }
    }

    /// [`a_record`] of the machine `of` at [`RECORDED`], of a build whose
    /// UKI is [`an_image`](crate::testing::enrolling::tests::an_image) and
    /// whose system is its, naming no file: for a test that reads of the
    /// record what it says of the machine and nothing of the files.
    pub(crate) fn a_record_of(of: &str) -> atomos_engine::manifest::Manifest {
        use crate::testing::enrolling::tests::{a_system, an_image};
        let held = atomos_image::verity::write(&a_system().0, [1; 32], [2; 16]).expect("held");
        a_record(of, RECORDED, (&an_image(), &held.verity), Vec::new())
    }

    /// What a build writes beside the UKI `uki` named `name` in `directory`,
    /// whose command line holds its system to `verity`, besides the system:
    /// the boot loader, and the record naming the version.
    pub(crate) fn booted_beside(
        directory: &std::path::Path,
        name: &str,
        uki: (&[u8], &atomos_image::verity::Verity),
    ) {
        std::fs::write(
            directory.join(format!("{name}.loader.efi")),
            b"MZ, systemd-boot",
        )
        .expect("written");
        std::fs::write(
            directory.join(format!("{name}.manifest.json")),
            a_record(name, RECORDED, uki, Vec::new()).json(),
        )
        .expect("written");
    }

    #[test]
    fn a_command_line_names_a_slot_by_its_root_hash_alone() {
        let path = std::path::Path::new("gw.efi");
        for unnamed in ["quiet atomos.upper_size=50%", "quiet atomos.roothash=00ff"] {
            let said = format!("{:#}", Slot::beside(path, unnamed).err().expect("no slot"));
            assert!(said.contains("names no slot"), "{unnamed}: {said}");
        }
        // Named: looked for beside it, where nothing is.
        let said = format!(
            "{:#}",
            Slot::beside(path, "quiet roothash=00ff")
                .err()
                .expect("nothing beside it")
        );
        assert!(said.contains("gw.root.raw"), "{said}");
    }
}
