// SPDX-License-Identifier: Apache-2.0

//! The system a build wrote beside a UKI, for a disk's slot A: what `atomos
//! test` boots a UKI with and what `atomos install` writes onto every disk
//! (decision 0061).

use std::path::Path;

use anyhow::{Context as _, Error, anyhow};
use atomos_image::disk::OwnedSystem;
use atomos_image::verity::Written;
use atomos_installer::held::Held;

use crate::install::finished::Build;

/// The UKI at `path` -- the file itself, or what the disk around it holds
/// where the firmware looks -- and the system its build wrote beside it, for
/// a disk's slot A, as its command line names it ([`beside`]).
pub(crate) fn read(path: &Path) -> Result<(Vec<u8>, OwnedSystem), Error> {
    let (uki, cmdline) = uki_of(path)?;
    let system = beside(path, &cmdline)?;
    Ok((uki, system))
}

/// The UKI at `path`, as [`read`] finds it, and its command line.
fn uki_of(path: &Path) -> Result<(Vec<u8>, String), Error> {
    let uki = atomos_image::read::image(path)
        .with_context(|| format!("reading the UKI out of {}", path.display()))?
        .uki;
    let cmdline = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline)
        .with_context(|| format!("reading the command line of {}", path.display()))?;
    let cmdline = String::from_utf8_lossy(cmdline).into_owned();
    Ok((uki, cmdline))
}

/// A UKI's `.cmdline` as the kernel is given it: the section may end the
/// line with a line feed or the string's terminating nought, which are no
/// part of its last word.
pub(crate) fn as_given(cmdline: &str) -> &str {
    cmdline.trim_end_matches(['\0', '\n'])
}

/// The system beside the UKI at `path` its command line `cmdline` names,
/// as `atomos build` writes it: `<name>.root.raw`,
/// `<name>.root-verity.raw`, `<name>.loader.efi` and its version in
/// `<name>.manifest.json` -- the image and its verity partition, what the
/// UKI's command line holds the one to with the other, the version its
/// record names and the boot loader its build wrote beside them.
///
/// # Errors
///
/// A line that names no slot -- every machine reads its system from one
/// (decision 0063) -- or names it otherwise than a build writes it, or a
/// file beside it that is not there or says no version.
pub(crate) fn beside(path: &Path, cmdline: &str) -> Result<OwnedSystem, Error> {
    if atomos_image_names::parameter(cmdline, atomos_image_names::ROOT_HASH).is_none() {
        return Err(no_slot(path));
    }
    let (image, partition) = (
        read_beside(path, &path.with_extension("root.raw"))?,
        read_beside(path, &path.with_extension("root-verity.raw"))?,
    );
    let (loader, version) = beside_the_system(path)?;
    let held = atomos_image::verity::named(cmdline, &partition).ok_or_else(|| {
        anyhow!(
            "{}: its command line does not say how its system is held, as a build of atomos \
             writes it",
            path.display()
        )
    })?;
    Ok(OwnedSystem {
        image,
        verity: Written {
            verity: held,
            partition,
        },
        version,
        loader,
    })
}

/// The file `file` beside the UKI at `path`, read.
fn read_beside(path: &Path, file: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(file).with_context(|| {
        format!(
            "reading {}, the system the UKI {} names, which its build wrote beside it",
            file.display(),
            path.display()
        )
    })
}

/// Why the UKI at `path` is refused where its command line names no slot.
fn no_slot(path: &Path) -> anyhow::Error {
    anyhow!(
        "{}: its command line names no slot, and every machine reads its system from one \
         (decision 0063): it is no UKI a build of atomos writes",
        path.display()
    )
}

/// What a build wrote beside the UKI at `path` but the system: the boot
/// loader and the version its record names.
fn beside_the_system(path: &Path) -> Result<(Vec<u8>, String), Error> {
    let (loader, record) = (
        read_beside(path, &path.with_extension("loader.efi"))?,
        read_beside(path, &path.with_extension("manifest.json"))?,
    );
    let version = version_of(path, &String::from_utf8_lossy(&record))?;
    Ok((loader, version))
}

/// The version the record `record`, beside the UKI at `path`, names, as
/// the name of a slot carries it ([`atomos_engine::recorded::Head::version`]).
///
/// # Errors
///
/// A record that is no record of a build, or names no version.
fn version_of(path: &Path, record: &str) -> Result<String, Error> {
    let at = path.with_extension("manifest.json");
    let head = atomos_engine::recorded::Head::read(record).with_context(|| {
        format!(
            "{}: the record beside it is none this atomos reads -- build the machine again with \
             this atomos",
            at.display()
        )
    })?;
    let version = head.version().with_context(|| {
        format!(
            "{}: the record beside it names no version, as a build of atomos writes one (Q-325)",
            at.display()
        )
    })?;
    Ok(version.to_owned())
}

/// A finished build's machine as an installer medium carries it: its UKI,
/// version and boot loader as they were verified, its system and
/// verity partition held open ([`Held`]) -- written later through what was
/// opened, one machine at a time, so that a medium of many machines is
/// never in memory whole.
#[derive(Debug)]
pub(crate) struct Described {
    /// The UKI.
    pub(crate) uki: Vec<u8>,
    /// The version its record names.
    pub(crate) version: String,
    /// The boot loader its build wrote beside it.
    pub(crate) loader: Vec<u8>,
    /// The system image, opened.
    pub(crate) image: Held,
    /// Its verity partition, opened.
    pub(crate) verity: Held,
}

impl Described {
    /// Its system for slot A of the disk of the build at `path`, read
    /// through what was opened when it was verified and held to it as it is
    /// read -- in memory, as a disk image's formats write it from there --
    /// with the root hash its UKI's command line names.
    ///
    /// # Errors
    ///
    /// A file that changed since it was verified, or a command line that
    /// does not say how its system is held.
    pub(crate) fn slot(&self, path: &Path) -> Result<OwnedSystem, Error> {
        let (image, partition) = (self.image.read()?, self.verity.read()?);
        let cmdline = atomos_image::uki::carried(&self.uki, atomos_image::uki::Section::Cmdline)
            .with_context(|| format!("reading the command line of {}", path.display()))?;
        let line = String::from_utf8_lossy(cmdline);
        let held = atomos_image::verity::named(as_given(&line), &partition).ok_or_else(|| {
            anyhow!(
                "{}: its command line does not say how its system is held, as a build of \
                     atomos writes it",
                path.display()
            )
        })?;
        Ok(OwnedSystem {
            image,
            verity: Written {
                verity: held,
                partition,
            },
            version: self.version.clone(),
            loader: self.loader.clone(),
        })
    }
}

/// The finished build at `path`, `built` -- held to its record and the db
/// certificate ([`Build`]) -- described ([`Described`]) from what was
/// verified alone: nothing of it read by its name again.
///
/// # Errors
///
/// A UKI whose command line names no slot, or a record that names no
/// version.
pub(crate) fn described(path: &Path, built: Build) -> Result<Described, Error> {
    let cmdline = atomos_image::uki::carried(&built.uki, atomos_image::uki::Section::Cmdline)
        .with_context(|| format!("reading the command line of {}", path.display()))?;
    if atomos_image_names::parameter(
        &String::from_utf8_lossy(cmdline),
        atomos_image_names::ROOT_HASH,
    )
    .is_none()
    {
        return Err(no_slot(path));
    }
    let version = version_of(path, &built.record)?;
    Ok(Described {
        uki: built.uki,
        version,
        loader: built.loader,
        image: built.image,
        verity: built.verity,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_image::uki::Section;

    use super::{as_given, beside, described, read};

    /// Technique: equivalence partitioning -- a line as it is, ended by a
    /// line feed, by the string's nought and by both. Oracle: the kernel's
    /// command line, a C string whose words a line feed does not end.
    #[test]
    fn a_line_s_end_of_line_or_string_is_no_part_of_its_last_word() {
        for written in [
            "quiet roothash=ab",
            "quiet roothash=ab\n",
            "quiet roothash=ab\0",
            "quiet roothash=ab\n\0",
        ] {
            assert_eq!(as_given(written), "quiet roothash=ab", "{written:?}");
        }
        assert_eq!(as_given("\0"), "");
    }

    /// A UKI of the one test maker's ([`atomos_testkit::uki::sectioned`]):
    /// an `.osrel` saying atomos and a version, as every image's does and
    /// systemd-boot makes an entry of, and `last`, a section saying `said`.
    pub(crate) fn a_uki_of(last: Section, said: &str) -> Vec<u8> {
        atomos_testkit::uki::sectioned(
            &atomos_testkit::uki::release_of("20261222t0304z"),
            &[],
            (last, said.as_bytes()),
        )
    }

    #[test]
    fn a_uki_is_read_with_the_system_its_command_line_names_beside_it() {
        // Decision 0061: what `atomos install` writes onto every disk -- the
        // UKI, and in slot A the system its build wrote beside it.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("gw.efi");
        let missing = read(&path).expect_err("no UKI there");
        assert!(
            atomos_error::said(missing.as_ref()).starts_with("reading the UKI out of"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        // One without a command line is no UKI a build of atomos writes.
        std::fs::write(&path, a_uki_of(Section::Claims, "")).expect("written");
        let unsaid = read(&path).expect_err("no command line");
        assert!(
            atomos_error::said(unsaid.as_ref()).starts_with("reading the command line of"),
            "{}",
            atomos_error::said(unsaid.as_ref())
        );
        // One that names no slot carries no system of its own: no machine
        // boots so (decision 0063).
        std::fs::write(&path, a_uki_of(Section::Cmdline, "quiet\0")).expect("written");
        let slotless = read(&path).expect_err("no slot");
        assert!(
            atomos_error::said(slotless.as_ref()).contains("names no slot"),
            "{}",
            atomos_error::said(slotless.as_ref())
        );
        // Every UKI has it beside it.
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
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
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let line = format!("quiet {}", written.verity.cmdline());
        assert!(beside(&path, "quiet").is_err());
        let missing = beside(&path, &line).expect_err("nothing beside it");
        assert!(
            atomos_error::said(missing.as_ref()).contains("gw.root.raw"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        std::fs::write(directory.path().join("gw.root.raw"), &image).expect("written");
        let missing = beside(&path, &line).expect_err("no verity beside it");
        assert!(
            atomos_error::said(missing.as_ref()).contains("gw.root-verity.raw"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        std::fs::write(
            directory.path().join("gw.root-verity.raw"),
            &written.partition,
        )
        .expect("written");
        std::fs::write(directory.path().join("gw.loader.efi"), b"MZ").expect("written");
        let missing = beside(&path, &line).expect_err("no record beside it");
        assert!(
            atomos_error::said(missing.as_ref()).contains("gw.manifest.json"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        // No record, and a record whose version no slot's name carries.
        let spaced = atomos_engine::manifest::Manifest {
            version: "a b".to_owned(),
            ..a_record_of("gw")
        }
        .json();
        for (unversioned, why) in [
            (&b"{}"[..], "is none this atomos reads"),
            (b"not JSON", "is none this atomos reads"),
            (spaced.as_bytes(), "names no version"),
        ] {
            std::fs::write(directory.path().join("gw.manifest.json"), unversioned)
                .expect("written");
            let unnamed = beside(&path, &line).expect_err("no version");
            assert!(
                atomos_error::said(unnamed.as_ref()).contains(why),
                "{}",
                atomos_error::said(unnamed.as_ref())
            );
        }
        booted_beside(
            directory.path(),
            "gw",
            (&a_uki_of(Section::Cmdline, &line), &written.verity),
        );
        let slot = beside(&path, &line).expect("read");
        assert_eq!(slot.in_its_slot().version, "20261209t0130z");
        assert_eq!(slot.in_its_slot().loader, b"MZ, systemd-boot");
        assert_eq!(slot.in_its_slot().held, written.verity);
        assert_eq!(slot.in_its_slot().image, image.as_slice());
        assert_eq!(slot.in_its_slot().verity, written.partition.as_slice());
        assert!(beside(&path, "roothash=00 systemd.verity_root_options=").is_err());
    }

    /// The version a test's finished build is of, and the version of
    /// `base-files` its root carries, which atomos's release is read from.
    pub(crate) const RECORDED: (&str, &str) = ("20261209t0130z", "13.8");

    /// The record of a finished build of the machine `of` -- a machine
    /// alone in its project -- of `version`, its root carrying
    /// `base-files` at `release` ([`base_files`]), its UKI `uki`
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
            release: atomos_config::debian::RELEASE.to_owned(),
            packages: vec![base_files(release)],
            ..atomos_engine::manifest::Manifest::of(&config, (moment, version), uki, outputs)
        }
    }

    /// `base-files` at `version`, as a build's record names it: the
    /// package atomos's release is read from while images are laid from
    /// Debian ([`atomos_modules::updates::RELEASE_CARRIER`]).
    pub(crate) fn base_files(version: &str) -> atomos_engine::manifest::Package {
        atomos_engine::manifest::Package {
            name: "base-files".to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// [`a_record`] of the machine `of` at [`RECORDED`], of a build whose
    /// UKI is [`an_image`](crate::testing::enrolling::tests::an_image) and
    /// whose system is its, naming no file: for a test that reads of the
    /// record what it says of the machine and nothing of the files.
    pub(crate) fn a_record_of(of: &str) -> atomos_engine::manifest::Manifest {
        use crate::testing::enrolling::tests::{a_system, an_image};
        let held = atomos_image::verity::write(&a_system().0, [1; 32]).expect("held");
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
    fn a_build_is_described_from_what_was_verified_and_nothing_is_read_by_its_name_again() {
        use atomos_installer::held::Held;

        use crate::install::finished::Build;
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("gw.efi");
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let line = format!("quiet {}", written.verity.cmdline());
        let uki = a_uki_of(Section::Cmdline, &line);
        let root = directory.path().join("gw.root.raw");
        let verity = directory.path().join("gw.root-verity.raw");
        std::fs::write(&root, &image).expect("written");
        std::fs::write(&verity, &written.partition).expect("written");
        booted_beside(directory.path(), "gw", (&uki, &written.verity));
        let record =
            std::fs::read_to_string(path.with_extension("manifest.json")).expect("its record");
        let built = |uki: Vec<u8>, record: &str| Build {
            uki,
            loader: b"MZ, systemd-boot".to_vec(),
            record: record.to_owned(),
            finished: atomos_engine::manifest::Finished::read(record).expect("a record"),
            image: Held::opened(&root).expect("opened"),
            verity: Held::opened(&verity).expect("opened"),
        };
        let refused = |built: Build| {
            atomos_error::said(described(&path, built).expect_err("refused").as_ref())
        };
        // A UKI whose line names no slot; no UKI at all; a text that is no
        // record; a record that names no version.
        let said = refused(built(a_uki_of(Section::Cmdline, "quiet"), &record));
        assert!(said.contains("names no slot"), "{said}");
        let said = refused(built(b"not a UKI".to_vec(), &record));
        assert!(said.contains("reading the command line of"), "{said}");
        let said = refused(Build {
            record: "{}".to_owned(),
            ..built(uki.clone(), &record)
        });
        assert!(
            said.contains("the record beside it is none this atomos reads"),
            "{said}"
        );
        let unversioned = atomos_engine::manifest::Manifest {
            version: "a b".to_owned(),
            ..a_record_of("gw")
        }
        .json();
        let said = refused(built(uki.clone(), &unversioned));
        assert!(said.contains("names no version"), "{said}");
        // Its slot, read through what was opened (decision 0141); refused
        // where the UKI holds no command line, or one that does not say how
        // its system is held.
        let mut slotted = described(&path, built(uki.clone(), &record)).expect("described");
        let slot = slotted.slot(&path).expect("its slot");
        assert_eq!(slot.in_its_slot().image, image.as_slice());
        slotted.uki = b"not a UKI".to_vec();
        let said = atomos_error::said(slotted.slot(&path).expect_err("refused").as_ref());
        assert!(said.contains("reading the command line of"), "{said}");
        slotted.uki = a_uki_of(Section::Cmdline, "quiet");
        let said = atomos_error::said(slotted.slot(&path).expect_err("refused").as_ref());
        assert!(
            said.contains("does not say how its system is held"),
            "{said}"
        );
        // What was verified, though other files are at its names now: none
        // of them is read.
        std::fs::write(&path, b"another UKI").expect("written");
        std::fs::write(path.with_extension("loader.efi"), b"another").expect("written");
        std::fs::write(path.with_extension("manifest.json"), b"{}").expect("written");
        let described_ = described(&path, built(uki.clone(), &record)).expect("described");
        assert_eq!(described_.uki, uki);
        assert_eq!(described_.version, "20261209t0130z");
        assert_eq!(described_.loader, b"MZ, systemd-boot");
        assert_eq!(
            (described_.image.path, described_.image.bytes),
            (root.clone(), image.len() as u64)
        );
        assert_eq!(
            (described_.verity.path, described_.verity.bytes),
            (verity.clone(), written.partition.len() as u64)
        );
    }

    #[test]
    fn a_command_line_names_a_slot_by_its_root_hash_alone() {
        let path = std::path::Path::new("gw.efi");
        for unnamed in ["quiet atomos.upper_size=50%", "quiet atomos.roothash=00ff"] {
            let said = atomos_error::said(beside(path, unnamed).expect_err("no slot").as_ref());
            assert!(said.contains("names no slot"), "{unnamed}: {said}");
        }
        // Named, once or twice, as PID 1 reads it (`atomos_image_names::parameter`):
        // looked for beside it, where nothing is.
        for named in [
            "quiet roothash=00ff",
            "roothash=00 quiet atomos.roothash= roothash=00ff",
        ] {
            let said =
                atomos_error::said(beside(path, named).expect_err("nothing beside it").as_ref());
            assert!(said.contains("gw.root.raw"), "{named}: {said}");
        }
    }
}
