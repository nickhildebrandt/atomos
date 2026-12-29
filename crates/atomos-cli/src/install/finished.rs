// SPDX-License-Identifier: Apache-2.0

//! `atomos install --image <uki>`: a finished build installed, rather than
//! one built by the installation.
//!
//! Building and writing are two privileges. Writing a disk takes root;
//! building takes the project's keys, which are their owner's, and a build
//! sandbox, whose subordinate ids Debian gives no root. So root never
//! builds: run as root, an installation takes the build its owner made
//! beforehand with `atomos build --settings`, and refuses before anything
//! else without one, naming both steps. An ordinary user may still build and
//! install in one run where the disk is theirs to write -- a file standing
//! for one -- and is refused at the device as before.
//!
//! What it is handed is held, before anything is written, to the record the
//! build wrote beside it: the record is of this machine, the file is one the
//! record names by its SHA-256, and so are the system, its verity partition
//! and the boot loader beside it -- and the UKI and the boot loader are ones
//! the project's db key signed, where its keys hold the db certificate.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_installer::held::Held;
use atomos_output::Output;

use crate::reading;

/// Refused, before anything else, where root is asked to install without a
/// finished build: `given`, the `--image`, and `root`, whether this runs as
/// root.
///
/// # Errors
///
/// Root without a finished build, naming the two steps.
pub(super) fn not_built_by_root(given: Option<&Path>, root: bool) -> Result<(), Error> {
    if root && given.is_none() {
        anyhow::bail!(
            "atomos install builds nothing when it runs as root: building and writing are two \
             privileges, and the project's keys are yours. Build the machine as yourself first, \
             `atomos build <machine> --settings <file>`, then install what it wrote as root, \
             `atomos install <machine> --settings <file> --image <machine>.efi` with --disk or \
             --beside as before"
        );
    }
    Ok(())
}

/// The machines `config` names, read for the finished build at `uki`, which
/// `install --image` lays and `publish --image` pushes: with the values its
/// build had, as the record beside it names them -- a build from a record
/// (Q-328) runs no variable's command, and nothing here is built (R139-7,
/// the coordinator's ruling 1 of 2026-12-31 on the review's decision 2).
/// The build itself is held to that record before anything is written
/// ([`verified`]). What `config` names that is no machine of a project is
/// refused first, by `alone`, in the words of the command asked.
///
/// # Errors
///
/// What `config` names is no machine of a project, as `alone` says it; no
/// record beside the image, or one that is none; and as
/// [`reading::located_from`], a variable the record does not hold as it is
/// declared now among them.
pub(crate) fn places_of_the_image(
    config: Option<&Path>,
    uki: &Path,
    alone: impl FnOnce(&Path) -> Error,
) -> Result<Vec<reading::Place>, Error> {
    if let Some(file) = reading::alone_given(config)? {
        return Err(alone(&file));
    }
    let record_at = uki.with_extension("manifest.json");
    let record = std::fs::read_to_string(&record_at).with_context(|| {
        format!(
            "reading {}, the record its build wrote beside {}: an image built already is read \
             with the values its build had",
            record_at.display(),
            uki.display()
        )
    })?;
    let valued = atomos_engine::recorded::Valued::read(&record)
        .with_context(|| format!("reading the record {}", record_at.display()))?;
    Ok(reading::located_from(config, valued.variables, reading::NOT_RUNNING)?.places)
}

/// The finished build at `uki` held to its record and, where the project
/// of `place` holds its db certificate, to it: the UKI to install from.
///
/// # Errors
///
/// As [`Build::of`].
pub(crate) fn verified(
    place: &reading::Place,
    uki: &Path,
    output: &Output,
) -> Result<PathBuf, Error> {
    Build::of(place, uki, output).map(|_| uki.to_path_buf())
}

/// Where the project's db certificate is: in the project's keys directory
/// of `place`, above its machines' own, its one place (Q-405) -- what a
/// build signs the UKI and the boot loader with the key of, and what
/// firmware under Secure Boot must hold.
pub(crate) fn db_certificate(place: &reading::Place) -> PathBuf {
    place
        .shared_keys()
        .join(crate::material::SECURE_BOOT_CERTIFICATE)
}

/// A finished build held to its record and the db certificate, every file
/// of it opened once ([`Held`]): what is installed from it is what was
/// verified, whatever is put at its names meanwhile.
#[derive(Debug)]
pub(crate) struct Build {
    /// The UKI, as it was held to its record and the db certificate.
    pub(crate) uki: Vec<u8>,
    /// The boot loader beside it, as it was held to its record and the db
    /// certificate.
    pub(crate) loader: Vec<u8>,
    /// The record beside it, as it was read.
    pub(crate) record: String,
    /// The record, as the build was held to it: whose build it is, the
    /// files it names and the findings it keeps.
    pub(crate) finished: atomos_engine::manifest::Finished,
    /// The system image, opened.
    pub(crate) image: Held,
    /// Its verity partition, opened.
    pub(crate) verity: Held,
}

impl Build {
    /// The finished build at `uki` -- of the machine at `place`, its db
    /// certificate its project's -- opened and held to its record and the
    /// certificate.
    ///
    /// # Errors
    ///
    /// No record beside it, one of another machine, a file it does not name
    /// by that SHA-256, or a UKI the db key did not sign.
    pub(crate) fn of(place: &reading::Place, uki: &Path, output: &Output) -> Result<Self, Error> {
        let machine = match place {
            reading::Place::Machine { name, .. } => name.clone(),
            reading::Place::File(file) => file
                .file_stem()
                .map_or_default(|stem| stem.to_string_lossy().into_owned()),
        };
        let record_at = uki.with_extension("manifest.json");
        let record = std::fs::read_to_string(&record_at).with_context(|| {
            format!(
                "reading {}, the record its build wrote beside {}: a finished build is \
                 installed only as its record names it",
                record_at.display(),
                uki.display()
            )
        })?;
        let certificate = db_certificate(place);
        let route = output.route(format!("Verify the build at {}", uki.display()));
        let held = route.add(format!("Hold it to {}", record_at.display()));
        let signed = route.add(format!("Hold its UKI to {}", certificate.display()));
        route.plan();
        let (finished, [file, loader, image, verity]) =
            route.run(held, || held_to(&record, (uki, &record_at), &machine))?;
        let signed = route.run(signed, || signed_by((&file, &loader), &certificate, output))?;
        Ok(Self {
            uki: signed.uki,
            loader: signed.loader,
            record,
            finished,
            image,
            verity,
        })
    }
}

/// The build at `uki` held to `record`, read from `record_at`: of the
/// machine `machine`, and every file installed from it -- the file named,
/// its boot loader, its system and its verity partition, each opened once
/// ([`Held`]) -- the one the record names; with the record as it was read.
fn held_to(
    record: &str,
    (uki, record_at): (&Path, &Path),
    machine: &str,
) -> Result<(atomos_engine::manifest::Finished, [Held; 4]), Error> {
    let record = atomos_engine::manifest::Finished::read(record)
        .with_context(|| format!("{}", record_at.display()))?;
    if record.configuration != machine {
        anyhow::bail!(
            "{} is the record of a build of {}, and this installs {machine}: build {machine} \
             with `atomos build --settings` and name what it wrote",
            record_at.display(),
            record.configuration
        );
    }
    // The file named is the record's `uki`; the system, its verity
    // partition and the boot loader are its `root`, `root-verity` and
    // `loader`.
    let held = |file: PathBuf, names: Vec<&str>| -> Result<Held, Error> {
        let opened = Held::opened(&file)?;
        if !names.contains(&opened.sha256.as_str()) {
            anyhow::bail!(
                "{} is not the file {} names: its SHA-256 is {}, and nothing has been written \
                 -- build it again, or name the build the record is of",
                file.display(),
                record_at.display(),
                opened.sha256
            );
        }
        Ok(opened)
    };
    let files = [
        held(uki.to_path_buf(), record.sha256s(|format| format == "uki"))?,
        held(
            uki.with_extension("loader.efi"),
            record.sha256s(|format| format == "loader"),
        )?,
        held(
            uki.with_extension("root.raw"),
            record.sha256s(|format| format == "root"),
        )?,
        held(
            uki.with_extension("root-verity.raw"),
            record.sha256s(|format| format == "root-verity"),
        )?,
    ];
    Ok((record, files))
}

/// What [`signed_by`] held to the db certificate, as it held it.
#[derive(Debug)]
struct Signed {
    /// The UKI.
    uki: Vec<u8>,
    /// The boot loader.
    loader: Vec<u8>,
}

/// The UKI `file` is and the boot loader `loader`, which the firmware
/// starts, read through what was opened -- each held again to what the
/// record names as it is read -- and each held to the key of the db
/// certificate at `certificate`, where there is one; said where there is
/// none, and not checked. What is answered is what was held: the two, read
/// once.
fn signed_by(
    (file, loader): (&Held, &Held),
    certificate: &Path,
    output: &Output,
) -> Result<Signed, Error> {
    let (uki, loader_bytes) = (file.read()?, loader.read()?);
    let Ok(text) = std::fs::read_to_string(certificate) else {
        output.note(&format!(
            "{} is not there: the signatures of the UKI and the boot loader are not checked -- \
             a project's db certificate is in its keys directory, where `atomos init` or \
             `atomos key create secure-boot-db` made it; name the project that built the \
             machine to have them checked",
            certificate.display()
        ));
        return Ok(Signed {
            uki,
            loader: loader_bytes,
        });
    };
    let vouching = atomos_image::signed_data::Vouching::read_pem(&text)
        .with_context(|| format!("{}", certificate.display()))?;
    for (path, bytes) in [(&file.path, &uki), (&loader.path, &loader_bytes)] {
        vouching.vouched(bytes).with_context(|| {
            format!(
                "{} is not one the db key of {} signed, and nothing has been written",
                path.display(),
                certificate.display()
            )
        })?;
    }
    Ok(Signed {
        uki,
        loader: loader_bytes,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    use atomos_output::Output;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{not_built_by_root, verified};
    use crate::reading;
    use crate::testing::enrolling::tests::{a_db_key, a_system, an_image};

    #[test]
    fn root_without_a_finished_build_is_refused_naming_both_steps() {
        let refused = not_built_by_root(None, true).expect_err("root builds nothing");
        let said = refused.to_string();
        assert!(
            said.starts_with("atomos install builds nothing when it runs as root")
                && said.contains("`atomos build <machine> --settings <file>`")
                && said.contains("--image <machine>.efi"),
            "{said}"
        );
        not_built_by_root(Some(Path::new("gw.efi")), true).expect("root, with a build");
        not_built_by_root(None, false).expect("a user, who may build");
    }

    /// Verifies: REQ-CONFIG-724. Technique: error guessing -- a machine of
    /// a project given with an image no record lies beside, then one that
    /// is no record, and a file that is no machine of a project. Oracle:
    /// the interdiff review of 2026-12-31, findings 3 and 4 -- the missing
    /// record is said in one sentence, spaced as written, and one that is
    /// none naming it; what names no machine of a project is refused by the
    /// command's own words, before any record is looked for.
    #[test]
    fn an_image_s_project_is_read_only_from_its_record_and_of_a_machine_of_a_project() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        laptop(at);
        let uki = at.join("laptop.efi");
        let alone = |file: &Path| anyhow::anyhow!("{} is no machine", file.display());
        let machine = at.join("laptop.atomos.yaml");
        let refused =
            super::places_of_the_image(Some(&machine), &uki, alone).expect_err("no record");
        assert_eq!(
            refused.to_string(),
            format!(
                "reading {}, the record its build wrote beside {}: an image built already is \
                 read with the values its build had",
                at.join("laptop.manifest.json").display(),
                uki.display()
            )
        );
        let record = at.join("laptop.manifest.json");
        std::fs::write(&record, "nonsense").expect("no record");
        let refused = super::places_of_the_image(Some(&machine), &uki, alone).expect_err("none");
        assert_eq!(
            refused.to_string(),
            format!("reading the record {}", record.display())
        );
        let image = at.join("laptop.img");
        std::fs::write(&image, [0u8, 0xff, 0x51, 0x46, 0x49, 0xfb]).expect("an image");
        let refused =
            super::places_of_the_image(Some(&image), &uki, alone).expect_err("no machine");
        assert_eq!(
            refused.to_string(),
            format!("{} is no machine", image.display())
        );
    }

    /// The machine `laptop` of a project in `at`, the project's keys in
    /// `atomos.project.keys/`.
    pub(crate) fn laptop(at: &Path) -> reading::Place {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nmachines:\n  \
             - name: laptop\n    instances: one\n",
        )
        .expect("a project");
        std::fs::write(
            at.join("laptop.atomos.yaml"),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
        let [place] = reading::places(Some(&at.join("laptop.atomos.yaml")))
            .expect("a machine")
            .try_into()
            .expect("one");
        place
    }

    /// A finished build of the machine `of` in `at`, its files named for
    /// `name`: the UKI `uki`, the system, its verity partition and the boot
    /// loader of `beside` beside it, and the record of `recorded`'s version
    /// and release naming all four ([`crate::slot::tests::a_record`]), the
    /// system held as the UKI's command line says.
    pub(crate) fn a_build(
        at: &Path,
        (name, of): (&str, &str),
        (uki, beside): (&[u8], [&[u8]; 3]),
        recorded: (&str, &str),
    ) -> PathBuf {
        a_build_saying(at, (name, of), (uki, beside), recorded, Vec::new())
    }

    /// [`a_build`], its record keeping the findings `said`, as its build
    /// said them.
    pub(crate) fn a_build_saying(
        at: &Path,
        (name, of): (&str, &str),
        (uki, beside): (&[u8], [&[u8]; 3]),
        recorded: (&str, &str),
        said: Vec<atomos_engine::manifest::Warning>,
    ) -> PathBuf {
        let path = at.join(format!("{name}.efi"));
        std::fs::write(&path, uki).expect("written");
        let output = |format, bytes: &[u8]| atomos_engine::manifest::Output {
            format,
            bytes: bytes.len() as u64,
            sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)),
        };
        let mut outputs = vec![output("uki", uki)];
        for ((format, ending), bytes) in [
            ("root", "root.raw"),
            ("root-verity", "root-verity.raw"),
            ("loader", "loader.efi"),
        ]
        .into_iter()
        .zip(beside)
        {
            std::fs::write(path.with_extension(ending), bytes).expect("written");
            outputs.push(output(format, bytes));
        }
        let cmdline = atomos_image::uki::carried(uki, atomos_image::uki::Section::Cmdline)
            .expect("a UKI with a command line");
        let verity = atomos_image::verity::named(&String::from_utf8_lossy(cmdline), beside[1])
            .expect("a command line that holds the system");
        let record = atomos_engine::manifest::Manifest {
            warnings: said,
            ..crate::slot::tests::a_record(of, recorded, (uki, &verity), outputs)
        };
        std::fs::write(path.with_extension("manifest.json"), record.json()).expect("written");
        path
    }

    /// [`a_build`] of `laptop`: [`a_system`] beside it, its boot loader
    /// `uki` too.
    pub(crate) fn a_laptop_build(at: &Path, of: &str, uki: &[u8]) -> PathBuf {
        let (system, verity) = a_system();
        a_build(
            at,
            ("laptop", of),
            (uki, [&system, &verity, uki]),
            crate::slot::tests::RECORDED,
        )
    }

    #[test]
    fn the_uki_is_read_out_of_what_was_opened_and_held_again_as_it_is_read() {
        // What `signed_by` holds to the db key is what was held to the
        // record: read through the descriptor opened then, never by its name
        // again, and hashed once more as it is read.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let uki = an_image();
        let file = at.join("laptop.efi");
        std::fs::write(&file, &uki).expect("written");
        let loader = at.join("laptop.loader.efi");
        std::fs::write(&loader, b"MZ, systemd-boot").expect("written");
        let held = (
            atomos_installer::held::Held::opened(&file).expect("opened"),
            super::Held::opened(&loader).expect("opened"),
        );
        // Another UKI put at its name after it was held: what was opened is
        // what is read.
        let other = at.join("other.efi");
        std::fs::write(&other, b"MZ, another UKI").expect("written");
        // Over it: the UKI held keeps no name.
        moved(Name::path(&other), Name::path(&file), Existing::Replaced).expect("put in its place");
        let signed = super::signed_by(
            (&held.0, &held.1),
            &at.join("keys/secure-boot-db.crt"),
            &Output::kept(false).0,
        )
        .expect("no certificate to hold it to");
        assert_eq!(signed.uki, uki);
        assert_eq!(signed.loader, b"MZ, systemd-boot");
        // What was opened written to after it was held: refused.
        let held = atomos_installer::held::Held::opened(&file).expect("opened");
        std::fs::write(&file, b"MZ, changed here").expect("written over");
        let said = format!(
            "{:#}",
            super::signed_by(
                (&held, &super::Held::opened(&loader).expect("opened")),
                &at.join("keys/secure-boot-db.crt"),
                &Output::kept(false).0,
            )
            .expect_err("changed")
        );
        assert!(
            said.contains("laptop.efi changed after it was held to its record"),
            "{said}"
        );
    }

    #[test]
    fn a_uki_that_is_not_the_one_its_record_names_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let uki = a_laptop_build(at, "laptop", &an_image());
        std::fs::write(&uki, b"MZ, another UKI").expect("written over");
        let said = format!(
            "{:#}",
            verified(&laptop(at), &uki, &Output::kept(false).0).expect_err("another")
        );
        assert!(said.contains("laptop.efi is not the file"), "{said}");
    }

    #[test]
    fn what_is_no_uki_is_never_held_to_the_db_key() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (output, _kept) = Output::kept(false);
        let keys = at.join("keys");
        std::fs::create_dir_all(&keys).expect("made");
        a_db_key(&keys);
        let uki = a_laptop_build(at, "laptop", &an_image());
        // What is no UKI, with the certificate there: said, never vouched for.
        let none = at.join("none.efi");
        std::fs::write(&none, b"no UKI").expect("written");
        let said = format!(
            "{:#}",
            super::signed_by(
                (
                    &super::Held::opened(&none).expect("opened"),
                    &super::Held::opened(&uki.with_extension("loader.efi")).expect("opened")
                ),
                &keys.join("secure-boot-db.crt"),
                &output
            )
            .expect_err("no UKI")
        );
        assert!(
            said.contains(&format!("{} is not one the db key of", none.display()))
                && said.contains("not an image a signature can cover"),
            "{said}"
        );
    }

    #[test]
    fn a_finished_build_is_installed_only_as_its_record_and_the_db_key_say() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let place = laptop(at);
        let (output, kept) = Output::kept(false);
        // The project's keys, above the machine's own: the db
        // certificate's one place (Q-405).
        let keys = at.join("atomos.project.keys");
        assert_eq!(
            super::db_certificate(&place),
            keys.join("secure-boot-db.crt")
        );
        std::fs::create_dir_all(&keys).expect("made");
        // Without a db certificate: held to its record, and its signature
        // said not to be checked.
        let uki = a_laptop_build(at, "laptop", &an_image());
        assert_eq!(verified(&place, &uki, &output).expect("as recorded"), uki);
        assert!(
            kept.status().contains(&format!(
                "note: {} is not there: the signatures of the UKI and the boot loader are not \
                 checked -- a project's db certificate is in its keys directory, where `atomos \
                 init` or `atomos key create secure-boot-db` made it; name the project that built \
                 the machine to have them checked\n",
                keys.join("secure-boot-db.crt").display()
            )),
            "{}",
            kept.status()
        );
        // A machine named by its file alone: its keys beside it, which hold
        // none.
        let file = reading::Place::File(at.join("laptop.yaml"));
        verified(&file, &uki, &output).expect("a machine of its own");
        let said = kept.status();
        let unchecked =
            " is not there: the signatures of the UKI and the boot loader are not checked";
        assert_eq!(said.matches(unchecked).count(), 2, "{said}");
        // Signed by the project's db key, and believed.
        a_db_key(&keys);
        let db = atomos_build_signer::secure_boot::DbKey::new(
            &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
            &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
        )
        .expect("a signer");
        let signed = db.sign(an_image()).expect("signed");
        a_laptop_build(at, "laptop", &signed);
        verified(&place, &uki, &output).expect("signed by the db key");
        let refused = |why: &str| format!("{:#}", verified(&place, &uki, &output).expect_err(why));
        // Unsigned, with the db certificate there.
        a_laptop_build(at, "laptop", &an_image());
        let unsigned = refused("unsigned");
        assert!(
            unsigned.contains("laptop.efi is not one the db key of"),
            "{unsigned}"
        );
        // A signed UKI, and a boot loader that is not.
        a_build(
            at,
            ("laptop", "laptop"),
            (&signed, [&a_system().0, &a_system().1, &an_image()]),
            crate::slot::tests::RECORDED,
        );
        let loader = refused("an unsigned boot loader");
        assert!(
            loader.contains("laptop.loader.efi is not one the db key of"),
            "{loader}"
        );
        // A boot loader that is not the one recorded.
        a_laptop_build(at, "laptop", &signed);
        std::fs::write(at.join("laptop.loader.efi"), b"another").expect("written");
        let other = refused("another boot loader");
        assert!(
            other.contains("laptop.loader.efi is not the file"),
            "{other}"
        );
        // A system that is not the one recorded.
        a_laptop_build(at, "laptop", &signed);
        std::fs::write(at.join("laptop.root.raw"), b"another system").expect("written");
        let other = refused("another system");
        assert!(
            other.contains("laptop.root.raw is not the file")
                && other.contains("nothing has been written"),
            "{other}"
        );
        // The record of another machine, of none, or not there.
        a_laptop_build(at, "gw", &signed);
        let gw = refused("another machine's");
        assert!(
            gw.contains("the record of a build of gw, and this installs laptop"),
            "{gw}"
        );
        std::fs::write(at.join("laptop.manifest.json"), "{}").expect("written");
        let none = refused("no record");
        assert!(none.contains("it is not the record of a build"), "{none}");
        std::fs::remove_file(at.join("laptop.manifest.json")).expect("removed");
        let missing = refused("not there");
        assert!(
            missing.contains("the record its build wrote beside"),
            "{missing}"
        );
        // A db certificate that is none.
        a_laptop_build(at, "laptop", &signed);
        std::fs::write(keys.join("secure-boot-db.crt"), "not a certificate").expect("written");
        let spoiled = refused("no certificate");
        assert!(spoiled.contains("secure-boot-db.crt"), "{spoiled}");
        // A file beside it that cannot be read.
        a_laptop_build(at, "laptop", &signed);
        std::fs::remove_file(at.join("laptop.root-verity.raw")).expect("removed");
        let unread = refused("not there");
        assert!(
            unread.contains("reading") && unread.contains("laptop.root-verity.raw"),
            "{unread}"
        );
    }
}
