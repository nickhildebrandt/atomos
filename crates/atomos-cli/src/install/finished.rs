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

/// The finished build at `uki` held to its record and, where the keys of
/// `place` -- or `keys` -- hold the db certificate, to it: the UKI to
/// install from.
///
/// # Errors
///
/// As [`Build::of`].
pub(crate) fn verified(
    place: &reading::Place,
    uki: &Path,
    keys: Option<&PathBuf>,
    output: &Output,
) -> Result<PathBuf, Error> {
    Build::of(place, uki, keys, output).map(|_| uki.to_path_buf())
}

/// Where the project's db certificate is: in `keys`, or in the keys of
/// `place` where none are named -- what a build signs the UKI and the boot
/// loader with the key of, and what firmware under Secure Boot must hold.
pub(crate) fn db_certificate(place: &reading::Place, keys: Option<&PathBuf>) -> PathBuf {
    keys.cloned()
        .unwrap_or_else(|| place.keys())
        .join("secure-boot-db.crt")
}

/// A file of a finished build, opened once -- never through a link, and a
/// regular file alone -- and held open from the moment it is verified until
/// it is used: whatever is put at its name meanwhile is never read.
#[derive(Debug)]
pub(crate) struct Held {
    /// Its name, as it is said.
    pub(crate) path: PathBuf,
    /// What was opened.
    pub(crate) file: std::fs::File,
    /// How many bytes it held when it was opened.
    pub(crate) bytes: u64,
    /// The SHA-256 of what it held when it was opened, read through what was
    /// opened.
    pub(crate) sha256: String,
}

impl Held {
    /// The file at `path`, opened for reading (`O_NOFOLLOW`, and
    /// `O_NONBLOCK` so that a named pipe there cannot stall it), refused
    /// where it is anything but a regular file, and hashed through what was
    /// opened.
    ///
    /// # Errors
    ///
    /// A file not there or not to be read, a link, or what is no file.
    pub(crate) fn opened(path: &Path) -> Result<Self, Error> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = atomos_syscall::fs::OFlags::NOFOLLOW | atomos_syscall::fs::OFlags::NONBLOCK;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
            .with_context(|| {
                format!(
                    "reading {}, a file of the build, never through a link",
                    path.display()
                )
            })?;
        // What was opened asked what it is, and hashed through it: one
        // step, said as one.
        let (bytes, sha256) = file
            .metadata()
            .and_then(|found| {
                if !found.file_type().is_file() {
                    return Err(std::io::Error::other(
                        "it is no file a build writes, and nothing has been written: a build's \
                         files are regular files",
                    ));
                }
                Ok((found.len(), atomos_engine::manifest::digest_of(&mut &file)?))
            })
            .with_context(|| format!("reading {}, a file of the build", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            bytes,
            sha256,
        })
    }

    /// Everything it holds, read through what was opened, and held to the
    /// SHA-256 it was opened with: the bytes that were verified, or refused.
    ///
    /// # Errors
    ///
    /// What reading it said; a file that changed since it was opened.
    pub(crate) fn read(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        std::io::Seek::rewind(&mut &self.file)
            .and_then(|()| std::io::Read::read_to_end(&mut &self.file, &mut bytes))
            .with_context(|| format!("reading {}", self.path.display()))?;
        self.unchanged(&atomos_engine::manifest::digest_of(&mut bytes.as_slice())?)?;
        Ok(bytes)
    }

    /// Refused where `sha256`, of what was read of it now, is not what it
    /// held when it was opened: changed since, by whoever may write it.
    ///
    /// # Errors
    ///
    /// Another SHA-256.
    pub(crate) fn unchanged(&self, sha256: &str) -> Result<(), Error> {
        if sha256 != self.sha256 {
            anyhow::bail!(
                "{} changed after it was held to its record: its SHA-256 is {sha256} now, and \
                 was {} -- what was read of it is not used",
                self.path.display(),
                self.sha256
            );
        }
        Ok(())
    }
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
    /// The system image, opened.
    pub(crate) image: Held,
    /// Its verity partition, opened.
    pub(crate) verity: Held,
    /// The db certificate the UKI and the boot loader were held to, as it
    /// was read: none where there is none.
    pub(crate) certificate: Option<Vec<u8>>,
}

impl Build {
    /// The finished build at `uki` -- of the machine at `place`, its db
    /// certificate in `keys` or its own -- opened and held to its record
    /// and the certificate.
    ///
    /// # Errors
    ///
    /// No record beside it, one of another machine, a file it does not name
    /// by that SHA-256, or a UKI the db key did not sign.
    pub(crate) fn of(
        place: &reading::Place,
        uki: &Path,
        keys: Option<&PathBuf>,
        output: &Output,
    ) -> Result<Self, Error> {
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
        let certificate = db_certificate(place, keys);
        let route = output.route(format!("Verify the build at {}", uki.display()));
        let held = route.add(format!("Hold it to {}", record_at.display()));
        let signed = route.add(format!("Hold its UKI to {}", certificate.display()));
        route.plan();
        let [file, loader, image, verity] =
            route.run(held, || held_to(&record, (uki, &record_at), &machine))?;
        let signed = route.run(signed, || signed_by((&file, &loader), &certificate, output))?;
        Ok(Self {
            uki: signed.uki,
            loader: signed.loader,
            record,
            image,
            verity,
            certificate: signed.certificate,
        })
    }
}

/// The build at `uki` held to `record`, read from `record_at`: of the
/// machine `machine`, and every file installed from it -- the file named,
/// its boot loader, its system and its verity partition, each opened once
/// ([`Held`]) -- the one the record names.
fn held_to(
    record: &str,
    (uki, record_at): (&Path, &Path),
    machine: &str,
) -> Result<[Held; 4], Error> {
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
    Ok([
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
    ])
}

/// What [`signed_by`] held to the db certificate, as it held it.
#[derive(Debug)]
struct Signed {
    /// The UKI.
    uki: Vec<u8>,
    /// The boot loader.
    loader: Vec<u8>,
    /// The certificate, as it was read: none where there is none.
    certificate: Option<Vec<u8>>,
}

/// The UKI `file` is and the boot loader `loader`, which the firmware
/// starts, read through what was opened -- each held again to what the
/// record names as it is read -- and each held to the key of the db
/// certificate at
/// `certificate`, where there is one; said where there is none, and not
/// checked. What is answered is what was held: the two read once, and the
/// certificate as it was read.
fn signed_by(
    (file, loader): (&Held, &Held),
    certificate: &Path,
    output: &Output,
) -> Result<Signed, Error> {
    let (uki, loader_bytes) = (file.read()?, loader.read()?);
    let Ok(text) = std::fs::read_to_string(certificate) else {
        output.note(&format!(
            "{} is not there: the signatures of the UKI and the boot loader are not checked -- \
             name the project's keys with --keys, where the build signed them",
            certificate.display()
        ));
        return Ok(Signed {
            uki,
            loader: loader_bytes,
            certificate: None,
        });
    };
    let vouching = atomos_engine::secure_boot::Vouching::new(&text)
        .with_context(|| format!("{}", certificate.display()))?;
    for (path, bytes) in [(&file.path, &uki), (&loader.path, &loader_bytes)] {
        vouching.vouches_for(bytes).with_context(|| {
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
        certificate: Some(text.into_bytes()),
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

    /// The machine `laptop` of a project in `at`, its keys under `keys/`.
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
        let path = at.join(format!("{name}.efi"));
        std::fs::write(&path, uki).expect("written");
        let output = |format, bytes: &[u8]| atomos_engine::manifest::Output {
            format,
            bytes: bytes.len() as u64,
            sha256: hex::encode(atomos_cryptography::digest::content(bytes)),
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
        std::fs::write(
            path.with_extension("manifest.json"),
            crate::slot::tests::a_record(of, recorded, (uki, &verity), outputs).json(),
        )
        .expect("written");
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
    fn a_build_s_file_is_opened_once_never_through_a_link_and_read_as_it_was_verified() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let file = at.join("gw.loader.efi");
        std::fs::write(&file, b"MZ, systemd-boot").expect("written");
        let held = super::Held::opened(&file).expect("opened");
        assert_eq!(held.bytes, 16);
        assert_eq!(
            held.sha256,
            hex::encode(atomos_cryptography::digest::content(b"MZ, systemd-boot"))
        );
        // Another file put at its name: what was opened is read.
        let other = at.join("other");
        std::fs::write(&other, b"MZ, other things").expect("written");
        // Over it: the file opened keeps no name.
        moved(Name::path(&other), Name::path(&file), Existing::Replaced).expect("put in its place");
        assert_eq!(held.read().expect("as verified"), b"MZ, systemd-boot");
        // What was opened written to: refused.
        let held = super::Held::opened(&file).expect("opened");
        std::fs::write(&file, b"MZ, changed here").expect("written over");
        let said = format!("{:#}", held.read().expect_err("changed"));
        assert!(
            said.contains("gw.loader.efi changed after it was held to its record"),
            "{said}"
        );
        // A link, and what is no file.
        let link = at.join("link.efi");
        std::os::unix::fs::symlink(&file, &link).expect("a link");
        let said = format!("{:#}", super::Held::opened(&link).expect_err("a link"));
        assert!(said.contains("never through a link"), "{said}");
        let said = format!("{:#}", super::Held::opened(at).expect_err("a directory"));
        assert!(said.contains("is no file a build writes"), "{said}");
        // What was opened, read and failing: said by its name.
        let failing = super::Held {
            path: at.to_path_buf(),
            file: std::fs::File::open(at).expect("a directory opened"),
            bytes: 0,
            sha256: String::new(),
        };
        let said = format!("{:#}", failing.read().expect_err("a directory"));
        assert!(
            said.starts_with(&format!("reading {}", at.display())),
            "{said}"
        );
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
            super::Held::opened(&file).expect("opened"),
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
            &Output::new(false),
        )
        .expect("no certificate to hold it to");
        assert_eq!(signed.uki, uki);
        assert_eq!(signed.loader, b"MZ, systemd-boot");
        assert_eq!(signed.certificate, None);
        // What was opened written to after it was held: refused.
        let held = super::Held::opened(&file).expect("opened");
        std::fs::write(&file, b"MZ, changed here").expect("written over");
        let said = format!(
            "{:#}",
            super::signed_by(
                (&held, &super::Held::opened(&loader).expect("opened")),
                &at.join("keys/secure-boot-db.crt"),
                &Output::new(false),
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
            verified(&laptop(at), &uki, None, &Output::new(false)).expect_err("another")
        );
        assert!(said.contains("laptop.efi is not the file"), "{said}");
    }

    #[test]
    fn what_is_no_uki_is_never_held_to_the_db_key() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let output = Output::new(false);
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
        let output = Output::new(false);
        let keys = at.join("keys");
        std::fs::create_dir_all(&keys).expect("made");
        // Without a db certificate: held to its record, and its signature
        // said not to be checked.
        let uki = a_laptop_build(at, "laptop", &an_image());
        assert_eq!(
            verified(&place, &uki, Some(&keys), &output).expect("as recorded"),
            uki
        );
        // The project's own keys, where none are named: no certificate there.
        verified(&place, &uki, None, &output).expect("the project's keys");
        // A machine named by its file alone.
        let file = reading::Place::File(at.join("laptop.yaml"));
        verified(&file, &uki, Some(&keys), &output).expect("a machine of its own");
        // Signed by the db key, and believed.
        a_db_key(&keys);
        let db = atomos_engine::secure_boot::Signer::new(
            &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
            &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
        )
        .expect("a signer");
        let signed = db.sign(an_image()).expect("signed");
        a_laptop_build(at, "laptop", &signed);
        verified(&place, &uki, Some(&keys), &output).expect("signed by the db key");
        let refused = |why: &str| {
            format!(
                "{:#}",
                verified(&place, &uki, Some(&keys), &output).expect_err(why)
            )
        };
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
