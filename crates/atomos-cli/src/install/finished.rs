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

use anyhow::{Context as _, Result};
use atomos_output::Output;

use crate::reading;

/// Refused, before anything else, where root is asked to install without a
/// finished build: `given`, the `--image`, and `root`, whether this runs as
/// root.
///
/// # Errors
///
/// Root without a finished build, naming the two steps.
pub(super) fn not_built_by_root(given: Option<&Path>, root: bool) -> Result<()> {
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
/// No record beside it, one of another machine, a file it does not name by
/// that SHA-256, or a UKI the db key did not sign.
pub(crate) fn verified(
    place: &reading::Place,
    uki: &Path,
    keys: Option<&PathBuf>,
    output: &Output,
) -> Result<PathBuf> {
    let machine = match place {
        reading::Place::Machine { name, .. } => name.clone(),
        reading::Place::File(file) => file
            .file_stem()
            .map_or_default(|stem| stem.to_string_lossy().into_owned()),
    };
    let record_at = uki.with_extension("manifest.json");
    let record = std::fs::read_to_string(&record_at).with_context(|| {
        format!(
            "reading {}, the record its build wrote beside {}: a finished build is installed \
             only as its record names it",
            record_at.display(),
            uki.display()
        )
    })?;
    let certificate = db_certificate(place, keys);
    let route = output.route(format!("Verify the build at {}", uki.display()));
    let held = route.add(format!("Hold it to {}", record_at.display()));
    let signed = route.add(format!("Hold its UKI to {}", certificate.display()));
    route.plan();
    route.run(held, || held_to(&record, (uki, &record_at), &machine))?;
    route.run(signed, || signed_by(uki, &certificate, output))?;
    Ok(uki.to_path_buf())
}

/// Where the project's db certificate is: in `keys`, or in the keys of
/// `place` where none are named -- what a build signs the UKI and the boot
/// loader with the key of, and what firmware under Secure Boot must hold.
pub(super) fn db_certificate(place: &reading::Place, keys: Option<&PathBuf>) -> PathBuf {
    keys.cloned()
        .unwrap_or_else(|| place.keys())
        .join("secure-boot-db.crt")
}

/// The build at `uki` held to `record`, read from `record_at`: of the
/// machine `machine`, and every file installed from it the one the record
/// names.
fn held_to(record: &str, (uki, record_at): (&Path, &Path), machine: &str) -> Result<()> {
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
    // The file named is of one of the formats the configuration names; the
    // system, its verity partition and the boot loader are the record's
    // `root`, `root-verity` and `loader`.
    for (file, names) in [
        (
            uki.to_path_buf(),
            record.sha256s(|format| !["root", "root-verity", "loader"].contains(&format)),
        ),
        (
            uki.with_extension("loader.efi"),
            record.sha256s(|format| format == "loader"),
        ),
        (
            uki.with_extension("root.raw"),
            record.sha256s(|format| format == "root"),
        ),
        (
            uki.with_extension("root-verity.raw"),
            record.sha256s(|format| format == "root-verity"),
        ),
    ] {
        let digest = std::fs::File::open(&file)
            .and_then(|mut opened| atomos_engine::manifest::digest_of(&mut opened))
            .with_context(|| format!("reading {}", file.display()))?;
        if !names.contains(&digest.as_str()) {
            anyhow::bail!(
                "{} is not the file {} names: its SHA-256 is {digest}, and nothing has been \
                 written -- build it again, or name the build the record is of",
                file.display(),
                record_at.display()
            );
        }
    }
    Ok(())
}

/// The UKI at `uki` -- the file, or the one a disk of it holds -- and the
/// boot loader beside it, which the firmware starts, each signed by the key
/// of the db certificate at `certificate`, where there is one; said where
/// there is none, and not checked.
fn signed_by(uki: &Path, certificate: &Path, output: &Output) -> Result<()> {
    let Ok(text) = std::fs::read_to_string(certificate) else {
        output.note(&format!(
            "{} is not there: the signatures of the UKI and the boot loader are not checked -- \
             name the project's keys with --keys, where the build signed them",
            certificate.display()
        ));
        return Ok(());
    };
    let vouching = atomos_engine::secure_boot::Vouching::new(&text)
        .with_context(|| format!("{}", certificate.display()))?;
    let loader = uki.with_extension("loader.efi");
    for (path, bytes) in [
        (uki.to_path_buf(), crate::slot::read(uki)?.0),
        (
            loader.clone(),
            std::fs::read(&loader).with_context(|| format!("reading {}", loader.display()))?,
        ),
    ] {
        vouching.vouches_for(&bytes).with_context(|| {
            format!(
                "{} is not one the db key of {} signed, and nothing has been written",
                path.display(),
                certificate.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    use atomos_output::Output;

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
    fn laptop(at: &Path) -> reading::Place {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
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
            sha256: hex::encode(atomos_cryptography::digest::sha256(bytes)),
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
    fn a_laptop_build(at: &Path, of: &str, uki: &[u8]) -> PathBuf {
        let (system, verity) = a_system();
        a_build(
            at,
            ("laptop", of),
            (uki, [&system, &verity, uki]),
            crate::slot::tests::RECORDED,
        )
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
