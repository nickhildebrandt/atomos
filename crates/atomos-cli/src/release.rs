// SPDX-License-Identifier: Apache-2.0

//! `atomos release` (decision 0067): a finished build of a machine published
//! as its update -- its system, its verity partition and its UKI, under the
//! manifest an administrator signs -- in a directory of the machine's name,
//! which the project's update address serves as it is.
//!
//! The build is held to its record first, as `atomos install` holds one,
//! and its UKI and boot loader to the db certificate the machines enrol,
//! which is to be there: what is published is what was built, and what
//! their firmware starts -- a machine checks the administrator's signature
//! over the UKI's hash, not the UKI's own signature again. The signer is one of the administrators the
//! project's file admits, on a day their key signs on -- the machine takes
//! no other's signature, and is better refused here than there.
//!
//! Each part is copied under a name nothing asks for and synced, and what
//! the manifest holds it to is what the copy holds -- not what was read
//! before it was copied. Only then is it signed, with the day it expires,
//! [`VALID_DAYS`] on; the parts are put in place under their names, and the
//! manifest last, each synced before the next: a machine that asks
//! meanwhile finds the version before, or this one whole.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_cli::arguments::ReleaseArguments as Arguments;
use atomos_output::Output;
use atomos_update::manifest::{Held, Manifest, Part, VALID_DAYS};
use atomos_vault::administrator::Day;

use crate::{install, reading, vault};

/// `atomos release`, as the command line asks it.
///
/// # Errors
///
/// As [`released`].
pub(crate) fn command(arguments: &Arguments, yes: bool, output: &Output) -> Result<()> {
    let asked = Asked {
        config: arguments.config.as_deref(),
        image: &arguments.image,
        to: &arguments.to,
        keys: arguments.keys.as_ref(),
    };
    released(&asked, &vault::Asking::new(yes), output).map(|_| ())
}

/// What the command line asked.
pub(crate) struct Asked<'a> {
    /// The machine.
    pub(crate) config: Option<&'a Path>,
    /// The finished build's UKI.
    pub(crate) image: &'a Path,
    /// The directory the update address serves.
    pub(crate) to: &'a Path,
    /// Where the db certificate is, where not with the machine's keys.
    pub(crate) keys: Option<&'a PathBuf>,
}

/// `atomos release`: the build at `asked.image` published under
/// `asked.to`, its manifest signed with the administrator's key. Answers
/// the directory it is in.
///
/// # Errors
///
/// A configuration that is not one machine of a project, a build its record
/// does not hold, a key the project does not admit, or a file that cannot
/// be written.
pub(crate) fn released(
    asked: &Asked<'_>,
    asking: &vault::Asking,
    output: &Output,
) -> Result<PathBuf> {
    let places = reading::places(asked.config)?;
    let [place] = places.as_slice() else {
        anyhow::bail!(
            "a release is of one machine, and this names {}: name the machine",
            places.len()
        );
    };
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!("a release is of a machine of a project: name the machine's file");
    };
    let shown = project.display().to_string();
    let read = crate::admin::read(project)?;
    // Held to the db certificate the machines enrol, which is to be there:
    // a UKI their firmware would not start is never signed for them.
    let certificate = asked
        .keys
        .cloned()
        .unwrap_or_else(|| place.keys())
        .join(crate::material::SECURE_BOOT_CERTIFICATE);
    anyhow::ensure!(
        certificate.is_file(),
        "{} is not there, and a release is held to the db certificate its machines enrol: a \
         UKI their firmware does not start is never signed for them -- name the project's keys \
         with --keys, where the build signed them",
        certificate.display()
    );
    let uki = install::finished::verified(place, asked.image, asked.keys, output)?;
    let today = Day::of(std::time::SystemTime::now());
    let key = vault::administrator_key(asking)?;
    let public = key
        .public()
        .context("the public half of the administrator's key")?;
    let admitted = crate::admin::admitted(project)?;
    let administrator = admitted
        .iter()
        .find(|administrator| administrator.key == public)
        .with_context(|| {
            format!(
                "the administrator key is none {shown} admits, and a machine takes an update \
                 only as one of the project's administrators signed it: `atomos admin add` \
                 admits it"
            )
        })?;
    administrator
        .signs_on(today)
        .with_context(|| format!("{}'s key", administrator.name))?;
    let version = version_of(&uki)?;
    let directory = asked.to.join(name);
    let parts = staged(&uki, &version, &directory)?;
    // Whatever stops it from here on, the staged copies are taken away.
    let manifest = (|| {
        let manifest = described(
            (&read.name.value, name),
            version,
            &parts,
            today.days_later(VALID_DAYS),
        )?;
        let signed = manifest
            .signed(&key)
            .context("signing the update's manifest")?;
        published(&directory, &manifest, &signed)?;
        Ok::<_, anyhow::Error>(manifest)
    })()
    .inspect_err(|_| unstaged(&parts))?;
    output.note(&format!(
        "Released {name} {} into {}, signed by {}",
        manifest.version,
        directory.display(),
        administrator.name
    ));
    Ok(directory)
}

/// The version of the build whose UKI is at `uki`, as the record beside it
/// says.
fn version_of(uki: &Path) -> Result<String> {
    let record_at = uki.with_extension("manifest.json");
    let record = std::fs::read_to_string(&record_at)
        .with_context(|| format!("reading {}", record_at.display()))?;
    atomos_engine::manifest::version(&record)
        .with_context(|| format!("{} names no version", record_at.display()))
}

/// The parts of the build at `uki` copied into `directory` under the names
/// a machine asks for `version` by, `.new` after each -- a name no machine
/// asks for -- and synced: where they are, in [`Part::ALL`]'s order.
fn staged(uki: &Path, version: &str, directory: &Path) -> Result<[PathBuf; 3]> {
    std::fs::create_dir_all(directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    let from = [
        uki.with_extension("root.raw"),
        uki.with_extension("root-verity.raw"),
        uki.to_path_buf(),
    ];
    let to = Part::ALL.map(|part| directory.join(format!("{}.new", part.file(version))));
    for (from, part) in from.iter().zip(&to) {
        let copied = std::fs::copy(from, part)
            .and_then(|_| std::fs::File::open(part)?.sync_all())
            .with_context(|| format!("copying {} to {}", from.display(), part.display()));
        if copied.is_err() {
            unstaged(&to);
        }
        copied?;
    }
    Ok(to)
}

/// The staged copies taken away, where there are any.
fn unstaged(parts: &[PathBuf; 3]) {
    for part in parts {
        let _ = std::fs::remove_file(part);
    }
}

/// The manifest of `version` of the machine `machine` of `project`, from
/// the staged copies of its parts, `parts`: the root hash the UKI's command
/// line names of the verity partition, and each part's size and SHA-256 --
/// the copies', which are what is published -- taken until `expires`.
fn described(
    (project, machine): (&str, &str),
    version: String,
    parts: &[PathBuf; 3],
    expires: Day,
) -> Result<Manifest> {
    let [system_at, verity_at, uki] = parts;
    let image = std::fs::read(uki).with_context(|| format!("reading {}", uki.display()))?;
    let verity =
        std::fs::read(verity_at).with_context(|| format!("reading {}", verity_at.display()))?;
    let cmdline = atomos_image::uki::carried(&image, atomos_image::uki::Section::Cmdline)
        .map(String::from_utf8_lossy)
        .with_context(|| format!("{} carries no command line", uki.display()))?;
    let root_hash = atomos_image::verity::named(&cmdline, &verity)
        .and_then(|held| hex::decode(held.root_hash()).ok())
        .and_then(|root| <[u8; 32]>::try_from(root).ok())
        .with_context(|| {
            format!(
                "the command line of {} names no system {} holds",
                uki.display(),
                verity_at.display()
            )
        })?;
    let held = |path: &Path| -> Result<Held> {
        let reading = || format!("reading {}", path.display());
        let bytes = std::fs::metadata(path).with_context(reading)?.len();
        let digest = std::fs::File::open(path)
            .and_then(|mut file| atomos_engine::manifest::digest_of(&mut file))
            .with_context(reading)?;
        let sha256 = hex::decode(digest)
            .ok()
            .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
            .with_context(reading)?;
        Ok(Held { bytes, sha256 })
    };
    Ok(Manifest {
        project: project.to_owned(),
        machine: machine.to_owned(),
        version,
        root_hash,
        system: held(system_at)?,
        verity: held(verity_at)?,
        uki: held(uki)?,
        expires,
        purpose: atomos_update::manifest::Purpose::Update,
    })
}

/// The staged parts of `manifest`'s version in `directory` put in place
/// under their names, and the manifest `signed` after them, the directory
/// synced after each: the manifest names nothing that is not whole there.
fn published(directory: &Path, manifest: &Manifest, signed: &str) -> Result<()> {
    let settled = || {
        std::fs::File::open(directory)
            .and_then(|opened| opened.sync_all())
            .with_context(|| format!("syncing {}", directory.display()))
    };
    for part in Part::ALL {
        let at = directory.join(part.file(&manifest.version));
        let staged = directory.join(format!("{}.new", part.file(&manifest.version)));
        std::fs::rename(&staged, &at)
            .with_context(|| format!("putting {} in place", at.display()))?;
    }
    settled()?;
    let staged = directory.join("manifest.new");
    std::fs::write(&staged, signed)
        .and_then(|()| std::fs::File::open(&staged)?.sync_all())
        .with_context(|| format!("writing {}", staged.display()))?;
    let at = directory.join("manifest");
    std::fs::rename(&staged, &at).with_context(|| format!("putting {} in place", at.display()))?;
    settled()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_output::Output;
    use atomos_vault::administrator::{Administrator, Day, PrivateKey};

    use super::{Asked, released as command};
    use crate::install::finished::tests::a_build;
    use crate::vault::Asking;

    /// A project of the machine `gw` in `at`, its one administrator `nick`
    /// of `key`, admitted by himself, whose key signs from `created` to the
    /// day before `expires`.
    fn administered(
        at: &Path,
        key: &PrivateKey,
        (created, expires): (Day, Day),
    ) -> std::path::PathBuf {
        let record = Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created,
            expires,
        };
        let signature: String = record
            .admitted_by(key)
            .expect("signed")
            .to_string()
            .lines()
            .fold(String::new(), |text, line| text + "        " + line + "\n");
        std::fs::write(
            at.join("atomos.project.yaml"),
            format!(
                "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n  - name: nick\n    key: {}\n    \
                 created: {created}\n    expires: {expires}\n    admitted:\n      by: nick\n      \
                 signature: |\n{signature}update:\n  from: https://images.example.net/office/\n",
                record.key
            ),
        )
        .expect("a project");
        let machine = at.join("gw.atomos.yaml");
        std::fs::write(&machine, "users:\n  - name: nick\n").expect("a machine");
        machine
    }

    /// A finished build of `gw` in `at`: a system of its own, its verity
    /// partition, and a UKI whose command line names the two -- it and its
    /// boot loader signed by the db key under `at/keys`.
    fn built(at: &Path) -> std::path::PathBuf {
        use crate::testing::enrolling::tests::{a_db_key, an_image, an_image_saying};
        let system: Vec<u8> = (0..4 * 4096u32).map(|n| (n % 251) as u8).collect();
        let written = atomos_image::verity::write(&system, [7; 32], [9; 16]).expect("held");
        let keys = at.join("keys");
        std::fs::create_dir_all(&keys).expect("made");
        a_db_key(&keys);
        let db = atomos_engine::secure_boot::Signer::new(
            &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
            &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
        )
        .expect("a signer");
        let uki = db
            .sign(an_image_saying(&written.verity.cmdline()))
            .expect("signed");
        let loader = db.sign(an_image()).expect("signed");
        a_build(
            at,
            ("gw", "gw"),
            (&uki, [&system, &written.partition, &loader]),
        )
    }

    /// What `gw`, of the project in `at`, running an older version, makes
    /// of `signed` on `today`.
    fn judged_by_gw(
        at: &Path,
        signed: &atomos_update::manifest::Signed,
        today: Day,
    ) -> Result<atomos_update::judged::Verdict, atomos_update::judged::Refusal> {
        let administrators = crate::admin::admitted(&at.join("atomos.project.yaml")).expect("read");
        let settings = atomos_update::settings::Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            from: "https://images.example.net/office/".to_owned(),
        };
        atomos_update::judged::judged(
            signed,
            &atomos_update::verifier::Ed25519 {
                administrators: &administrators,
            },
            (
                &settings,
                atomos_update::judged::Running {
                    version: Some("20261201T0800Z"),
                    root_hash: &[0; 32],
                    floor: Some("2026-12-01".parse().expect("a day")),
                },
            ),
            today,
        )
    }

    /// The names of the files in `directory`, in order.
    fn listed(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("text")
            })
            .collect();
        names.sort();
        names
    }

    /// Without the db certificate the machines enrol, at `keys`, nothing
    /// is signed -- named with `--keys`, or looked for where the project
    /// keeps its keys; put back after.
    fn refused_without_the_db_certificate(
        keys: &Path,
        asked: &Asked<'_>,
        key: &PrivateKey,
        output: &Output,
    ) {
        let held = keys.join("secure-boot-db.crt");
        let certificate = std::fs::read(&held).expect("the certificate");
        std::fs::remove_file(&held).expect("taken away");
        let refused = format!(
            "{:#}",
            command(asked, &Asking::holding(key.clone(), None), output).expect_err("refused")
        );
        assert!(
            refused.contains("is held to the db certificate its machines enrol"),
            "{refused}"
        );
        let unnamed = Asked {
            keys: None,
            ..*asked
        };
        let refused = format!(
            "{:#}",
            command(&unnamed, &Asking::holding(key.clone(), None), output).expect_err("refused")
        );
        assert!(
            refused.contains("secure-boot-db.crt is not there"),
            "{refused}"
        );
        std::fs::write(&held, certificate).expect("put back");
    }

    #[test]
    fn a_build_is_released_under_a_manifest_the_machine_reads_as_its_administrator_s() {
        let output = Output::new(false);
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let at = temporary.path();
        let key = PrivateKey::generate().expect("a key");
        let today = Day::of(std::time::SystemTime::now());
        let machine = administered(at, &key, (today, today.days_later(300)));
        let uki = built(at);
        let to = at.join("published");
        let asked = Asked {
            config: Some(&machine),
            image: &uki,
            to: &to,
            keys: Some(&at.join("keys")),
        };
        let directory =
            command(&asked, &Asking::holding(key.clone(), None), &output).expect("released");
        assert_eq!(directory, to.join("gw"));
        let signed = atomos_update::manifest::read(
            &std::fs::read(directory.join("manifest")).expect("the manifest"),
        )
        .expect("it reads");
        let manifest = &signed.manifest;
        assert_eq!(
            (
                manifest.project.as_str(),
                manifest.machine.as_str(),
                manifest.version.as_str()
            ),
            ("office", "gw", "20261209T0130Z")
        );
        let verdict = judged_by_gw(at, &signed, today).expect("the machine takes it");
        assert_eq!(
            manifest.expires,
            today.days_later(atomos_update::manifest::VALID_DAYS),
            "taken for a month"
        );
        assert!(matches!(
            verdict,
            atomos_update::judged::Verdict::Newer { .. }
        ));
        for (part, from) in [
            ("20261209T0130Z.root.raw", uki.with_extension("root.raw")),
            (
                "20261209T0130Z.root-verity.raw",
                uki.with_extension("root-verity.raw"),
            ),
            ("20261209T0130Z.efi", uki.clone()),
        ] {
            assert_eq!(
                std::fs::read(directory.join(part)).expect("published"),
                std::fs::read(from).expect("built"),
                "{part}"
            );
        }
        assert_eq!(
            listed(&directory),
            [
                "20261209T0130Z.efi",
                "20261209T0130Z.root-verity.raw",
                "20261209T0130Z.root.raw",
                "manifest"
            ],
            "nothing staged left"
        );
        // Another's key, which the project does not admit: nothing signed.
        let stranger = Asking::holding(PrivateKey::generate().expect("a key"), None);
        let refused = format!(
            "{:#}",
            command(&asked, &stranger, &output).expect_err("refused")
        );
        assert!(refused.contains("none"), "{refused}");
        refused_without_the_db_certificate(&at.join("keys"), &asked, &key, &output);
        // A build its record does not hold.
        std::fs::write(uki.with_extension("root.raw"), b"another system").expect("changed");
        let refused = format!(
            "{:#}",
            command(&asked, &Asking::holding(key, None), &output).expect_err("refused")
        );
        assert!(refused.contains("is not the file"), "{refused}");
    }

    #[test]
    fn a_release_is_of_one_machine_of_a_project() {
        let output = Output::new(false);
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let at = temporary.path();
        let asking = Asking::holding(PrivateKey::generate().expect("a key"), None);
        let nothing = at.join("nothing.atomos.yaml");
        let asked = |config| Asked {
            config: Some(config),
            image: Path::new("gw.efi"),
            to: at,
            keys: None,
        };
        assert!(command(&asked(&nothing), &asking, &output).is_err());
        // A project of two machines, named whole.
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n  - name: nas\n    instances: one\n",
        )
        .expect("a project");
        for name in ["gw", "nas"] {
            std::fs::write(at.join(format!("{name}.atomos.yaml")), "").expect("a machine");
        }
        let refused = command(&asked(at), &asking, &output).expect_err("two");
        assert!(
            refused.to_string().contains("names 2"),
            "{}",
            atomos_journal::said(refused.as_ref())
        );
    }

    #[test]
    fn a_key_past_its_days_signs_no_release() {
        let output = Output::new(false);
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let at = temporary.path();
        let key = PrivateKey::generate().expect("a key");
        // Expired today: admitted, and a signature of today's would be
        // refused by every machine, so none is made.
        let today = Day::of(std::time::SystemTime::now());
        let machine = administered(at, &key, (today.days_later(-300), today));
        let uki = built(at);
        let to = at.join("published");
        let asked = Asked {
            config: Some(&machine),
            image: &uki,
            to: &to,
            keys: Some(&at.join("keys")),
        };
        let refused = format!(
            "{:#}",
            command(&asked, &Asking::holding(key, None), &output).expect_err("expired")
        );
        assert!(refused.starts_with("nick's key"), "{refused}");
        assert!(!to.exists());
    }

    #[test]
    fn a_build_is_described_only_from_its_copies_and_published_only_whole() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let at = temporary.path();
        let uki = built(at);
        let expires: Day = "2027-01-12".parse().expect("a day");
        // The record beside it: missing, then naming no version.
        let record = uki.with_extension("manifest.json");
        let kept = std::fs::read(&record).expect("the record");
        std::fs::remove_file(&record).expect("removed");
        let said = format!("{:#}", super::version_of(&uki).expect_err("no record"));
        assert!(said.starts_with("reading "), "{said}");
        std::fs::write(&record, "{}").expect("written");
        let said = format!("{:#}", super::version_of(&uki).expect_err("no version"));
        assert!(said.contains("names no version"), "{said}");
        std::fs::write(&record, &kept).expect("restored");
        let version = super::version_of(&uki).expect("a version");
        // Staged: not under a file, and not without each part -- nothing
        // left staged of a part that was missing.
        let file = at.join("a file");
        std::fs::write(&file, b"").expect("written");
        let why = atomos_journal::said(
            super::staged(&uki, &version, &file.join("gw"))
                .expect_err("under a file")
                .as_ref(),
        );
        assert!(why.starts_with("creating "), "{why}");
        let directory = at.join("published");
        let system = uki.with_extension("root.raw");
        let kept = std::fs::read(&system).expect("the system");
        std::fs::remove_file(&system).expect("removed");
        let why = atomos_journal::said(
            super::staged(&uki, &version, &directory)
                .expect_err("no system")
                .as_ref(),
        );
        assert!(why.starts_with("copying "), "{why}");
        assert_eq!(std::fs::read_dir(&directory).expect("listed").count(), 0);
        std::fs::write(&system, &kept).expect("restored");
        let parts = super::staged(&uki, &version, &directory).expect("staged");
        // Described from the copies: a copy changed after it was made is
        // what the manifest holds, not the build it came from.
        let manifest = super::described(("office", "gw"), version.clone(), &parts, expires)
            .expect("described");
        assert_eq!(manifest.expires, expires);
        assert_eq!(
            manifest.system.sha256,
            atomos_cryptography::digest::sha256(&std::fs::read(&parts[0]).expect("the copy"))
        );
        let said = |parts: &[std::path::PathBuf; 3]| {
            format!(
                "{:#}",
                super::described(("office", "gw"), version.clone(), parts, expires)
                    .expect_err("refused")
            )
        };
        let image = std::fs::read(&parts[2]).expect("the UKI");
        std::fs::write(&parts[2], b"MZ, and nothing else").expect("written");
        assert!(
            said(&parts).contains("carries no command line"),
            "{}",
            said(&parts)
        );
        std::fs::write(
            &parts[2],
            crate::testing::enrolling::tests::an_image_saying("console=ttyS0"),
        )
        .expect("written");
        assert!(said(&parts).contains("names no system"), "{}", said(&parts));
        std::fs::write(&parts[2], &image).expect("restored");
        let gone = [
            parts[0].with_extension("gone"),
            parts[1].clone(),
            parts[2].clone(),
        ];
        assert!(said(&gone).contains("gone"), "{}", said(&gone));
        let gone = [
            parts[0].clone(),
            parts[1].with_extension("gone"),
            parts[2].clone(),
        ];
        assert!(said(&gone).starts_with("reading "), "{}", said(&gone));
        let gone = [
            parts[0].clone(),
            parts[1].clone(),
            parts[2].with_extension("gone"),
        ];
        assert!(said(&gone).starts_with("reading "), "{}", said(&gone));
        // Published: the parts in place, then the manifest -- and nothing
        // where a part was never staged.
        super::published(&directory, &manifest, "signed").expect("published");
        assert_eq!(
            std::fs::read_to_string(directory.join("manifest")).expect("the manifest"),
            "signed"
        );
        assert!(
            parts.iter().all(|part| !part.exists()),
            "nothing staged left"
        );
        let why = atomos_journal::said(
            super::published(&directory, &manifest, "signed")
                .expect_err("nothing staged")
                .as_ref(),
        );
        assert!(why.starts_with("putting "), "{why}");
        super::unstaged(&parts);
    }

    #[test]
    fn a_directory_that_cannot_be_synced_is_said() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let at = temporary.path();
        let uki = built(at);
        let version = super::version_of(&uki).expect("a version");
        let directory = at.join("published");
        let parts = super::staged(&uki, &version, &directory).expect("staged");
        let expires: Day = "2027-01-12".parse().expect("a day");
        let manifest =
            super::described(("office", "gw"), version, &parts, expires).expect("described");
        // A directory that takes the parts but cannot be opened to sync.
        let mode = |mode| {
            std::fs::set_permissions(
                &directory,
                std::os::unix::fs::PermissionsExt::from_mode(mode),
            )
            .expect("a mode");
        };
        mode(0o300);
        let refused = super::published(&directory, &manifest, "signed").expect_err("unsynced");
        mode(0o700);
        assert!(
            atomos_journal::said(refused.as_ref()).starts_with("syncing "),
            "{}",
            atomos_journal::said(refused.as_ref())
        );
        assert!(!directory.join("manifest").exists(), "no manifest");
    }

    #[test]
    fn a_release_that_cannot_publish_its_manifest_leaves_nothing_staged() {
        let output = Output::new(false);
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let at = temporary.path();
        let key = PrivateKey::generate().expect("a key");
        let today = Day::of(std::time::SystemTime::now());
        let machine = administered(at, &key, (today, today.days_later(300)));
        let uki = built(at);
        let to = at.join("published");
        // Where the manifest is written before it is put in place, a
        // directory: the parts are in place, the manifest never.
        std::fs::create_dir_all(to.join("gw/manifest.new")).expect("in the way");
        let asked = Asked {
            config: Some(&machine),
            image: &uki,
            to: &to,
            keys: Some(&at.join("keys")),
        };
        let why = atomos_journal::said(
            command(&asked, &Asking::holding(key, None), &output)
                .expect_err("refused")
                .as_ref(),
        );
        assert!(why.starts_with("writing "), "{why}");
        assert_eq!(
            listed(&to.join("gw")),
            [
                "20261209T0130Z.efi",
                "20261209T0130Z.root-verity.raw",
                "20261209T0130Z.root.raw",
                "manifest.new"
            ],
            "nothing staged left, and no manifest"
        );
    }

    #[test]
    fn only_a_machine_of_a_project_has_a_release() {
        let output = Output::new(false);
        let temporary = tempfile::Builder::new()
            .prefix("atomos-release-")
            .tempdir()
            .expect("a directory");
        let asking = Asking::holding(PrivateKey::generate().expect("a key"), None);
        let refused = |named: &Path| {
            let asked = Asked {
                config: Some(named),
                image: Path::new("gw.efi"),
                to: temporary.path(),
                keys: None,
            };
            command(&asked, &asking, &output)
                .expect_err("refused")
                .to_string()
        };
        // A configuration with no project beside it: no machine (Q-271).
        let machine = temporary.path().join("gw.atomos.yaml");
        std::fs::write(&machine, "target: vm\n").expect("a machine");
        let said = refused(&machine);
        assert!(said.contains("a machine of a project"), "{said}");
        // An image named where the machine goes: what it is a build of is
        // not said by it.
        let image = temporary.path().join("gw.efi");
        std::fs::write(&image, b"MZ\0\0, a loader").expect("an image");
        let said = refused(&image);
        assert_eq!(
            said,
            "a release is of a machine of a project: name the machine's file"
        );
    }
}
