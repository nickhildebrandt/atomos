// SPDX-License-Identifier: Apache-2.0

//! The version each machine of a project runs in the field, and its image:
//! the one mechanism for "the version before" (roadmap M16.3, item 1) --
//! what a rehearsal of an update starts the project's machines at, and what
//! a test of a person's upgrade starts from.
//!
//! - **Which version.** What a machine runs is what it said last: its
//!   report (decision 0098), read over the connection its receiver's key
//!   vouches for and kept, settled, in the machine's store by the
//!   publication that read it ([`Store::reported`]) -- and taken away before
//!   each push, so that a report kept is never older than what the machine
//!   was pushed last. Every machine published to from here is read so, a
//!   project's with a plane too: until the plane's reports are built
//!   (roadmap M9.2), the publication's is the one report kept here.
//! - **Its image: the store's own bytes, nothing built again.** A
//!   publication keeps every version it pushes whole, as the finished build
//!   it is, and prunes only once the machine settled on the newest: the
//!   version a machine runs, once a publication from here pushed it one,
//!   is kept. A build again from
//!   that version's record would give those bytes at best -- one image built
//!   twice on one machine is the same -- and only by the atomos that built
//!   it, as `atomos build --from-record` refuses a record of another: "the
//!   atomos that builds is an input too".
//! - **Held to what the machine said.** The kept UKI is its build's, by the
//!   SHA-256 its record names, the record names the version the machine
//!   said, and the UKI's signed command line names the root hash the
//!   machine's report says its system was verified against. Another root
//!   hash is another image of the same inputs' moment: said with both, and
//!   never taken for the version the machine runs.
//!
//! A test world starts a machine at that version from the kept UKI, the
//! finished build beside it, under the machine's keys
//! ([`crate::testing::at_its_version`], `atomos test --field-version`).

use std::path::{Path, PathBuf};

use atomos_error::{Context as _, Error};
use atomos_update::manifest::Part;

use super::store::{self, Store};

/// What the field says of one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Field {
    /// It runs a version kept whole, held to what it said.
    Kept(Former),
    /// No version of it is asked, and why.
    NotAsked(Unasked),
}

/// A version a machine runs in the field, kept whole: the finished build a
/// test world starts it at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Former {
    /// The version, its build's moment.
    pub(crate) version: String,
    /// The root hash its system was verified against, as the machine said
    /// it and the kept UKI's signed command line names it.
    pub(crate) root_hash: [u8; 32],
    /// Its UKI as the store keeps it, the finished build beside it: the
    /// system, its verity partition, the boot loader and the build's
    /// record, each named as a build names it.
    pub(crate) uki: PathBuf,
}

/// Why no version of a machine is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unasked {
    /// Nothing was published to it from here: no store of its versions, or
    /// one that keeps none.
    Unpublished,
    /// Another command holds its store: a publication to it under way, or
    /// another test asking it at the same moment.
    Held,
    /// Its store could not be taken, and what taking it said: a store that
    /// does not hold together.
    Unread {
        /// What taking it said.
        why: String,
    },
    /// It was pushed a version and not read settled since.
    Unsettled,
    /// The store asked is another machine's: the keys named are not its.
    Elsewhere {
        /// The project the store's report is of.
        project: String,
        /// The machine the store's report is of.
        machine: String,
    },
    /// It said it runs `version`, which its store does not keep: installed
    /// so and not pushed it from here, or the version was taken away.
    Unkept {
        /// The version it said.
        version: String,
    },
    /// The image kept under the version it runs is another than its own:
    /// another image of the same inputs' moment.
    NotIdentical {
        /// The version.
        version: String,
        /// The root hash the machine said its system was verified against.
        field: [u8; 32],
        /// The root hash the kept UKI names.
        kept: [u8; 32],
        /// The kept UKI.
        uki: PathBuf,
    },
}

impl Unasked {
    /// Whether what it says is a finding about the store -- one that
    /// cannot be taken, or an image kept under the version the machine runs
    /// that is not the machine's -- rather than how far publications from
    /// here came.
    pub(crate) fn is_finding(&self) -> bool {
        matches!(self, Self::Unread { .. } | Self::NotIdentical { .. })
    }
}

impl std::fmt::Display for Former {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "runs {} in the field, as a publication from here last read it: its finished build \
             is kept whole at {}, held to its build's record and to the root hash {} it said",
            self.version,
            self.uki.display(),
            atomos_hexadecimal::encode(self.root_hash)
        )
    }
}

impl std::fmt::Display for Unasked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unpublished => formatter.write_str(
                "nothing was published to it from here, so what it runs is not known here",
            ),
            Self::Held => formatter.write_str(
                "another command holds its store of versions -- a publication to it under way, or \
                 another test asking it at the same moment: what it runs is asked again once the \
                 store is let go",
            ),
            Self::Unread { why } => {
                write!(formatter, "its store of versions could not be taken: {why}")
            }
            Self::Unsettled => formatter.write_str(
                "it was pushed a version and not read settled since -- a publication cut off, \
                 refused or fallen back: what it runs is known again once a publication reads it",
            ),
            Self::Elsewhere { project, machine } => write!(
                formatter,
                "the store of versions asked is {machine}'s of {project}: the keys named are not \
                 its own"
            ),
            Self::Unkept { version } => write!(
                formatter,
                "it said it runs {version}, which its store does not keep: a machine's version \
                 becomes known here with the first publication from here, which keeps every \
                 version it pushes, and {version} came another way -- installed by its stick, or \
                 pushed from another computer -- or was taken away since"
            ),
            Self::NotIdentical {
                version,
                field,
                kept,
                uki,
            } => write!(
                formatter,
                "it runs {version} verified against the root hash {}, and the image kept under \
                 {version}, {}, names {}: another image of the same inputs' moment, never taken \
                 for the version it runs",
                atomos_hexadecimal::encode(field),
                uki.display(),
                atomos_hexadecimal::encode(kept)
            ),
        }
    }
}

/// What the field says of the machine `machine` of `project`, whose keys
/// are at `keys`: by its store's report and the version it keeps under the
/// version the report names, held to its record and to the report's root
/// hash -- or why none is asked. The store's lock is taken, never waited
/// for: a publication to the machine under way holds it.
///
/// # Errors
///
/// A report kept that does not read, or a version kept whose UKI cannot be
/// read, names no root hash, or is not the one its record names, whose
/// record names another version, or that lacks a file of its finished
/// build: a store that no longer holds together.
pub(crate) fn of(project: &str, machine: &str, keys: &Path) -> Result<Field, Error> {
    let at = keys.join(store::DIRECTORY);
    if !at.is_dir() {
        return Ok(Field::NotAsked(Unasked::Unpublished));
    }
    let lock = at.join(store::LOCK);
    let store = match Store::at(at, std::time::Duration::ZERO) {
        Ok(store) => store,
        Err(refused) => {
            return Ok(Field::NotAsked(if held(&lock) {
                Unasked::Held
            } else {
                Unasked::Unread {
                    why: atomos_error::said(refused.as_ref()),
                }
            }));
        }
    };
    let Some(report) = store.report()? else {
        let (kept, passed) = store.kept()?;
        return Ok(Field::NotAsked(if kept.is_empty() && passed.is_empty() {
            Unasked::Unpublished
        } else {
            Unasked::Unsettled
        }));
    };
    if report.project != project || report.machine != machine {
        return Ok(Field::NotAsked(Unasked::Elsewhere {
            project: report.project,
            machine: report.machine,
        }));
    }
    let record = store.record(&report.version);
    if !record.is_file() {
        return Ok(Field::NotAsked(Unasked::Unkept {
            version: report.version,
        }));
    }
    let uki = store.part(&report.version, Part::Uki);
    let image = std::fs::read(&uki).with_context(|| format!("reading {}", uki.display()))?;
    held_to_its_record(&report.version, (&uki, &image), &record)?;
    let kept_under = store.root().join(&report.version);
    for part in store.finished(&report.version) {
        if !part.is_file() {
            return Err(Error::message(format!(
                "{} keeps no {}, which its finished build wrote: take {} away and publish a build of \
             the version again",
                kept_under.display(),
                part.display(),
                kept_under.display()
            )));
        }
    }
    let kept = atomos_update::release::root_hash(&image).with_context(|| {
        format!(
            "the command line of {} names no root hash, as every build of atomos signs one into \
             it: take {} away and publish a build of the version again",
            uki.display(),
            kept_under.display()
        )
    })?;
    if kept != report.root_hash {
        return Ok(Field::NotAsked(Unasked::NotIdentical {
            version: report.version,
            field: report.root_hash,
            kept,
            uki,
        }));
    }
    Ok(Field::Kept(Former {
        version: report.version,
        root_hash: kept,
        uki,
    }))
}

/// Whether the lock at `lock` is held by another command: a publication
/// under way. The probe shares it, and lets it go at once.
fn held(lock: &Path) -> bool {
    std::fs::File::open(lock).is_ok_and(|file| {
        matches!(
            atomos_syscall_process::locked::Locked::try_shared(file),
            Err(atomos_syscall_process::locked::Untaken::Held(_))
        )
    })
}

/// That `image`, the UKI kept at `uki` under `version`, is the one the
/// record kept beside it at `record` names, by its SHA-256, and that the
/// record is of `version`.
///
/// # Errors
///
/// A record that cannot be read or does not read, names another UKI, or
/// another version.
fn held_to_its_record(
    version: &str,
    (uki, image): (&Path, &[u8]),
    record: &Path,
) -> Result<(), Error> {
    let text =
        std::fs::read_to_string(record).with_context(|| format!("reading {}", record.display()))?;
    let finished = atomos_engine::manifest::Finished::read(&text)
        .with_context(|| format!("reading {}", record.display()))?;
    let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(image));
    let kept_under = uki.parent().unwrap_or(uki);
    if !finished
        .sha256s(|format| format == "uki")
        .contains(&digest.as_str())
    {
        return Err(Error::message(format!(
            "{} is not the UKI {} names: the store keeps another file under the version than its \
         build wrote -- take {} away and publish a build of the version again",
            uki.display(),
            record.display(),
            kept_under.display()
        )));
    }
    let named = atomos_engine::manifest::version(&text);
    if named.as_deref() != Some(version) {
        return Err(Error::message(format!(
            "{} is the record of {}, kept under {version}: take {} away and publish a build of the \
         version again",
            record.display(),
            named.as_deref().unwrap_or("no version"),
            kept_under.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    use atomos_update::report::{Admission, Boot, Rejoin, Report};
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Field, Former, Unasked, of};
    use crate::publish::store::{LOCK_WAIT, Store};

    /// The store of `gw` whose keys are `keys`, taken.
    fn store(keys: &Path) -> Store {
        Store::at(keys.join("published"), LOCK_WAIT).expect("the store")
    }

    /// The version `version` kept in the store of `keys` as a publication
    /// keeps a finished build: a system of its own, `seed` its bytes, its
    /// verity partition, a UKI whose signed command line names them, the
    /// boot loader, and the record naming the UKI by its SHA-256. The
    /// root hash its UKI names.
    pub(crate) fn kept(keys: &Path, version: &str, seed: u8) -> [u8; 32] {
        let at = keys.join("published").join(version);
        std::fs::create_dir_all(&at).expect("made");
        let system: Vec<u8> = (0..4 * 4096u32)
            .map(|n| u8::try_from(n % 251).unwrap_or_default() ^ seed)
            .collect();
        let written = atomos_image::verity::write(&system, [7; 32]).expect("held");
        let uki = crate::testing::enrolling::tests::an_image_released(
            &format!("ID=atomos\n{}={version}\n", atomos_init::slot::VERSION),
            &written.verity.cmdline(),
        );
        let named = |ending: &str| at.join(format!("{version}.{ending}"));
        for (ending, bytes) in [
            ("root.raw", system.as_slice()),
            ("root-verity.raw", written.partition.as_slice()),
            ("efi", uki.as_slice()),
            ("loader.efi", b"MZ, systemd-boot".as_slice()),
        ] {
            std::fs::write(named(ending), bytes).expect("written");
        }
        std::fs::write(
            named("manifest.json"),
            record_of(version, &uki, &written.verity),
        )
        .expect("written");
        atomos_update::release::root_hash(&uki).expect("a root hash")
    }

    /// The record of a build of `version` whose UKI is `uki`, holding its
    /// system to `verity`, naming the UKI by its SHA-256.
    fn record_of(version: &str, uki: &[u8], verity: &atomos_image::verity::Verity) -> String {
        let output = atomos_engine::manifest::Output {
            format: "uki",
            bytes: uki.len() as u64,
            sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(uki)),
        };
        crate::slot::tests::a_record("gw", (version, "13.8"), (uki, verity), vec![output]).json()
    }

    /// The report of `machine` of `project` running `version` verified
    /// against `root_hash`, marked good, kept in the store of `keys` as a
    /// publication keeps the report it read settled.
    pub(crate) fn reported(
        keys: &Path,
        (project, machine): (&str, &str),
        version: &str,
        root_hash: [u8; 32],
    ) {
        store(keys)
            .reported(&Report {
                project: project.to_owned(),
                machine: machine.to_owned(),
                version: version.to_owned(),
                root_hash,
                boot: Boot::Good,
                minimum: None,
                admission: Admission::None,
                rejoin: Rejoin::None,
                published: None,
                pending: None,
            })
            .expect("kept");
    }

    /// The UKI of `version` as the store of `keys` keeps it.
    fn uki_of(keys: &Path, version: &str) -> PathBuf {
        keys.join("published")
            .join(version)
            .join(format!("{version}.efi"))
    }

    /// What `field` says, for a person.
    fn said(field: &Field) -> String {
        match field {
            Field::NotAsked(why) => why.to_string(),
            Field::Kept(former) => former.to_string(),
        }
    }

    /// Verifies: REQ-UPDATE-265, REQ-UPDATE-266. Technique: partition -- no store, a store
    /// held, one that keeps nothing, a version pushed and not read settled, a report of another
    /// machine, a report of a version not kept, and a report of a version kept. Oracle:
    /// specification -- decision 0098 (the report says what runs; the store keeps every version
    /// pushed) and roadmap M16.3 (not asked, with the reason).
    #[test]
    fn a_machine_s_field_version_is_the_one_its_kept_report_names_or_why_none_is_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = directory.path().join("keys");
        let asked = || of("office", "gw", &keys).expect("asked");
        // Nothing published from here: no store, or one that keeps nothing.
        assert_eq!(asked(), Field::NotAsked(Unasked::Unpublished));
        drop(store(&keys));
        assert_eq!(asked(), Field::NotAsked(Unasked::Unpublished));
        // A store a publication holds: taken, never waited for.
        let held = store(&keys);
        assert_eq!(asked(), Field::NotAsked(Unasked::Held));
        drop(held);
        // A store that cannot be taken: what taking it said.
        let lock = keys.join("published/lock");
        std::fs::remove_file(&lock).expect("taken away");
        std::fs::create_dir(&lock).expect("made");
        let unread = asked();
        let Field::NotAsked(Unasked::Unread { why }) = &unread else {
            panic!("a store that cannot be taken is read: {unread:?}");
        };
        assert!(
            why.starts_with(&format!("opening {}: ", lock.display())),
            "{why}"
        );
        assert_eq!(
            said(&unread),
            format!("its store of versions could not be taken: {why}")
        );
        std::fs::remove_dir(&lock).expect("taken away");
        // A version kept, and no report: pushed, and not read settled since.
        let root_hash = kept(&keys, "20240101t0000z", 1);
        assert_eq!(asked(), Field::NotAsked(Unasked::Unsettled));
        // The keys of another machine.
        reported(&keys, ("office", "db"), "20240101t0000z", root_hash);
        let elsewhere = asked();
        assert_eq!(
            elsewhere,
            Field::NotAsked(Unasked::Elsewhere {
                project: "office".to_owned(),
                machine: "db".to_owned()
            })
        );
        // A report of a version the store does not keep.
        reported(&keys, ("office", "gw"), "20240201t0000z", root_hash);
        let unkept = asked();
        assert_eq!(
            unkept,
            Field::NotAsked(Unasked::Unkept {
                version: "20240201t0000z".to_owned()
            })
        );
        // A report of the version kept, by its root hash: that version, its
        // finished build kept whole.
        reported(&keys, ("office", "gw"), "20240101t0000z", root_hash);
        let uki = uki_of(&keys, "20240101t0000z");
        let former = asked();
        assert_eq!(
            former,
            Field::Kept(Former {
                version: "20240101t0000z".to_owned(),
                root_hash,
                uki: uki.clone(),
            })
        );
        for file in crate::publish::store::finished(&uki) {
            assert!(file.is_file(), "{}", file.display());
        }
        // What each says, for a person.
        assert_eq!(
            [
                Field::NotAsked(Unasked::Unpublished),
                Field::NotAsked(Unasked::Held),
                Field::NotAsked(Unasked::Unsettled),
                elsewhere,
                unkept,
                former
            ]
            .map(|field| said(&field)),
            [
                "nothing was published to it from here, so what it runs is not known here"
                    .to_owned(),
                "another command holds its store of versions -- a publication to it under way, or \
                 another test asking it at the same moment: what it runs is asked again once the \
                 store is let go"
                    .to_owned(),
                "it was pushed a version and not read settled since -- a publication cut off, \
                 refused or fallen back: what it runs is known again once a publication reads it"
                    .to_owned(),
                "the store of versions asked is db's of office: the keys named are not its own"
                    .to_owned(),
                "it said it runs 20240201t0000z, which its store does not keep: a machine's \
                 version becomes known here with the first publication from here, which keeps \
                 every version it pushes, and 20240201t0000z came another way -- installed by its \
                 stick, or pushed from another computer -- or was taken away since"
                    .to_owned(),
                format!(
                    "runs 20240101t0000z in the field, as a publication from here last read it: \
                     its finished build is kept whole at {}, held to its build's record and to the \
                     root hash {} it said",
                    uki.display(),
                    atomos_hexadecimal::encode(root_hash)
                ),
            ]
        );
    }

    /// Verifies: REQ-UPDATE-266. Technique: partition -- the version kept is another image of the
    /// same inputs' moment than the one the machine said it runs. Oracle: specification -- decision
    /// 0061 (a system is its root hash) and roadmap M16.3 (an image that is not identical is never
    /// the field's version).
    #[test]
    fn another_image_of_the_same_moment_is_said_with_both_root_hashes_and_never_taken() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = directory.path().join("keys");
        let kept_hash = kept(&keys, "20240101t0000z", 1);
        let field_hash = [9; 32];
        reported(&keys, ("office", "gw"), "20240101t0000z", field_hash);
        let uki = uki_of(&keys, "20240101t0000z");
        let asked = of("office", "gw", &keys).expect("asked");
        let Field::NotAsked(why) = &asked else {
            panic!("another image taken for the field's version: {asked:?}");
        };
        assert_eq!(
            why,
            &Unasked::NotIdentical {
                version: "20240101t0000z".to_owned(),
                field: field_hash,
                kept: kept_hash,
                uki: uki.clone(),
            }
        );
        assert!(why.is_finding());
        assert_eq!(
            why.to_string(),
            format!(
                "it runs 20240101t0000z verified against the root hash {}, and the image kept \
                 under 20240101t0000z, {}, names {}: another image of the same inputs' moment, \
                 never taken for the version it runs",
                atomos_hexadecimal::encode(field_hash),
                uki.display(),
                atomos_hexadecimal::encode(kept_hash)
            )
        );
        let findings = [
            Unasked::Unpublished,
            Unasked::Held,
            Unasked::Unread { why: String::new() },
            Unasked::Unsettled,
            Unasked::Elsewhere {
                project: String::new(),
                machine: String::new(),
            },
            Unasked::Unkept {
                version: String::new(),
            },
        ]
        .map(|why| why.is_finding());
        assert_eq!(findings, [false, false, true, false, false, false]);
    }

    /// Verifies: REQ-UPDATE-265. Technique: partition, one invalid class at a time -- a report that
    /// does not read, a UKI its record does not name, a record that does not read, a record of
    /// another version, a file of the finished build missing, a UKI whose command line names no
    /// root hash. Oracle: specification --
    /// decision 0098 (the report is the machine's, and a version is kept whole as published).
    #[test]
    fn a_store_that_does_not_hold_together_is_said_naming_what_and_where() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = directory.path().join("keys");
        let root_hash = kept(&keys, "20240101t0000z", 1);
        let report = keys.join("published").join("report");
        let refused =
            || atomos_error::said(of("office", "gw", &keys).expect_err("refused").as_ref());
        std::fs::write(&report, "no report").expect("written");
        assert!(
            refused().starts_with(&format!("reading {}: ", report.display())),
            "{}",
            refused()
        );
        reported(&keys, ("office", "gw"), "20240101t0000z", root_hash);
        let uki = uki_of(&keys, "20240101t0000z");
        let record = uki.with_extension("manifest.json");
        let again = |what: &str| {
            format!(
                "{what}: take {} away and publish a build of the version again",
                keys.join("published/20240101t0000z").display()
            )
        };
        let image = std::fs::read(&uki).expect("the UKI");
        std::fs::write(&uki, b"another file").expect("written");
        assert_eq!(
            refused(),
            format!(
                "{} is not the UKI {} names: the store keeps another file under the version than \
                 its build wrote -- take {} away and publish a build of the version again",
                uki.display(),
                record.display(),
                keys.join("published/20240101t0000z").display()
            )
        );
        std::fs::write(&uki, &image).expect("written");
        std::fs::write(&record, "{}").expect("written");
        assert!(
            refused().starts_with(&format!("reading {}: ", record.display())),
            "{}",
            refused()
        );
        // A record naming the UKI kept, of another version.
        let verity = atomos_image::verity::write(&[0; 4 * 4096], [7; 32])
            .expect("held")
            .verity;
        std::fs::write(&record, record_of("20231201t0000z", &image, &verity)).expect("written");
        assert_eq!(
            refused(),
            again(&format!(
                "{} is the record of 20231201t0000z, kept under 20240101t0000z",
                record.display()
            ))
        );
        // A file of its finished build missing.
        std::fs::write(&record, record_of("20240101t0000z", &image, &verity)).expect("written");
        let loader = uki.with_extension("loader.efi");
        std::fs::remove_file(&loader).expect("taken away");
        assert_eq!(
            refused(),
            again(&format!(
                "{} keeps no {}, which its finished build wrote",
                keys.join("published/20240101t0000z").display(),
                loader.display()
            ))
        );
        std::fs::write(&loader, b"MZ").expect("written");
        // A UKI its record names, and whose command line names no root hash.
        let unhashed = crate::testing::enrolling::tests::an_image_saying("root=/dev/nothing");
        std::fs::write(&uki, &unhashed).expect("written");
        std::fs::write(&record, record_of("20240101t0000z", &unhashed, &verity)).expect("written");
        assert_eq!(
            refused(),
            again(&format!(
                "the command line of {} names no root hash, as every build of atomos signs one \
                 into it",
                uki.display()
            ))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-UPDATE-265, REQ-UPDATE-266. Technique: property -- any system kept, and
        /// the machine running it or another of the same version. Oracle: specification --
        /// decision 0061 (a system is its root hash): the version kept is taken exactly where the
        /// machine runs its system, and said not identical otherwise.
        #[test]
        fn the_version_kept_is_taken_exactly_where_the_machine_runs_its_system(
            seed in any::<u8>(),
            same in any::<bool>(),
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let keys = directory.path().join("keys");
            let kept_hash = kept(&keys, "20240101t0000z", seed);
            let other = tempfile::tempdir().expect("a directory");
            let run_seed = if same { seed } else { seed.wrapping_add(1) };
            let run_hash = kept(&other.path().join("keys"), "20240101t0000z", run_seed);
            reported(&keys, ("office", "gw"), "20240101t0000z", run_hash);
            let taken = matches!(
                of("office", "gw", &keys).expect("asked"),
                Field::Kept(Former { root_hash, .. }) if root_hash == kept_hash
            );
            prop_assert_eq!(taken, same);
        }
    }

    /// Verifies: REQ-UPDATE-264, REQ-UPDATE-278. Technique: state-transition -- none kept, kept,
    /// kept again over it, taken away, taken away when none is. Oracle: relation -- a round trip:
    /// decision 0098's report has one way of being written.
    #[test]
    fn the_report_kept_is_the_machine_s_as_it_said_it_and_none_once_taken_away() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = directory.path().join("keys");
        let read = || store(&keys).report().expect("read");
        assert_eq!(read(), None);
        reported(&keys, ("office", "gw"), "20240101t0000z", [1; 32]);
        reported(&keys, ("office", "gw"), "20240201t0000z", [2; 32]);
        let said = std::fs::read(keys.join("published/report")).expect("kept");
        let report = read().expect("a report");
        assert_eq!(said, report.text().into_bytes());
        assert_eq!(
            (report.version.as_str(), report.root_hash),
            ("20240201t0000z", [2; 32])
        );
        store(&keys).unreported().expect("taken away");
        assert_eq!(read(), None);
        store(&keys).unreported().expect("none to take away");
    }

    /// Verifies: REQ-UPDATE-264, REQ-UPDATE-278. Technique: partition, the invalid class -- a
    /// report's place the file system will not keep, read or take a file at. Oracle:
    /// specification -- every failure is said with what it was doing and where.
    #[test]
    fn a_report_that_cannot_be_kept_read_or_taken_away_is_said_with_its_place() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = directory.path().join("keys");
        let store = store(&keys);
        let at = keys.join("published/report");
        std::fs::create_dir_all(at.join("inside")).expect("made");
        let said = |error: atomos_error::Error| atomos_error::said(error.as_ref());
        let report = Report {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20240101t0000z".to_owned(),
            root_hash: [1; 32],
            boot: Boot::Good,
            minimum: None,
            admission: Admission::None,
            rejoin: Rejoin::None,
            published: None,
            pending: None,
        };
        let kept = said(store.reported(&report).expect_err("refused"));
        assert!(
            kept.starts_with(&format!(
                "keeping the machine's report as {}: ",
                at.display()
            )),
            "{kept}"
        );
        let read = said(store.report().expect_err("refused"));
        assert!(
            read.starts_with(&format!("reading {}: ", at.display())),
            "{read}"
        );
        let taken = said(store.unreported().expect_err("refused"));
        assert!(
            taken.starts_with(&format!("taking {} away before the push: ", at.display())),
            "{taken}"
        );
    }
}
