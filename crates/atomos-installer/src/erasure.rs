// SPDX-License-Identifier: Apache-2.0

//! What an installation finds on the disks it is to write, and what it asks
//! of a person before it writes over anything they hold (realuse-r4-1; Q-471,
//! "the installer stick, which updates keeping data"): one model, decided
//! once for every disk before anything is written, which atomos Setup says
//! on its console and its storage dialogue's last screen renders (roadmap
//! M19.32's erasure, 06-setupdialogue) -- never a second.
//!
//! - **Every disk blank** ([`Found::Blank`]): installed as it is; there is
//!   nothing to lose.
//! - **The machine installed already** ([`Found::Installed`]): a disk
//!   whose table atomos wrote for this machine and this disk
//!   ([`crate::contents::Holds::of_this`]). The update that keeps its data
//!   comes first; a new installation over it is a second, separate choice,
//!   which erases what [`Erasure`] names.
//! - **Anything else recognised** ([`Found::Recognised`]): another
//!   machine's atomos installation, another system's partitions, a pool's
//!   member whose installation names nothing -- the same [`Erasure`].
//!
//! An erasure is confirmed disk by disk by a word typed out, and by nothing
//! else: whatever else is answered, or nothing, writes nothing
//! ([`Erasure::questions`]). atomos Setup and `atomos install` ask it the
//! one way ([`confirmed`]): one act, one confirmation. Setup's question
//! waits [`ANSWERED_WITHIN`] at most, and says so as it is asked. The word is the name of the machine found on
//! the disk -- the machine installed for its own installation, another
//! machine's for that one's, so that nobody confirms another's erasure by
//! the habit of typing the machine they install (the coordinator, 2026-12-29
//! evening) -- and the disk's serial where no name can be read. What a disk
//! holds is read by [`crate::contents`], through what its admission opened.

use std::path::PathBuf;
use std::time::Duration;

use crate::contents::Holds;
use crate::install::Target;

/// How long a question before an erasure waits for its word at atomos
/// Setup's console: half an hour (the coordinator, 2026-12-30, on the
/// independent review of realuse-r4-1, decision 2) -- then it ends
/// unanswered, and nothing is written. The write's own time starts after
/// it, whenever the answer came.
pub const ANSWERED_WITHIN: Duration = Duration::from_mins(30);

/// What the disks of an installation hold, decided once for all of them
/// before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Every disk holds nothing: installed as it is, nobody asked.
    Blank,
    /// A disk holds the installation of the machine installed: the update
    /// that keeps its data comes first (Q-471), and a new installation is a
    /// choice of its own, the erasure confirmed by the machine's name.
    Installed(Erasure),
    /// A disk holds anything else: written over only once the erasure is
    /// confirmed by the machine's name.
    Recognised(Erasure),
}

/// What a new installation erases: each disk that holds anything, for the
/// machine installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Erasure {
    /// The machine installed.
    pub machine: String,
    /// Each disk that holds anything, in the order the installation writes
    /// them: never empty.
    pub disks: Vec<Erased>,
}

/// A disk erased by a new installation, and what is lost with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Erased {
    /// Where it was found.
    pub path: PathBuf,
    /// What it is, by the one description of a disk: its maker and model,
    /// its size and its serial ([`crate::device::said`]).
    pub said: String,
    /// The serial the settings name it by.
    pub serial: String,
    /// What it is to carry, as a message says it after the disk: of the
    /// boot set, of a pool, or of both ([`atomos_settings::Role::said`]).
    pub of: String,
    /// What it holds.
    pub holds: Holds,
    /// Whether what it holds is the installation of the machine installed
    /// ([`Holds::of_this`]).
    pub this: bool,
}

impl Found {
    /// What the disks `targets` hold, for an installation of the machine
    /// `machine`: blank where none holds anything; the machine installed
    /// where any holds its installation; anything else recognised where
    /// another holds anything at all.
    #[must_use]
    pub fn of(machine: &str, targets: &[Target]) -> Self {
        let disks: Vec<Erased> = targets
            .iter()
            .filter(|target| target.holds != Holds::Nothing)
            .map(|target| Erased {
                path: target.path.clone(),
                said: target.said.clone(),
                serial: target.serial.clone(),
                of: target.role.said(|member| &member.pool),
                holds: target.holds.clone(),
                this: target.holds.of_this(machine, &target.serial),
            })
            .collect();
        if disks.is_empty() {
            return Self::Blank;
        }
        let installed = disks.iter().any(|disk| disk.this);
        let erasure = Erasure {
            machine: machine.to_owned(),
            disks,
        };
        if installed {
            Self::Installed(erasure)
        } else {
            Self::Recognised(erasure)
        }
    }

    /// What a new installation would erase: nothing on blank disks.
    #[must_use]
    pub fn erasure(&self) -> Option<&Erasure> {
        match self {
            Self::Blank => None,
            Self::Installed(erasure) | Self::Recognised(erasure) => Some(erasure),
        }
    }
}

impl Erasure {
    /// The disks of it that hold the machine's own installation.
    pub fn of_this(&self) -> impl Iterator<Item = &Erased> {
        self.disks.iter().filter(|disk| disk.this)
    }

    /// What a person is asked before anything is erased: one question for
    /// each word that confirms an erasure, the disks it confirms beside it,
    /// in the order the disks are written. Every one must be answered by
    /// its word before anything is written.
    #[must_use]
    pub fn questions(&self) -> Vec<Question> {
        let mut questions: Vec<Question> = Vec::new();
        for disk in &self.disks {
            let word = disk.word(&self.machine);
            match questions.iter_mut().find(|question| question.word == word) {
                Some(question) => question.disks.push(disk.clone()),
                None => questions.push(Question {
                    machine: self.machine.clone(),
                    word,
                    disks: vec![disk.clone()],
                }),
            }
        }
        questions
    }
}

/// The word that confirms the erasure of a disk: whose name, or the disk's
/// serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Word {
    /// The name of the machine whose installation the disk holds: the
    /// machine installed, or another.
    Machine(String),
    /// The disk's serial, where the disk names no machine that can be read.
    Serial(String),
}

impl Word {
    /// What is typed.
    #[must_use]
    pub fn typed(&self) -> &str {
        match self {
            Self::Machine(name) | Self::Serial(name) => name,
        }
    }
}

/// One question before an erasure: the disks the one word confirms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The machine installed.
    pub machine: String,
    /// The word that confirms it, typed out.
    pub word: Word,
    /// The disks it erases: never empty.
    pub disks: Vec<Erased>,
}

impl Question {
    /// Where its disks were found, `and` between two.
    #[must_use]
    pub fn paths(&self) -> String {
        self.disks
            .iter()
            .map(|disk| disk.path.display().to_string())
            .collect::<Vec<_>>()
            .join(" and ")
    }
}

/// As a person is asked it -- `Installing box anew erases everything on
/// /dev/sda; anything but other's name, the machine it holds, or Enter
/// alone, writes nothing.` -- the word to type said after it by whoever
/// asks.
impl std::fmt::Display for Question {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let whose = match &self.word {
            Word::Machine(name) if *name == self.machine => "its name".to_owned(),
            Word::Machine(name) => format!("{name}'s name, the machine it holds"),
            // A serial is one disk's alone.
            Word::Serial(serial) => format!("its serial, {serial}"),
        };
        write!(
            formatter,
            "Installing {} anew erases everything on {}; anything but {whose}, or Enter alone, \
             writes nothing.",
            self.machine,
            self.paths()
        )
    }
}

impl Erased {
    /// The word that confirms its erasure, for an installation of
    /// `machine`: `machine` where it holds that machine's own installation;
    /// the machine its installation names, where it names one that can be
    /// typed -- a hostname's letters, digits and hyphens, at most 63, which
    /// is all a person can be asked to type and all a console shows as it
    /// is -- and that is not `machine`; otherwise its serial.
    fn word(&self, machine: &str) -> Word {
        if self.this {
            return Word::Machine(machine.to_owned());
        }
        match &self.holds {
            // Never the machine installed on a disk not its own -- a table
            // written for it on another serial, settings renamed to it --
            // which the habit of installing it would type.
            Holds::Atomos {
                machine: Some(found),
                ..
            } if typable(found) && found != machine => Word::Machine(found.clone()),
            _ => Word::Serial(self.serial.clone()),
        }
    }
}

/// Whether `name` is a name a person can be asked to type: a hostname's
/// label, letters, digits and hyphens, 1 to 63 of them.
fn typable(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// How a question before an erasure was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Its word, typed out in full: its disks may be erased.
    Typed,
    /// Anything else: another word, Enter alone, the end of input.
    Other,
    /// Nothing, within the time the question waits ([`ANSWERED_WITHIN`]).
    Unanswered,
    /// Nobody could be asked: no terminal, no console.
    Nobody,
}

/// How a question is asked: put to whoever answers it, and how it was
/// answered.
pub type Ask<'a> = &'a dyn Fn(&Question) -> Result<Answer, crate::Error>;

/// How a program asks before an erasure.
pub struct Asking<'a> {
    /// The program, as a person calls it: `atomos Setup`.
    pub program: &'a str,
    /// The version it installs.
    pub version: &'a str,
    /// What keeps the data of a machine installed already instead, said
    /// after the update that keeps it, which no program makes yet.
    pub keeping: &'a str,
    /// How it asks a question: none where each was answered in advance
    /// (`atomos install --yes`).
    pub ask: Option<Ask<'a>>,
}

/// Said as the program, the version and what keeps the data, and whether it
/// asks: how it asks is code, which says nothing.
impl std::fmt::Debug for Asking<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Asking")
            .field("program", &self.program)
            .field("version", &self.version)
            .field("keeping", &self.keeping)
            .field("asks", &self.ask.is_some())
            .finish()
    }
}

/// Disks that hold anything, whose erasure was not confirmed by its word
/// typed out -- the name of the machine found on them, or a disk's serial
/// -- answered otherwise, unanswered, or with nobody to ask: nothing
/// written (realuse-r4-1) -- the catalogue's `erasure-unconfirmed`.
#[derive(Debug, thiserror::Error)]
#[error(
    "nothing has been written: installing {machine} anew erases everything on {disks}, which \
     only {word} typed out confirms, and {} (`{}`)",
    unconfirmed_by(*.answer),
    atomos_hardware::ERASURE_UNCONFIRMED
)]
pub struct Unconfirmed {
    /// The machine installed.
    pub machine: String,
    /// The disks the question erases, by where they were found.
    pub disks: String,
    /// The word that confirms it.
    pub word: String,
    /// How it was answered.
    pub answer: Answer,
}

/// Why `answer` confirmed nothing, as [`Unconfirmed`] says it.
fn unconfirmed_by(answer: Answer) -> String {
    match answer {
        Answer::Typed | Answer::Other => "it was not typed".to_owned(),
        Answer::Unanswered => format!(
            "nobody answered within {} minutes",
            ANSWERED_WITHIN.as_secs() / 60
        ),
        Answer::Nobody => "there is no terminal or console to ask on".to_owned(),
    }
}

/// What the disks `found` holds, said on `output` before anything is
/// written, and written over only as `asking` confirms it: blank disks go
/// on unasked; on a machine installed already the update that keeps its
/// data is said first, with what keeps it instead, as no program makes it
/// yet (Q-471); a new installation -- there, and over anything else a disk
/// holds -- erases what each disk holds, said disk by disk, and goes on
/// only once each question's word is typed out ([`Erasure::questions`]).
///
/// # Errors
///
/// [`Unconfirmed`], as [`crate::Error::FrontEnd`], where a question was
/// answered otherwise, not at all, or nobody could be asked; what asking
/// said where it could not ask.
pub fn confirmed(
    found: &Found,
    output: &atomos_output::Output,
    asking: &Asking<'_>,
) -> Result<(), crate::Error> {
    let Some(erasure) = found.erasure() else {
        return Ok(());
    };
    let (machine, program) = (&erasure.machine, asking.program);
    if let Found::Installed(_) = found {
        for disk in erasure.of_this() {
            output.note(&format!("{program} found {machine} installed: {disk}"));
        }
        output.note(&format!(
            "The update that keeps {machine}'s data and brings it version {} comes first, and \
             {program} does not make it yet, so nothing has been written: {}",
            asking.version, asking.keeping
        ));
        output.note(&format!(
            "Installing {machine} anew instead erases everything on these disks:"
        ));
    } else {
        output.note(&format!(
            "Installing {machine} erases everything on these disks, which hold data:"
        ));
    }
    for disk in &erasure.disks {
        output.note(&disk.to_string());
    }
    // Every question answered by its word before anything is written: one
    // left unconfirmed writes nothing on any disk.
    let questions = erasure.questions();
    if let Some(ask) = asking.ask {
        for question in &questions {
            let answer = ask(question)?;
            if answer != Answer::Typed {
                return Err(crate::Error::FrontEnd(Box::new(Unconfirmed {
                    machine: machine.clone(),
                    disks: question.paths(),
                    word: question.word.typed().to_owned(),
                    answer,
                })));
            }
        }
    }
    let paths: Vec<String> = questions.iter().map(Question::paths).collect();
    output.note(&format!(
        "{machine} is installed anew: everything on {} is erased",
        paths.join(" and ")
    ));
    Ok(())
}

/// As a person reads it: the disk by the one description, what it is to
/// carry -- of the boot set, of a pool, or of both -- and what it holds -- `/dev/sda (sda: QEMU
/// HARDDISK,
/// 24.0 GiB, serial TEST-DISK-1), the disk TEST-DISK-1 of the pool data,
/// which holds the atomos installation of box (version 20261229t1000z; the
/// pool data, 25.4 GB)`.
impl std::fmt::Display for Erased {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} ({}), the disk {}{}, which {}",
            self.path.display(),
            self.said,
            self.serial,
            self.of,
            self.holds
        )
    }
}

#[cfg(test)]
mod tests {
    use atomos_boot_disk::gpt::Guid;
    use proptest::prelude::*;

    use super::{Erased, Found, Word};
    use crate::contents::Holds;

    /// A disk of the pool `data`, by the serial `serial`, holding `holds`.
    fn target(serial: &str, holds: Holds) -> crate::install::Target {
        crate::install::Target {
            role: atomos_settings::Role::Member(crate::install::Member {
                pool: "data".to_owned(),
                number: 1,
                partition: Guid::from_bytes([9; 16]),
            }),
            serial: serial.to_owned(),
            identification: crate::serial::Identification::BySerial,
            path: format!("/dev/{}", serial.to_ascii_lowercase()).into(),
            bytes: 24 << 30,
            sector: atomos_boot_disk::sector::Size::Bytes512,
            device: true,
            numbers: (8, 0),
            said: format!("{serial}: QEMU HARDDISK, 24.0 GiB"),
            holds,
        }
    }

    /// The atomos installation atomos writes on the disk `serial` for
    /// `owner`, whole: its record, its settings naming it, the project's
    /// UKI and its pool's member.
    fn installed(owner: &str, serial: &str) -> Holds {
        Holds::Atomos {
            disk: crate::layout::disk_guid(owner, serial),
            record: true,
            machine: Some(owner.to_owned()),
            versions: vec!["20261229t1000z".to_owned()],
            members: vec![crate::contents::Member {
                bytes: 1 << 30,
                content: atomos_pools_model::Content::Empty,
            }],
        }
    }

    #[test]
    fn what_the_disks_hold_is_decided_once_for_all_of_them() {
        // Requirement: realuse-r4-1 (the coordinator's rulings 1-3): blank
        // disks install as they are; the machine's own installation on any
        // disk makes the case of the machine installed, whatever else the
        // others hold; anything else recognised its own case; an erasure
        // names each disk that holds anything, in the order written, and
        // never a blank one. Technique: partition over the disks' contents,
        // alone and side by side. Oracle: the rulings' three cases.
        assert_eq!(Found::of("box", &[]), Found::Blank);
        assert_eq!(
            Found::of(
                "box",
                &[target("S1", Holds::Nothing), target("S2", Holds::Nothing)]
            ),
            Found::Blank
        );
        let own = target("S1", installed("box", "S1"));
        let found = Found::of("box", &[target("S2", Holds::Nothing), own.clone()]);
        assert!(matches!(found, Found::Installed(_)), "{found:?}");
        let erasure = found.erasure().expect("an erasure");
        assert_eq!(erasure.machine, "box");
        assert_eq!(
            erasure
                .disks
                .iter()
                .map(|disk| (disk.serial.as_str(), disk.this))
                .collect::<Vec<_>>(),
            [("S1", true)]
        );
        assert_eq!(erasure.of_this().count(), 1);
        assert_eq!(found.erasure(), Some(erasure));
        // Beside another's: still the machine installed, both erased.
        let found = Found::of(
            "box",
            &[
                target("S2", Holds::Partitions),
                own,
                target("S3", Holds::Nothing),
            ],
        );
        assert!(matches!(found, Found::Installed(_)), "{found:?}");
        let erasure = found.erasure().expect("an erasure");
        assert_eq!(
            erasure
                .disks
                .iter()
                .map(|disk| (disk.serial.as_str(), disk.this))
                .collect::<Vec<_>>(),
            [("S2", false), ("S1", true)]
        );
        // Another machine's installation, another system's partitions, and
        // this machine's table on another serial are anything else.
        for holds in [
            installed("other", "S1"),
            Holds::Partitions,
            installed("box", "S2"),
        ] {
            let found = Found::of("box", &[target("S1", holds.clone())]);
            assert!(
                matches!(found, Found::Recognised(_)),
                "{holds:?}: {found:?}"
            );
            let erasure = found.erasure().expect("an erasure");
            assert_eq!(erasure.of_this().count(), 0);
            assert_eq!(erasure.disks[0].holds, holds);
        }
        assert_eq!(Found::Blank.erasure(), None);
    }

    /// What a disk a property lays out holds, before Setup reads it.
    #[derive(Debug, Clone, Copy)]
    enum Laid {
        /// Nothing: a blank disk.
        Blank,
        /// A DOS partition table with one partition: another system's.
        Dos,
        /// The installation the installer itself lays out and writes, for
        /// the machine and on the disk of the serial given.
        Installed(&'static str, &'static str),
    }

    /// A disk of `bytes` at `path`, laid out as `laid` says -- an
    /// installation by the installer's own layout and writer, the
    /// machine's ID, settings and members' list on its ESP as an
    /// installation writes them -- and what reading it before it is written
    /// over says it holds, as an installation reads it: through what its
    /// admission opened.
    fn laid_and_read(path: &std::path::Path, bytes: u64, laid: Laid) -> Holds {
        let file = std::fs::File::create(path).expect("a disk");
        file.set_len(bytes).expect("sparse");
        match laid {
            Laid::Blank => {}
            Laid::Dos => {
                let mut front = [0u8; 512];
                front[446 + 4] = 0x83;
                front[510..].copy_from_slice(&[0x55, 0xaa]);
                std::os::unix::fs::FileExt::write_all_at(&file, &front, 0).expect("written");
            }
            Laid::Installed(owner, serial) => {
                let declared = crate::declared::tests::declared(
                    owner,
                    vec![crate::declared::Pool {
                        name: "data".to_owned(),
                        disks: 1,
                        least: 512 << 20,
                        external: false,
                    }],
                );
                // The one disk of a single boot disk's set, which carries
                // the pool's member after the boot region.
                let target = crate::install::Target {
                    role: atomos_settings::Role::BootAndMember(crate::install::Member {
                        pool: "data".to_owned(),
                        number: 1,
                        partition: Guid::from_bytes([9; 16]),
                    }),
                    path: path.to_owned(),
                    bytes,
                    device: false,
                    numbers: (0, 0),
                    ..target(serial, Holds::Nothing)
                };
                let settings = format!("hostname: {owner}\n");
                let mut beside = Vec::from(crate::install::beside(
                    "0123456789abcdef0123456789abcdef\n",
                    settings.as_bytes(),
                    "",
                ));
                // The version's UKI, the project's, where a whole
                // installation keeps it.
                let uki = signed_uki();
                beside.push(atomos_fat::write::File {
                    path: "EFI/ATOMOS/atomos_20261229t1000z.efi",
                    contents: &uki,
                });
                let layouts = crate::install::laid_out(
                    &declared,
                    (b"MZ a UKI", &beside),
                    None,
                    std::slice::from_ref(&target),
                    owner,
                )
                .expect("laid out");
                let admitted =
                    crate::admission::admitted(path, &crate::admission::WholeDiskExclusive, None)
                        .expect("admitted");
                let directory = path.parent().expect("its directory");
                crate::install::written(
                    (&[target], vec![admitted.disk]),
                    &layouts,
                    crate::install::Staging {
                        at: directory,
                        what: "a test's directory",
                    },
                    &atomos_output::Output::new(false),
                )
                .expect("written");
            }
        }
        crate::admission::admitted(path, &crate::admission::WholeDiskExclusive, None)
            .expect("admitted")
            .holds(Some(&signers()))
            .expect("read")
    }

    /// The certificates of the test project's keys.
    fn signers() -> atomos_image::signed_data::Vouching {
        atomos_image::signed_data::Vouching::read_pem(&atomos_testkit::secure_boot::PROJECT.pem())
            .expect("the project's certificate")
    }

    /// A UKI of `20261229t1000z`, the test project's.
    fn signed_uki() -> Vec<u8> {
        crate::contents::tests::uki_of("20261229t1000z", &atomos_testkit::secure_boot::PROJECT)
    }

    proptest! {
        // Each case writes a disk of 24 GiB, sparse, by the installer's
        // own writer: a few dozen cover the three kinds of disk, the two
        // machines and the two serials many times over (§5d rule 34).
        #![proptest_config(atomos_testkit::properties::with_cases(24))]

        /// realuse-r4-1, the coordinator's ruling 1: for any machine Setup
        /// installs and any disk -- blank, another system's, or an
        /// installation the installer itself wrote for one machine on one
        /// disk -- what the disks hold is blank exactly where nothing is
        /// there, this machine's installation exactly where the installer
        /// wrote it for this machine on this disk, and anything else
        /// otherwise. Oracle: what the installer's own layout and writer
        /// were told to lay out, independent of the reader under test.
        #[test]
        fn the_case_is_the_one_the_disk_was_laid_out_for(
            chosen in proptest::sample::select(vec!["box", "gw"]),
            laid in prop_oneof![
                Just(Laid::Blank),
                Just(Laid::Dos),
                (
                    proptest::sample::select(vec!["box", "gw"]),
                    proptest::sample::select(vec!["S1", "S2"]),
                )
                    .prop_map(|(owner, serial)| Laid::Installed(owner, serial)),
            ],
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join("disk.raw");
            let holds = laid_and_read(&path, 24 << 30, laid);
            // The settings name the disk S1.
            let found = Found::of(chosen, &[target("S1", holds)]);
            match laid {
                Laid::Blank => prop_assert_eq!(found, Found::Blank),
                Laid::Installed(owner, "S1") if owner == chosen => {
                    prop_assert!(matches!(found, Found::Installed(_)), "{:?}", found);
                }
                Laid::Dos | Laid::Installed(..) => {
                    prop_assert!(matches!(found, Found::Recognised(_)), "{:?}", found);
                }
            }
        }
    }

    #[test]
    fn each_erasure_is_confirmed_by_the_name_found_on_the_disk_or_its_serial() {
        // Requirement: the coordinator's ruling of 2026-12-29 evening on
        // realuse-r4-1: another machine's disk is confirmed by the name of
        // the machine found on it, not the one installed, so that nobody
        // confirms by habit -- and so never by the name installed on a disk
        // not its own; where no name can be read, by the disk's serial; the
        // machine's own by its name. Technique: partition over
        // what a disk holds, and a name that cannot be typed (boundary: 63
        // and 64 characters). Oracle: the ruling.
        let own = target("S1", installed("box", "S1"));
        let other = target("S2", installed("other", "S2"));
        let nameless = target(
            "S3",
            Holds::Atomos {
                disk: Guid::from_bytes([3; 16]),
                record: false,
                machine: None,
                versions: Vec::new(),
                members: Vec::new(),
            },
        );
        let found = Found::of(
            "box",
            &[
                own,
                other,
                target("S4", Holds::Partitions),
                nameless,
                target("S5", installed("other", "S5")),
                // `box`'s table on another serial: not this disk's own.
                target("S6", installed("box", "S2")),
            ],
        );
        let erasure = found.erasure().expect("an erasure");
        let questions = erasure.questions();
        let asked: Vec<(Word, Vec<&str>)> = questions
            .iter()
            .map(|question| {
                (
                    question.word.clone(),
                    question
                        .disks
                        .iter()
                        .map(|disk| disk.serial.as_str())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            asked,
            [
                (Word::Machine("box".to_owned()), vec!["S1"]),
                (Word::Machine("other".to_owned()), vec!["S2", "S5"]),
                (Word::Serial("S4".to_owned()), vec!["S4"]),
                (Word::Serial("S3".to_owned()), vec!["S3"]),
                (Word::Serial("S6".to_owned()), vec!["S6"]),
            ]
        );
        for (name, word) in [
            ("a".repeat(63), Word::Machine("a".repeat(63))),
            ("a".repeat(64), Word::Serial("S2".to_owned())),
            ("other\u{1b}[2J".to_owned(), Word::Serial("S2".to_owned())),
            ("other box".to_owned(), Word::Serial("S2".to_owned())),
            // Settings renamed to the machine installed, on a disk not its
            // own: never the habit's word.
            ("box".to_owned(), Word::Serial("S2".to_owned())),
            (String::new(), Word::Serial("S2".to_owned())),
        ] {
            let holds = Holds::Atomos {
                disk: Guid::from_bytes([2; 16]),
                record: true,
                machine: Some(name.clone()),
                versions: Vec::new(),
                members: Vec::new(),
            };
            let found = Found::of("box", &[target("S2", holds)]);
            let questions = found.erasure().expect("an erasure").questions();
            assert_eq!(questions.len(), 1, "{name:?}");
            assert_eq!(questions[0].word, word, "{name:?}");
            assert_eq!(questions[0].word.typed(), word.typed());
        }
    }

    #[test]
    fn a_question_says_what_it_erases_and_whose_word_confirms_it() {
        // Requirement: realuse-r4-1 ruling 2: the question names what is
        // erased and that anything but its word, or Enter alone, writes
        // nothing. Technique: example per word. Oracle: the words written
        // out.
        let found = Found::of(
            "box",
            &[
                target("S1", installed("box", "S1")),
                target("S2", installed("other", "S2")),
                target("S3", Holds::Partitions),
            ],
        );
        let said: Vec<String> = found
            .erasure()
            .expect("an erasure")
            .questions()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "Installing box anew erases everything on /dev/s1; anything but its name, or \
                 Enter alone, writes nothing.",
                "Installing box anew erases everything on /dev/s2; anything but other's name, the \
                 machine it holds, or Enter alone, writes nothing.",
                "Installing box anew erases everything on /dev/s3; anything but its serial, S3, \
                 or Enter alone, writes nothing.",
            ]
        );
        let two = Found::of(
            "box",
            &[
                target("S1", Holds::Partitions),
                target("S2", installed("other", "S2")),
                target("S3", installed("other", "S3")),
            ],
        );
        let questions = two.erasure().expect("an erasure").questions();
        assert_eq!(questions[1].paths(), "/dev/s2 and /dev/s3");
    }

    #[test]
    fn an_erased_disk_is_said_by_its_description_its_pool_and_what_it_holds() {
        // Requirement: realuse-r4-1 ruling 2, the new installation names
        // the disk -- maker, model, size, serial -- and what is lost.
        // Technique: example. Oracle: the words written out.
        let erased = Erased {
            path: "/dev/sda".into(),
            said: "sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1".to_owned(),
            serial: "TEST-DISK-1".to_owned(),
            of: " of the pool data".to_owned(),
            holds: installed("box", "TEST-DISK-1"),
            this: true,
        };
        assert_eq!(
            erased.to_string(),
            "/dev/sda (sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1), the disk TEST-DISK-1 of \
             the pool data, which holds the atomos installation of box (version 20261229t1000z; a \
             pool's member of 1.0\u{a0}GB, no pool made on it)"
        );
    }

    /// What [`super::confirmed`] says and answers for the disks `targets`
    /// of `box`, each question answered by `answers` in turn, or in
    /// advance where there are none: the lines said, the questions asked,
    /// and the error said where it refused.
    fn confirming(
        targets: &[crate::install::Target],
        answers: Option<Vec<Result<super::Answer, crate::Error>>>,
    ) -> (Vec<String>, Vec<String>, Option<String>) {
        let (output, kept) = atomos_output::Output::kept(false);
        let asked = std::cell::RefCell::new(Vec::new());
        let answers = std::cell::RefCell::new(answers.unwrap_or_default());
        let ask = |question: &super::Question| {
            asked.borrow_mut().push(question.to_string());
            answers.borrow_mut().remove(0)
        };
        let ask: &dyn Fn(&super::Question) -> Result<super::Answer, crate::Error> = &ask;
        let in_advance = answers.borrow().is_empty();
        let refused = super::confirmed(
            &Found::of("box", targets),
            &output,
            &super::Asking {
                program: "a test",
                version: "20261230t0800z",
                keeping: "keep it so",
                ask: (!in_advance).then_some(ask),
            },
        )
        .err()
        .map(|error| atomos_error::said(&error));
        let lines = kept
            .status()
            .lines()
            .map(|line| line.trim_start_matches("note: ").to_owned())
            .collect();
        (lines, asked.into_inner(), refused)
    }

    #[test]
    fn every_disk_that_holds_anything_is_said_and_erased_only_by_each_word_typed() {
        // Requirement: realuse-r4-1 and the coordinator's ruling of
        // 2026-12-30 on the independent review, decisions 2 and 5 -- one act,
        // one confirmation: blank disks go on unasked; the machine installed
        // is offered the update that keeps its data first; every disk that
        // holds anything is said, and erased only once each question's word
        // is typed -- any other answer, none in time, or nobody to ask
        // writes nothing, said by the catalogue's name; answered in advance,
        // each is said and nothing asked. Technique: decision table over
        // the case found and each answer. Oracle: the rulings' words.
        let blank = [target("S1", Holds::Nothing)];
        assert_eq!(confirming(&blank, None), (Vec::new(), Vec::new(), None));
        let own = [target("S1", installed("box", "S1"))];
        let (lines, asked, refused) = confirming(&own, Some(vec![Ok(super::Answer::Typed)]));
        let disk = "/dev/s1 (S1: QEMU HARDDISK, 24.0 GiB), the disk S1 of the pool data, which \
                    holds the atomos installation of box (version 20261229t1000z; a pool's member \
                    of 1.0\u{a0}GB, no pool made on it)";
        assert_eq!(
            lines,
            [
                format!("a test found box installed: {disk}"),
                "The update that keeps box's data and brings it version 20261230t0800z comes \
                 first, and a test does not make it yet, so nothing has been written: keep it so"
                    .to_owned(),
                "Installing box anew instead erases everything on these disks:".to_owned(),
                disk.to_owned(),
                "box is installed anew: everything on /dev/s1 is erased".to_owned(),
            ]
        );
        assert_eq!(
            asked,
            [
                "Installing box anew erases everything on /dev/s1; anything but its name, or Enter \
              alone, writes nothing."
            ]
        );
        assert_eq!(refused, None);
        let two = [
            target("S1", installed("other", "S1")),
            target("S2", Holds::Partitions),
        ];
        for (answer, why) in [
            (super::Answer::Other, "it was not typed"),
            (
                super::Answer::Unanswered,
                "nobody answered within 30 minutes",
            ),
            (
                super::Answer::Nobody,
                "there is no terminal or console to ask on",
            ),
        ] {
            // The first typed, the second not: nothing written on either.
            let (lines, asked, refused) =
                confirming(&two, Some(vec![Ok(super::Answer::Typed), Ok(answer)]));
            assert_eq!(asked.len(), 2);
            assert_eq!(
                lines[0],
                "Installing box erases everything on these disks, which hold data:"
            );
            assert!(!lines.iter().any(|line| line.contains("installed anew")));
            assert_eq!(
                refused.as_deref(),
                Some(
                    format!(
                        "nothing has been written: installing box anew erases everything on \
                         /dev/s2, which only S2 typed out confirms, and {why} \
                         (`erasure-unconfirmed`)"
                    )
                    .as_str()
                )
            );
        }
        // What asking said where it could not ask is said as it is.
        let (_, _, refused) = confirming(
            &two,
            Some(vec![Err(crate::Error::new(
                "the console is gone".to_owned(),
            ))]),
        );
        assert_eq!(refused.as_deref(), Some("the console is gone"));
        // Answered in advance: every disk said, nothing asked.
        let (lines, asked, refused) = confirming(&two, None);
        assert_eq!(asked, Vec::<String>::new());
        assert_eq!(refused, None);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("box is installed anew: everything on /dev/s1 and /dev/s2 is erased")
        );
        let in_advance = super::Asking {
            program: "a test",
            version: "20261230t0800z",
            keeping: "keep it so",
            ask: None,
        };
        assert_eq!(
            format!("{in_advance:?}"),
            "Asking { program: \"a test\", version: \"20261230t0800z\", keeping: \"keep it so\", \
             asks: false }"
        );
    }
}
