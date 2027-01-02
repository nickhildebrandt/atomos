// SPDX-License-Identifier: Apache-2.0

//! `capture <topic>`: what the machine's hardware is, recorded into an
//! archive for fixtures, replays and fuzz seeds once the machine is gone
//! -- one more claim kind of decision 0263 (its capture of 2026-12-22,
//! roadmap M22.186), never a second tool.
//!
//! A capture gathers the machine's identifiers first
//! ([`identifiers::gathered`]), then what its topic reads into an
//! [`archive::Archive`], then holds the archive's every byte -- and the
//! record that will say it -- to the privacy check ([`privacy::Check`]):
//! a member in whose name or bytes any identifier of the machine occurs, in
//! any form, is withheld, and the rest is written only where the archive
//! they make passes the check in its every byte -- else nothing is. Only an
//! archive the check passed is written, to
//! [`DIRECTORY`]`/capture-<topic>.tar`, mode 0600, for `cargo xtask
//! machine show` to pull into the developer's private archive and take
//! away. A source of an identifier that is there and cannot be read makes
//! the capture `invalid`: the check would not know what to look for.
//!
//! The check cannot tell the harness's own words from the machine's, and
//! exempts none (decision 0263): a host name that is one of them -- a key
//! of its records, a verdict's word, a program's name, a sentence of a
//! claim -- would refuse what holds it after the whole measurement. So it
//! is looked for first, before anything is measured, where the harness's
//! words are: the capture's record as it stands then -- its claim and
//! keys, the words it composes as it runs -- and the harness's own program
//! ([`PROGRAM`]), the one definition every word it writes from its source
//! is built into, beside its libraries' texts and its code. Found in
//! either, it is a common word that any program may write and names nobody
//! (`laptop`): it is left out of the search, and the record says so
//! (decision 0263, amended 2026-12-31). No other kind of identifier is
//! ever left out.
//!
//! The topics, each a module: [`firmware`], [`display`], [`frames`],
//! [`input`] and [`power`] (tier 1), [`kms`] and [`suspend`] (tier 2), and
//! [`gestures`] (tier 3, a person at the machine); [`tpm`], [`variables`],
//! [`sound`], [`camera`], [`wifi`], [`bluetooth`] and [`devices`] (tier 2's
//! #13 to #19, 2026-12-23); [`kdf`], M19.28's key derivation timed; and
//! tier 4 (#2, #3, #20, #21, 2026-12-31): [`smbios`], [`acpi`], [`boot`]
//! and [`journal`], with tier 3's [`discharge`] (#11), the series on
//! battery; and [`kept`], files made on the machine by other means, held
//! to the check before they are archived.

pub mod acpi;
pub mod archive;
pub mod bluetooth;
pub mod boot;
pub mod camera;
pub mod devices;
pub mod discharge;
pub mod display;
pub mod firmware;
pub mod frames;
pub mod gestures;
pub mod identifiers;
pub mod input;
pub mod journal;
pub mod kdf;
pub mod kept;
pub mod kms;
pub mod power;
pub mod privacy;
pub mod recording;
pub mod smbios;
pub mod sound;
pub mod suspend;
pub mod timeline;
pub mod tpm;
pub mod variables;
pub mod wifi;

use self::archive::Archive;
use self::privacy::{Check, Finding, Kind};
use crate::command::Settings;
use crate::guard;
use crate::machine::{DIRECTORY, Machine};
use crate::record::{Measure, Record, Unit, Verdict};

/// What a capture traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.186", "M22.33", "0263"];

/// The most findings a capture's record says, of members withheld.
pub const MOST_FINDINGS: usize = 16;

/// The harness's own executable, as the machine shows it to the running
/// program: the one definition of every word it writes by itself -- its
/// records' keys and words, its programs' names, its claims' sentences.
pub const PROGRAM: &str = "/proc/self/exe";

/// What a capture records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    /// The firmware's versions.
    Firmware,
    /// The panel and its connectors.
    Display,
    /// The frame traces of the latency and animation claims.
    Frames,
    /// The input devices' descriptions.
    Input,
    /// The power and thermal files.
    Power,
    /// The DRM devices' planes, properties and formats.
    Kms,
    /// The sleeps' timeline.
    Suspend,
    /// The touchpad's and the keyboard's reports of a script's gestures.
    Gestures,
    /// The TPM's measurements: its event logs, PCRs and fixed properties.
    Tpm,
    /// The firmware's Secure Boot and boot variables.
    Variables,
    /// The sound cards, their codecs and their use cases.
    Sound,
    /// The cameras' descriptors and formats.
    Camera,
    /// The Wi-Fi radios' capabilities.
    Wifi,
    /// The Bluetooth adapters.
    Bluetooth,
    /// The PCI and USB trees.
    Devices,
    /// Argon2id's time.
    Kdf,
    /// The firmware's SMBIOS table.
    Smbios,
    /// The firmware's ACPI tables, the product key's left out.
    Acpi,
    /// The boot's timing: the firmware's, the kernel's and systemd's.
    Boot,
    /// One whole boot's journal.
    Journal,
    /// What the machine draws on battery, a series.
    Discharge,
    /// Files laid on the machine to be held to the check.
    Kept,
}

impl Topic {
    /// Every topic, in the order `list` says them.
    pub const ALL: [Self; 22] = [
        Self::Firmware,
        Self::Display,
        Self::Frames,
        Self::Input,
        Self::Power,
        Self::Kms,
        Self::Suspend,
        Self::Gestures,
        Self::Tpm,
        Self::Variables,
        Self::Sound,
        Self::Camera,
        Self::Wifi,
        Self::Bluetooth,
        Self::Devices,
        Self::Kdf,
        Self::Smbios,
        Self::Acpi,
        Self::Boot,
        Self::Journal,
        Self::Discharge,
        Self::Kept,
    ];

    /// The word the topic is asked by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Firmware => "firmware",
            Self::Display => "display",
            Self::Frames => "frames",
            Self::Input => "input",
            Self::Power => "power",
            Self::Kms => "kms",
            Self::Suspend => "suspend",
            Self::Gestures => "gestures",
            Self::Tpm => "tpm",
            Self::Variables => "variables",
            Self::Sound => "sound",
            Self::Camera => "camera",
            Self::Wifi => "wifi",
            Self::Bluetooth => "bluetooth",
            Self::Devices => "devices",
            Self::Kdf => "kdf",
            Self::Smbios => "smbios",
            Self::Acpi => "acpi",
            Self::Boot => "boot",
            Self::Journal => "journal",
            Self::Discharge => "discharge",
            Self::Kept => "kept",
        }
    }

    /// Whether it acts in the person's session and starts their apps anew,
    /// and so is held to the guards a claim that does is held to
    /// ([`crate::guard::refusal`]): `frames`, which runs the claims that
    /// press keys, move the pointer and start the apps.
    #[must_use]
    pub const fn acts_in_the_session(self) -> bool {
        matches!(self, Self::Frames)
    }

    /// The claim's word in its record: `capture-<topic>`.
    #[must_use]
    pub fn claim(self) -> String {
        format!("capture-{}", self.word())
    }

    /// Where its archive is written, as the machine names it.
    #[must_use]
    pub fn archive(self) -> String {
        format!("{DIRECTORY}/capture-{}.tar", self.word())
    }
}

/// What a topic read of the machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Captured {
    /// The archive's members.
    pub archive: Archive,
    /// What it says of what it read, a sentence each.
    pub evidence: Vec<String>,
    /// Why there was nothing to capture, where there was not.
    pub unmet: Option<String>,
}

/// `topic` captured on `machine` with `settings`: its record, its archive
/// written where the privacy check passed it.
///
/// The record is said too, to the journal and to the developer, whatever
/// its verdict: it names members withheld, and an unread source by its
/// path, which can hold an identifier (a userdb record, named for its
/// person, is said by its number instead; a member is named only where its
/// name holds none). So every
/// record is held to the check of every identifier that can be searched
/// for, and one that would say an identifier says only that it was
/// withheld.
#[must_use]
pub fn run(topic: Topic, machine: &Machine, settings: &Settings) -> Record {
    let path = machine.path(&topic.archive());
    let gathered = identifiers::gathered(machine);
    let foreseen = foreseen(machine, &gathered.identifiers, &opening(topic, &gathered));
    let searched = searched(&gathered, &foreseen);
    let record = recorded(topic, machine, settings, (&gathered, &searched), &foreseen);
    let holding = Check::searchable(&searched.identifiers);
    let Some(finding) = holding.found(record.line().as_bytes()) else {
        return record;
    };
    let _ = std::fs::remove_file(&path);
    Record {
        verdict: if record.verdict == Verdict::Recorded {
            Verdict::Failed
        } else {
            record.verdict
        },
        measures: Vec::new(),
        evidence: vec![format!(
            "the capture's own record held a {} of the machine, as {}: its evidence is withheld, and no archive is left{}",
            finding.kind.word(),
            finding.form.word(),
            if finding.kind == Kind::HostName {
                NAMED_BY_NO_WORD
            } else {
                ""
            }
        )],
        ..record
    }
}

/// What a person does about a host name the harness's own words hold.
const NAMED_BY_NO_WORD: &str =
    "; name the machine by a name that is no word (decision 0263), then capture again";

/// The record of a capture of `topic` as it stands before anything is
/// measured: its claim and keys, and what was `gathered`.
fn opening(topic: Topic, gathered: &identifiers::Gathered) -> Record {
    Record {
        claim: topic.claim(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict: Verdict::Invalid,
        measures: Vec::new(),
        evidence: vec![gathered_said(&gathered.identifiers)],
    }
}

/// What was `gathered` but each host name `foreseen` as a common word: the
/// identifiers a capture searches for (decision 0263, amended 2026-12-31).
fn searched(gathered: &identifiers::Gathered, foreseen: &Foreseen) -> identifiers::Gathered {
    identifiers::Gathered {
        identifiers: gathered
            .identifiers
            .iter()
            .filter(|identifier| {
                !foreseen
                    .common
                    .iter()
                    .any(|(common, _)| common == *identifier)
            })
            .cloned()
            .collect(),
        unread: gathered.unread.clone(),
    }
}

/// `topic` captured on `machine` with `settings`, what was gathered of it
/// and what of that is searched for, and its host names `foreseen`: its
/// record before it is held to the check.
fn recorded(
    topic: Topic,
    machine: &Machine,
    settings: &Settings,
    (gathered, searched): (&identifiers::Gathered, &identifiers::Gathered),
    foreseen: &Foreseen,
) -> Record {
    let mut record = opening(topic, gathered);
    record.evidence.clear();
    // An archive left by an earlier run is never taken for this one's.
    let path = machine.path(&topic.archive());
    let _ = std::fs::remove_file(&path);
    let check = match checked(searched) {
        Ok(check) => check,
        Err((verdict, evidence)) => {
            record.verdict = verdict;
            record.evidence = evidence;
            return record;
        }
    };
    record.evidence.push(gathered_said(&gathered.identifiers));
    if let Some(error) = &foreseen.unread {
        record.evidence.push(format!(
            "the harness's own program was not read from {PROGRAM} ({}): a host name of the machine that is one of its words is found at the end alone",
            atomos_error::said(error)
        ));
    }
    // A host name that is a word of the harness's own names nobody: it is
    // not searched, and said. Every other identifier is searched.
    let mut forms: Vec<&str> = foreseen
        .common
        .iter()
        .map(|(_, finding)| finding.form.word())
        .collect();
    forms.dedup();
    if !forms.is_empty() {
        record.evidence.push(format!(
            "the host name is a common word, not searched: it occurs as a word in the harness's own program or in this capture's record, as {}",
            forms.join(" and ")
        ));
    }
    // A topic that acts in the person's session is held to its guards
    // once the check is known to pass the record, and before it acts:
    // the refusal, which names the claim, is held to the check as any
    // record is.
    let acts = topic.acts_in_the_session();
    if let Some(refused) = guard::refusal(&topic.claim(), machine, acts, acts) {
        return refused;
    }
    let captured = captured_of(topic, machine, settings, &check);
    record.evidence.extend(captured.evidence.iter().cloned());
    if let Some(unmet) = captured.unmet {
        record.verdict = Verdict::Unmet;
        record.evidence.push(unmet);
        return record;
    }
    let passed = match passed(&check, &captured.archive) {
        Ok(passed) => passed,
        Err(evidence) => {
            record.verdict = Verdict::Failed;
            record.evidence.extend(evidence);
            return record;
        }
    };
    record.evidence.extend(
        passed
            .withheld
            .iter()
            .take(MOST_FINDINGS)
            .map(Withheld::said),
    );
    record.measures = measured(&passed, gathered.identifiers.len(), &check);
    match machine.kept(&topic.archive(), &passed.bytes) {
        Ok(()) => {
            record.verdict = Verdict::Recorded;
            record.evidence.push(format!(
                "{} members, no identifier of the machine in any of them, written to {}",
                passed.members,
                topic.archive()
            ));
        }
        Err(error) => {
            record.verdict = Verdict::Failed;
            record.evidence.push(format!(
                "the archive was not kept: {}",
                atomos_error::said(&error)
            ));
        }
    }
    record
}

/// What `topic` reads of `machine` with `settings`, `check` handed to a
/// topic whose source holds identifiers by its nature and is scrubbed.
fn captured_of(topic: Topic, machine: &Machine, settings: &Settings, check: &Check) -> Captured {
    match topic {
        Topic::Firmware => firmware::captured(machine),
        Topic::Display => display::captured(machine),
        Topic::Frames => frames::captured(machine, settings),
        Topic::Input => input::captured(machine),
        Topic::Power => power::captured(machine),
        Topic::Kms => kms::captured(machine),
        Topic::Suspend => suspend::captured(machine, settings),
        Topic::Gestures => gestures::captured(machine, settings),
        Topic::Tpm => tpm::captured(machine, check),
        Topic::Variables => variables::captured(machine, check),
        Topic::Sound => sound::captured(machine),
        Topic::Camera => camera::captured(machine),
        Topic::Wifi => wifi::captured(machine, check),
        Topic::Bluetooth => bluetooth::captured(machine),
        Topic::Devices => devices::captured(machine),
        Topic::Kdf => kdf::captured(machine),
        Topic::Smbios => smbios::captured(machine, check),
        Topic::Acpi => acpi::captured(machine),
        Topic::Boot => boot::captured(machine, check),
        Topic::Journal => journal::captured(machine, check),
        Topic::Discharge => discharge::captured(machine, settings),
        Topic::Kept => kept::captured(machine),
    }
}

/// What a capture that `passed` measures: the archive's bytes and
/// members, the `identifiers` gathered, the `check`'s patterns and the
/// members withheld.
fn measured(passed: &Passed, identifiers: usize, check: &Check) -> Vec<Measure> {
    [
        ("archive-bytes", passed.bytes.len(), Unit::Bytes),
        ("members", passed.members, Unit::Count),
        ("identifiers", identifiers, Unit::Count),
        ("patterns", check.patterns(), Unit::Count),
        ("withheld-members", passed.withheld.len(), Unit::Count),
    ]
    .into_iter()
    .map(|(name, value, unit)| Measure::new(name, i64::try_from(value).unwrap_or(i64::MAX), unit))
    .collect()
}

/// The check of what was `gathered`; where it cannot be made, the verdict
/// and why: `invalid` where a source was there and not read, `failed`
/// where an identifier cannot be told apart from other bytes.
fn checked(gathered: &identifiers::Gathered) -> Result<Check, (Verdict, Vec<String>)> {
    if !gathered.unread.is_empty() {
        return Err((
            Verdict::Invalid,
            gathered
                .unread
                .iter()
                .map(|unread| {
                    format!(
                        "not every {} of the machine was gathered: {} is there and was not read ({}), so the archive could not be checked and nothing was written",
                        unread.kind.word(),
                        unread.source,
                        unread.why
                    )
                })
                .collect(),
        ));
    }
    Check::of(&gathered.identifiers).map_err(|unsearchable| {
        (
            Verdict::Failed,
            vec![format!(
                "{}: nothing was written",
                atomos_error::said(&unsearchable)
            )],
        )
    })
}

/// What is known, before anything is measured, of the machine's host names
/// in the capture's record and in the harness's own program.
#[derive(Debug, Default)]
struct Foreseen {
    /// Each host name that occurs in one, and where and as what: a common
    /// word, which names nobody and is not searched.
    common: Vec<(privacy::Identifier, Finding)>,
    /// Why the program was not read, where it was not: a host name not in
    /// the record is searched then, and found at the end alone.
    unread: Option<std::io::Error>,
}

/// Each host name among `identifiers` looked for, as the check looks for
/// it in an archive: in the capture's `record` as it stands before
/// anything is measured -- its claim, its requirements, its keys, what was
/// gathered -- which holds the words the harness composes as it runs, and
/// in the harness's own program ([`PROGRAM`]) on `machine`, which holds
/// every word it writes from its source, and more besides: its libraries'
/// texts, its paths, its code. A name found there is one any program may
/// write -- `laptop`, `touch` -- and so names nobody: it is not searched.
/// Host names alone are judged so; no other kind of identifier is.
fn foreseen(machine: &Machine, identifiers: &[privacy::Identifier], record: &Record) -> Foreseen {
    let names: Vec<(&privacy::Identifier, &str)> = identifiers
        .iter()
        .filter(|identifier| identifier.kind() == Kind::HostName)
        .filter_map(|identifier| match identifier.value() {
            privacy::Value::Text(name) => Some((identifier, name.trim())),
            _ => None,
        })
        .collect();
    let mut foreseen = Foreseen::default();
    if names.is_empty() {
        return foreseen;
    }
    // A person's name is never a common word, whatever the program holds.
    let people: Vec<String> = identifiers
        .iter()
        .filter(|identifier| identifier.kind() == Kind::UserName)
        .filter_map(|identifier| match identifier.value() {
            privacy::Value::Text(name) => Some(name.trim().to_ascii_lowercase()),
            _ => None,
        })
        .filter(|name| !name.is_empty())
        .collect();
    let line = record.line().into_bytes();
    let program = match std::fs::read(machine.path(PROGRAM)) {
        Ok(program) => Some(program),
        Err(error) => {
            foreseen.unread = Some(error);
            None
        }
    };
    for (identifier, name) in names {
        let folded = name.to_ascii_lowercase();
        if folded.len() < privacy::SHORTEST
            || people
                .iter()
                .any(|person| folded.contains(person.as_str()) || person.contains(&folded))
        {
            continue;
        }
        let found = as_word(&line, &folded).or_else(|| {
            program
                .as_deref()
                .and_then(|program| as_word(program, &folded))
        });
        if let Some(form) = found {
            let finding = Finding {
                kind: Kind::HostName,
                form,
                offset: 0,
            };
            foreseen.common.push((identifier.clone(), finding));
        }
    }
    foreseen
}

/// How `bytes` hold `name` -- small letters, as the check folds them -- as
/// a whole word, no letter or digit on either side: as text, or as UTF-16LE
/// as a Windows program's would; none where they hold it only inside a
/// longer word, or not at all.
fn as_word(bytes: &[u8], name: &str) -> Option<privacy::Form> {
    let folded = bytes.to_ascii_lowercase();
    let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let apart = |byte: Option<&u8>| !byte.is_some_and(u8::is_ascii_alphanumeric);
    let text = memchr::memmem::find_iter(&folded, name.as_bytes()).any(|at| {
        apart(at.checked_sub(1).and_then(|before| folded.get(before)))
            && apart(folded.get(at + name.len()))
    });
    if text {
        return Some(privacy::Form::Text);
    }
    // A UTF-16 unit beside it is a letter where its low byte is one and
    // its high byte nought.
    let unit_apart = |low: Option<&u8>, high: Option<&u8>| high != Some(&0) || apart(low);
    memchr::memmem::find_iter(&folded, &wide)
        .any(|at| {
            let before = at.checked_sub(2);
            let after = at + wide.len();
            unit_apart(
                before.and_then(|before| folded.get(before)),
                before.and_then(|before| folded.get(before + 1)),
            ) && unit_apart(folded.get(after), folded.get(after + 1))
        })
        .then_some(privacy::Form::Utf16)
}

/// What the check passed of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The archive of every member that held nothing of the machine,
    /// written, and passed in its every byte.
    pub bytes: Vec<u8>,
    /// How many members it holds.
    pub members: usize,
    /// The members left out of it, each for what it held, in the order of
    /// their names.
    pub withheld: Vec<Withheld>,
}

/// Where in a member an identifier occurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In its name: the name is not said.
    Name,
    /// In its bytes.
    Bytes,
}

/// A member left out of an archive, for an identifier of the machine that
/// occurs in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    /// Its name.
    pub member: String,
    /// Where the identifier occurs: in its name, or else in its bytes.
    pub place: Place,
    /// Its first place there, its kind and its form.
    pub finding: Finding,
}

impl Withheld {
    /// The sentence that says it: the member named where its name holds
    /// nothing of the machine, never the identifier.
    #[must_use]
    pub fn said(&self) -> String {
        let (member, place) = match self.place {
            Place::Name => ("a member".to_owned(), "its name"),
            Place::Bytes => (format!("member {}", self.member), "it"),
        };
        format!(
            "{member} is withheld: a {} of the machine occurs in {place} at byte {}, as {}",
            self.finding.kind.word(),
            self.finding.offset,
            self.finding.form.word()
        )
    }
}

/// `archive` held to `check`: each member by its name and its bytes, those
/// an identifier occurs in left out, and the rest written and held to it
/// in its every byte -- what straddles two members, or the tar's own
/// fields. What it passed, or why nothing is written: every member
/// withheld, the writer's refusal, or an identifier in the written bytes.
///
/// # Errors
///
/// The sentences that say why nothing is written.
pub fn passed(check: &Check, archive: &Archive) -> Result<Passed, Vec<String>> {
    let withheld = found(check, archive);
    let mut kept = archive.clone();
    for member in &withheld {
        kept.remove(&member.member);
    }
    let mut said: Vec<String> = withheld
        .iter()
        .take(MOST_FINDINGS)
        .map(Withheld::said)
        .collect();
    if kept.is_empty() && !withheld.is_empty() {
        said.push(
            "every member held an identifier of the machine: the archive is refused and nothing was written"
                .to_owned(),
        );
        return Err(said);
    }
    let bytes = match kept.written() {
        Ok(bytes) => bytes,
        Err(error) => {
            said.push(format!(
                "the archive was not written: {}",
                atomos_error::said(&error)
            ));
            return Err(said);
        }
    };
    if let Some(finding) = check.found(&bytes) {
        said.push(format!(
            "a {} of the machine occurs in the archive at byte {}, as {}: the archive is refused and nothing was written",
            finding.kind.word(),
            finding.offset,
            finding.form.word()
        ));
        return Err(said);
    }
    Ok(Passed {
        bytes,
        members: kept.len(),
        withheld,
    })
}

/// Each member of `archive` held to `check`: the members an identifier
/// occurs in, by name or else by bytes, and where.
#[must_use]
pub fn found(check: &Check, archive: &Archive) -> Vec<Withheld> {
    archive
        .members()
        .filter_map(|(name, bytes)| {
            let (place, finding) = check
                .found(name.as_bytes())
                .map(|finding| (Place::Name, finding))
                .or_else(|| check.found(bytes).map(|finding| (Place::Bytes, finding)))?;
            Some(Withheld {
                member: name.to_owned(),
                place,
                finding,
            })
        })
        .collect()
}

/// The sentence that says what was gathered: how many identifiers of each
/// kind, never one of them.
fn gathered_said(identifiers: &[privacy::Identifier]) -> String {
    let counted: Vec<String> = Kind::ALL
        .iter()
        .filter_map(|kind| {
            let count = identifiers
                .iter()
                .filter(|identifier| identifier.kind() == *kind)
                .count();
            (count > 0).then(|| format!("{count} {}", kind.word()))
        })
        .collect();
    format!(
        "{} identifiers of the machine gathered and searched for: {}",
        identifiers.len(),
        if counted.is_empty() {
            "none".to_owned()
        } else {
            counted.join(", ")
        }
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_syscall_process::replacement::STAGING_PREFIX;
    use proptest::prelude::*;

    use super::archive::Archive;
    use super::privacy::{Check, Form, Identifier, Kind, Value};
    use super::{PROGRAM, Place, Topic, found, identifiers, passed, run};
    use crate::command::Settings;
    use crate::machine::DIRECTORY;
    use crate::machine::Machine;
    use crate::record::{Unit, Verdict};

    /// A machine under `directory` with `files` laid out, and the
    /// harness's directory to write into.
    fn laid_out(directory: &std::path::Path, files: &[(&str, &[u8])]) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path(DIRECTORY)).expect("laid out");
        for (path, bytes) in files {
            let at = machine.path(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("laid out");
            std::fs::write(at, bytes).expect("written");
        }
        machine
    }

    /// The breaker of a kind: a machine that holds an identifier of `kind`
    /// in `files`, and an archive with `planted` -- the identifier as a
    /// program writes it -- among other bytes in one member: the check
    /// gathered on the machine refuses the archive, naming `kind`.
    fn refused(files: &[(&str, &[u8])], planted: &[u8], kind: Kind) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), files);
        let gathered = identifiers::gathered(&machine);
        assert_eq!(gathered.unread, Vec::new());
        let check = Check::of(&gathered.identifiers).expect("searchable");
        let mut archive = Archive::default();
        archive.put("sys/innocent", b"nothing of the machine".to_vec());
        assert_eq!(found(&check, &archive), Vec::new());
        let mut bytes = b"before ".to_vec();
        bytes.extend_from_slice(planted);
        bytes.extend_from_slice(b" after");
        archive.put("sys/planted", bytes);
        let findings = found(&check, &archive);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].member, "sys/planted");
        assert_eq!(findings[0].place, Place::Bytes);
        assert_eq!(findings[0].finding.kind, kind, "{findings:?}");
        assert!(
            (7..7 + planted.len()).contains(&findings[0].finding.offset),
            "{findings:?}"
        );
    }

    /// `text` in UTF-16LE.
    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_dmi_serial_refuses_the_archive() {
        refused(
            &[("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n")],
            b"5cd3401abc",
            Kind::DmiSerial,
        );
    }

    #[test]
    fn the_product_uuid_refuses_the_archive_in_smbios_s_byte_order() {
        refused(
            &[(
                "/sys/class/dmi/id/product_uuid",
                b"4c4c4544-0042-3510-8052-b4c04f564d32\n",
            )],
            &[
                0x44, 0x45, 0x4c, 0x4c, 0x42, 0x00, 0x10, 0x35, 0x80, 0x52, 0xb4, 0xc0, 0x4f, 0x56,
                0x4d, 0x32,
            ],
            Kind::ProductUuid,
        );
    }

    #[test]
    fn a_mac_refuses_the_archive_as_the_ipv6_address_made_of_it() {
        refused(
            &[("/sys/class/net/wlp0s20f3/address", b"3c:52:82:0a:bc:de\n")],
            b"fe80::3e52:82ff:fe0a:bcde",
            Kind::Mac,
        );
    }

    #[test]
    fn a_disk_serial_refuses_the_archive_in_utf_16le() {
        refused(
            &[("/sys/class/nvme/nvme1/serial", b"S6XXNE0T123456      \n")],
            &wide("S6XXNE0T123456"),
            Kind::DiskSerial,
        );
    }

    #[test]
    fn a_world_wide_name_refuses_the_archive() {
        refused(
            &[("/run/udev/data/b259:0", b"E:ID_WWN=eui.0025385b71b01234\n")],
            b"0025385B71B01234",
            Kind::Wwn,
        );
    }

    #[test]
    fn a_world_wide_name_written_in_digits_alone_refuses_the_archive_as_its_bytes() {
        // Hexadecimal that happens to hold no letter: its bytes, not the
        // decimal number its digits would also read as.
        refused(
            &[(
                "/sys/class/block/sda/device/wwid",
                b"naa.5000039781234567\n",
            )],
            &[0x50, 0x00, 0x03, 0x97, 0x81, 0x23, 0x45, 0x67],
            Kind::Wwn,
        );
    }

    #[test]
    fn a_partition_table_id_in_digits_alone_refuses_the_archive_as_written() {
        // An MBR's disk signature whose decimal reading, 123456, would be
        // too small a number to search for.
        refused(
            &[("/run/udev/data/b8:0", b"E:ID_PART_TABLE_UUID=00123456\n")],
            b"PTUUID=00123456",
            Kind::PartitionUuid,
        );
    }

    #[test]
    fn a_partition_uuid_of_windows_disk_refuses_the_archive_as_gpt_stores_it() {
        refused(
            &[(
                "/run/udev/data/b259:3",
                b"E:ID_PART_ENTRY_UUID=a1b2c3d4-e5f6-4789-8abc-def012345678\nE:ID_PART_ENTRY_NAME=Basic data partition\n",
            )],
            &[
                0xd4, 0xc3, 0xb2, 0xa1, 0xf6, 0xe5, 0x89, 0x47, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
                0x56, 0x78,
            ],
            Kind::PartitionUuid,
        );
    }

    #[test]
    fn a_file_system_uuid_refuses_the_archive_as_fat_stores_it() {
        refused(
            &[("/dev/disk/by-uuid/7A3F-12CD", b"")],
            &[0xcd, 0x12, 0x3f, 0x7a],
            Kind::FilesystemUuid,
        );
    }

    #[test]
    fn the_machine_id_refuses_the_archive_written_as_a_uuid() {
        refused(
            &[("/etc/machine-id", b"0123456789abcdef0123456789abcdef\n")],
            b"01234567-89AB-CDEF-0123-456789ABCDEF",
            Kind::MachineId,
        );
    }

    #[test]
    fn the_boot_id_refuses_the_archive() {
        refused(
            &[(
                "/proc/sys/kernel/random/boot_id",
                b"11111111-2222-4333-8444-555555555555\n",
            )],
            b"_BOOT_ID=11111111222243338444555555555555",
            Kind::BootId,
        );
    }

    #[test]
    fn the_tpm_s_key_refuses_the_archive_by_any_piece_of_it() {
        let mut public = atomos_attestation::endorsement::Template::Rsa2048.marshalled();
        let length = public.len();
        for (index, byte) in public[length - 256..].iter_mut().enumerate() {
            *byte = u8::try_from(index)
                .expect("a byte")
                .wrapping_mul(7)
                .wrapping_add(3);
        }
        let mut sized = u16::try_from(public.len())
            .expect("small")
            .to_be_bytes()
            .to_vec();
        sized.extend(&public);
        // A piece from the middle of the modulus, as a certificate holds it.
        let piece = public[length - 200..length - 150].to_vec();
        refused(
            &[(crate::tpm::identity::STORAGE_ROOT_KEY, &sized)],
            &piece,
            Kind::EndorsementKey,
        );
    }

    #[test]
    fn the_host_name_refuses_the_archive_in_any_case() {
        refused(
            &[("/proc/sys/kernel/hostname", b"elitebook-7\n")],
            b"ELITEBOOK-7",
            Kind::HostName,
        );
    }

    #[test]
    fn a_person_s_name_refuses_the_archive() {
        refused(
            &[(
                "/etc/passwd",
                b"grace:x:1000:1000:Grace Hopper,,,:/home/grace:/bin/sh\n",
            )],
            b"Hopper",
            Kind::UserName,
        );
    }

    #[test]
    fn a_battery_s_serial_refuses_the_archive() {
        refused(
            &[(
                "/sys/class/power_supply/BAT0/serial_number",
                b"41167 2023/05/04\n",
            )],
            b"41167 2023/05/04",
            Kind::BatterySerial,
        );
    }

    #[test]
    fn a_usb_device_s_serial_refuses_the_archive() {
        refused(
            &[("/sys/bus/usb/devices/2-1/serial", b"0401a5b2c3d4e5f6a7b8\n")],
            b"0401A5B2C3D4E5F6A7B8",
            Kind::UsbSerial,
        );
    }

    #[test]
    fn a_display_s_serial_refuses_the_archive_as_its_edid_stores_it() {
        let mut edid = vec![0_u8; 128];
        edid[..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        edid[12..16].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        // Its checksum, without which it is no EDID.
        let total = edid[..127]
            .iter()
            .fold(0_u8, |total, &byte| total.wrapping_add(byte));
        edid[127] = 0_u8.wrapping_sub(total);
        refused(
            &[("/sys/class/drm/card1-eDP-1/edid", &edid)],
            &[0x78, 0x56, 0x34, 0x12],
            Kind::DisplaySerial,
        );
    }

    #[test]
    fn an_input_device_s_id_refuses_the_archive() {
        refused(
            &[("/sys/class/input/input3/uniq", b"a1:b2:c3:d4:e5:f6\n")],
            b"A1B2C3D4E5F6",
            Kind::InputUniq,
        );
    }

    #[test]
    fn a_global_address_s_household_prefix_refuses_the_archive() {
        refused(
            &[(
                "/proc/net/if_inet6",
                b"2a028070a28e4f001c2d3e4f50617283 02 40 00 00 wlp0s20f3\n",
            )],
            b"2a02:8070:a28e:4f00::53",
            Kind::GlobalAddress,
        );
    }

    #[test]
    fn a_memory_module_s_serial_in_the_smbios_table_refuses_the_archive() {
        let mut table = vec![17, 0x1a, 0, 0];
        table.extend([0; 0x14]);
        table.extend([1, 0]);
        table.extend(b"8A1B2C3D\0\0");
        refused(
            &[(identifiers::SMBIOS_TABLE, &table)],
            b"Serial Number: 8A1B2C3D",
            Kind::DmiSerial,
        );
    }

    #[test]
    fn the_processor_s_inventory_number_refuses_the_archive() {
        refused(
            &[(
                "/sys/devices/system/cpu/cpu0/topology/ppin",
                b"0x1a2b3c4d5e6f7081\n",
            )],
            &0x1a2b_3c4d_5e6f_7081_u64.to_le_bytes(),
            Kind::Ppin,
        );
    }

    #[test]
    fn a_saved_connection_s_name_refuses_the_archive() {
        refused(
            &[(
                "/etc/NetworkManager/system-connections/Ada at home.nmconnection",
                b"[connection]\nid=Ada at home\n",
            )],
            b"connection 'ada at home' activated",
            Kind::Connection,
        );
    }

    #[test]
    fn a_topic_s_words_and_places_are_its_own() {
        let words: Vec<&str> = Topic::ALL.iter().map(|topic| topic.word()).collect();
        assert_eq!(
            words,
            [
                "firmware",
                "display",
                "frames",
                "input",
                "power",
                "kms",
                "suspend",
                "gestures",
                "tpm",
                "variables",
                "sound",
                "camera",
                "wifi",
                "bluetooth",
                "devices",
                "kdf",
                "smbios",
                "acpi",
                "boot",
                "journal",
                "discharge",
                "kept"
            ]
        );
        for topic in Topic::ALL {
            assert_eq!(topic.acts_in_the_session(), topic == Topic::Frames);
        }
        assert_eq!(Topic::Power.claim(), "capture-power");
        assert_eq!(
            Topic::Power.archive(),
            "/run/atomos-hardware-harness/capture-power.tar"
        );
    }

    #[test]
    fn a_capture_that_holds_nothing_of_the_machine_is_written_for_its_owner_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"elitebook-7\n"),
                ("/sys/class/thermal/thermal_zone0/type", b"x86_pkg_temp\n"),
                (PROGRAM, b"\x7fELF none of the machine"),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "capture-power");
        assert_eq!(record.requirements, ["M22.186", "M22.33", "0263"]);
        let path = machine.path(&Topic::Power.archive());
        let written = std::fs::read(&path).expect("the archive");
        assert_eq!(
            std::fs::metadata(&path)
                .expect("there")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Replaced the one way: no staged file left beside it.
        let parent = path.parent().expect("its directory");
        for entry in std::fs::read_dir(parent).expect("its directory read") {
            let name = entry.expect("an entry").file_name();
            assert!(
                !name.to_string_lossy().starts_with(STAGING_PREFIX),
                "{name:?} left in {}",
                parent.display()
            );
        }
        let measures: Vec<(&str, i64, Unit)> = record
            .measures
            .iter()
            .map(|measure| (measure.name.as_str(), measure.value, measure.unit))
            .collect();
        assert_eq!(
            measures[..3],
            [
                (
                    "archive-bytes",
                    i64::try_from(written.len()).expect("small"),
                    Unit::Bytes
                ),
                ("members", 1, Unit::Count),
                ("identifiers", 1, Unit::Count),
            ]
        );
        assert_eq!(
            record.evidence,
            [
                "1 identifiers of the machine gathered and searched for: 1 host name",
                "0 power supplies, 1 thermal zones, 0 power zones, 0 backlights",
                "1 members, no identifier of the machine in any of them, written to /run/atomos-hardware-harness/capture-power.tar",
            ]
        );
    }

    /// The members of the archive `machine`'s capture of `topic` wrote, by
    /// name and bytes.
    fn unpacked(machine: &Machine, topic: Topic) -> Vec<(String, Vec<u8>)> {
        members_of(&std::fs::read(machine.path(&topic.archive())).expect("the archive"))
    }

    /// The members of the archive `written`, by name and bytes.
    fn members_of(written: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut reader = atomos_archive_read::tar::Reader::new(written);
        let mut members = Vec::new();
        while let Some(member) = reader.next_member().expect("a member") {
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut reader.data(), &mut data).expect("its data");
            members.push((String::from_utf8_lossy(&member.name).into_owned(), data));
        }
        members
    }

    /// A record's measure `name`.
    fn measure(record: &crate::record::Record, name: &str) -> i64 {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
            .expect("measured")
    }

    #[test]
    fn a_file_laid_to_be_kept_that_holds_an_identifier_is_withheld_and_named() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n"),
                (
                    "/run/atomos-hardware-harness-kept/power_supply.txt",
                    b"POWER_SUPPLY_CAPACITY=50\n",
                ),
                (
                    "/run/atomos-hardware-harness-kept/wakeup.txt",
                    b"serial 5CD3401ABC\n",
                ),
            ],
        );
        let record = run(Topic::Kept, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        let said = &record.evidence[record.evidence.len() - 2..];
        assert_eq!(
            said,
            [
                "member kept/wakeup.txt is withheld: a DMI serial of the machine occurs in it at byte 7, as text",
                "1 members, no identifier of the machine in any of them, written to /run/atomos-hardware-harness/capture-kept.tar",
            ]
        );
    }

    #[test]
    fn a_member_that_holds_an_identifier_is_withheld_and_the_rest_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n"),
                // A vendor that put the serial into the version, too.
                ("/sys/class/dmi/id/product_version", b"SN 5CD3401ABC\n"),
                ("/sys/class/dmi/id/bios_version", b"V82 Ver. 01.04.00\n"),
                (
                    "/run/atomos-hardware-harness/capture-firmware.tar",
                    b"an earlier run's",
                ),
            ],
        );
        let record = run(Topic::Firmware, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        let said = &record.evidence[record.evidence.len() - 2..];
        assert_eq!(
            said,
            [
                "member sys/class/dmi/id/product_version is withheld: a DMI serial of the machine occurs in it at byte 3, as text",
                "1 members, no identifier of the machine in any of them, written to /run/atomos-hardware-harness/capture-firmware.tar",
            ]
        );
        assert_eq!(measure(&record, "members"), 1);
        assert_eq!(measure(&record, "withheld-members"), 1);
        assert_eq!(
            unpacked(&machine, Topic::Firmware),
            [(
                "sys/class/dmi/id/bios_version".to_owned(),
                b"V82 Ver. 01.04.00\n".to_vec()
            )]
        );
        assert!(!record.line().to_ascii_lowercase().contains("5cd3401abc"));
    }

    #[test]
    fn a_capture_whose_every_member_holds_an_identifier_is_refused_and_leaves_no_archive() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n"),
                ("/sys/class/dmi/id/product_version", b"SN 5CD3401ABC\n"),
                (
                    "/run/atomos-hardware-harness/capture-firmware.tar",
                    b"an earlier run's",
                ),
            ],
        );
        let record = run(Topic::Firmware, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(record.measures, Vec::new());
        assert_eq!(
            record.evidence[record.evidence.len() - 2..],
            [
                "member sys/class/dmi/id/product_version is withheld: a DMI serial of the machine occurs in it at byte 3, as text",
                "every member held an identifier of the machine: the archive is refused and nothing was written",
            ]
        );
        assert!(!machine.path(&Topic::Firmware.archive()).exists());
    }

    #[test]
    fn a_machine_named_as_a_word_of_the_kernel_s_loses_the_member_that_says_it_alone() {
        // The kernel names a thermal zone `acpitz`; a host named so is
        // found in that zone's file, which came from the machine and is
        // searched whole, and nowhere else.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"acpitz\n"),
                ("/sys/class/thermal/thermal_zone0/type", b"x86_pkg_temp\n"),
                ("/sys/class/thermal/thermal_zone1/type", b"acpitz\n"),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert!(
            record.evidence.contains(
                &"member sys/class/thermal/thermal_zone1/type is withheld: a host name of the machine occurs in it at byte 0, as text"
                    .to_owned()
            ),
            "{record:?}"
        );
        assert_eq!(
            unpacked(&machine, Topic::Power),
            [(
                "sys/class/thermal/thermal_zone0/type".to_owned(),
                b"x86_pkg_temp\n".to_vec()
            )]
        );
        assert_eq!(measure(&record, "withheld-members"), 1);
    }

    #[test]
    fn a_member_whose_name_holds_an_identifier_is_withheld_without_its_name() {
        // A Bluetooth mouse's battery is named for its address: the member
        // is withheld, its name not said, and the rest written.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/input/input9/uniq", b"e4:17:d8:01:02:03\n"),
                (
                    "/sys/class/power_supply/hid-e4:17:d8:01:02:03-battery/uevent",
                    b"POWER_SUPPLY_CAPACITY=80\n",
                ),
                ("/sys/class/thermal/thermal_zone0/type", b"x86_pkg_temp\n"),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert!(
            record.evidence.contains(
                &"a member is withheld: a unique id of an input device of the machine occurs in its name at byte 27, as hexadecimal apart by colons"
                    .to_owned()
            ),
            "{record:?}"
        );
        assert!(!record.line().contains("e4:17:d8"));
        let members = unpacked(&machine, Topic::Power);
        assert_eq!(members.len(), 1, "{members:?}");
        assert_eq!(members[0].0, "sys/class/thermal/thermal_zone0/type");
    }

    /// A machine named `name`, its program's executable `program` where one
    /// is given, and a thermal zone to capture.
    fn named(directory: &std::path::Path, name: &[u8], program: Option<&[u8]>) -> Machine {
        let mut hostname = name.to_vec();
        hostname.push(b'\n');
        let mut files: Vec<(&str, &[u8])> = vec![
            ("/proc/sys/kernel/hostname", hostname.as_slice()),
            (
                "/sys/class/thermal/thermal_zone0/type",
                &b"x86_pkg_temp\n"[..],
            ),
        ];
        if let Some(program) = program {
            files.push((PROGRAM, program));
        }
        laid_out(directory, &files)
    }

    /// The record of a capture whose host name occurs in the harness's
    /// program or record, as `form`: a common word, left out of the search
    /// and said, and the capture made.
    fn captured_with_its_name_unsearched(machine: &Machine, form: Form) {
        let record = run(Topic::Power, machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(
            record.evidence[..2],
            [
                "1 identifiers of the machine gathered and searched for: 1 host name".to_owned(),
                format!(
                    "the host name is a common word, not searched: it occurs as a word in the harness's own program or in this capture's record, as {}",
                    form.word()
                ),
            ]
        );
        assert!(machine.path(&Topic::Power.archive()).exists());
    }

    #[test]
    fn a_machine_named_as_a_word_of_the_harness_s_is_captured_its_name_not_searched() {
        let directory = tempfile::tempdir().expect("a directory");
        let program = b"\x7fELF..\0the laptop's own touchscreen\0..";
        captured_with_its_name_unsearched(
            &named(directory.path(), b"Laptop", Some(program)),
            Form::Text,
        );
        // Inside a longer word of it alone, it is no word of the program's:
        // searched, as any name.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = named(directory.path(), b"touch", Some(program));
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert!(
            !record
                .evidence
                .iter()
                .any(|said| said.contains("common word")),
            "{record:?}"
        );
        // A person's account named so is never a common word.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"laptop\n"),
                (PROGRAM, &program[..]),
                (
                    "/etc/passwd",
                    b"laptop:x:1000:1000:Laptop User:/home/laptop:/bin/bash\n",
                ),
                ("/sys/class/thermal/thermal_zone0/type", b"x86_pkg_temp\n"),
            ],
        );
        let foreseen = super::foreseen(
            &machine,
            &identifiers::gathered(&machine).identifiers,
            &super::opening(Topic::Power, &identifiers::gathered(&machine)),
        );
        assert!(foreseen.common.is_empty(), "{foreseen:?}");
        // And as a Windows program's text would hold it.
        let directory = tempfile::tempdir().expect("a directory");
        captured_with_its_name_unsearched(
            &named(directory.path(), b"frames", Some(b"\0f\0r\0a\0m\0e\0s\0\0")),
            Form::Utf16,
        );
    }

    #[test]
    fn a_machine_named_as_no_word_is_searched_and_a_serial_in_the_program_still_is() {
        // A real name, which no program holds: a member that holds it is
        // withheld.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"nick-tp14\n"),
                (PROGRAM, b"\x7fELF none of the machine"),
                ("/sys/class/thermal/thermal_zone0/type", b"nick-tp14\n"),
                ("/sys/class/thermal/thermal_zone1/type", b"x86_pkg_temp\n"),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(measure(&record, "withheld-members"), 1);
        assert!(
            !record
                .evidence
                .iter()
                .any(|said| said.contains("common word")),
            "{record:?}"
        );
        // The breaker of the leaving-out widened past host names: a serial
        // the harness's program happens to hold is searched all the same.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n"),
                (PROGRAM, b"\x7fELF..5CD3401ABC.."),
                ("/sys/class/thermal/thermal_zone0/type", b"5CD3401ABC\n"),
                ("/sys/class/thermal/thermal_zone1/type", b"x86_pkg_temp\n"),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(measure(&record, "withheld-members"), 1);
    }

    #[test]
    fn a_machine_named_as_a_word_its_capture_composes_is_captured_its_name_not_searched() {
        // A word the harness composes as it runs, which its program holds
        // only in pieces, is a word of the capture's record before anything
        // is measured: its claim. So is a key of its records. Found there,
        // the name is a common word, and the capture goes on without it.
        for name in ["capture-frames", "requirements"] {
            let host = Identifier::new(Kind::HostName, Value::Text(name.to_owned()))
                .expect("an identifier");
            let record = crate::record::Record {
                claim: Topic::Frames.claim(),
                requirements: super::REQUIREMENTS.map(str::to_owned).to_vec(),
                verdict: Verdict::Invalid,
                measures: Vec::new(),
                evidence: Vec::new(),
            };
            let directory = tempfile::tempdir().expect("a directory");
            let machine = named(directory.path(), name.as_bytes(), Some(b"\x7fELF"));
            let foreseen = super::foreseen(&machine, &[host], &record);
            assert_eq!(foreseen.common.len(), 1, "{name}: {foreseen:?}");
            assert_eq!(foreseen.common[0].1.form, Form::Text);
            assert!(foreseen.unread.is_none());
        }
        // A key of every record: the capture is made, the name unsearched.
        let directory = tempfile::tempdir().expect("a directory");
        captured_with_its_name_unsearched(
            &named(directory.path(), b"requirements", Some(b"\x7fELF")),
            Form::Text,
        );
    }

    #[test]
    fn the_running_program_s_own_file_is_read_and_a_sentence_it_links_is_found_there() {
        // What this proves: the program read is the file of the process
        // that runs (here the test program, linked where `/proc/self/exe`
        // is), whole, and a sentence the harness writes -- the touchpad
        // claim's, by its longest word -- is found in it with no list
        // naming it. The test program holds that sentence because this
        // test refers to it; what a release build keeps is not shown here.
        let name = crate::claims::latency::TOUCHPAD_SCOPE
            .split([' ', ';'])
            .max_by_key(|word| word.len())
            .expect("a word");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = named(directory.path(), name.as_bytes(), None);
        let link = machine.path(PROGRAM);
        std::fs::create_dir_all(link.parent().expect("a parent")).expect("laid out");
        std::os::unix::fs::symlink(std::env::current_exe().expect("the program"), &link)
            .expect("linked");
        captured_with_its_name_unsearched(&machine, Form::Text);
    }

    #[test]
    fn a_host_name_holding_a_word_of_the_program_is_measured() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = named(
            directory.path(),
            b"laptop-7",
            Some(b"the laptop's own touchpad"),
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(measure(&record, "withheld-members"), 0);
    }

    #[test]
    fn a_program_that_cannot_be_read_leaves_the_check_to_the_end() {
        // Whether it cannot be opened or is not there at all -- a machine
        // without `/proc` -- it is said.
        for directory_there in [true, false] {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = named(directory.path(), b"kq7zvx", None);
            if directory_there {
                std::fs::create_dir_all(machine.path(PROGRAM)).expect("laid out");
            }
            let record = run(Topic::Power, &machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
            assert!(
                record.evidence[1]
                    .starts_with("the harness's own program was not read from /proc/self/exe ("),
                "{record:?}"
            );
            assert!(
                record.evidence[1].ends_with(
                    "): a host name of the machine that is one of its words is found at the end alone"
                ),
                "{record:?}"
            );
        }
    }

    #[test]
    fn a_source_that_is_there_and_unread_makes_the_capture_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[("/etc/machine-id/inner", b"")]);
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.evidence.len(), 1);
        assert!(
            record.evidence[0].starts_with(
                "not every machine id of the machine was gathered: /etc/machine-id is there and was not read ("
            ),
            "{record:?}"
        );
        assert!(!machine.path(&Topic::Power.archive()).exists());
    }

    #[test]
    fn an_identifier_too_short_to_search_for_fails_the_capture() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[("/etc/hostname", b"pc\n")]);
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence,
            [
                "a host name of the machine is written in fewer than 4 bytes, too few to be told apart from any other bytes: nothing was written"
            ]
        );
    }

    #[test]
    fn a_topic_with_nothing_to_capture_is_unmet_and_the_frames_of_a_machine_without_a_display_too()
    {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[]);
        let record = run(Topic::Display, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the machine has no display connector")
        );
        let record = run(Topic::Input, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        // The frames start the person's apps anew: on a machine without
        // the test machine's mark, refused before anything is done.
        let record = run(Topic::Frames, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the machine carries no test machine's mark"),
            "{record:?}"
        );
        let mark = machine.path(crate::guard::MARK);
        std::fs::create_dir_all(mark.parent().expect("a directory")).expect("laid out");
        std::fs::write(&mark, b"").expect("marked");
        let record = run(Topic::Frames, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("no claim recorded a trace")
        );
        let record = run(Topic::Kms, &machine, &Settings::default());
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the machine has no DRM card")
        );
        let record = run(Topic::Gestures, &machine, &Settings::default());
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("no touchpad's events could be recorded on the machine")
        );
        // A machine that offers no sleep: the suspend claim is unmet, and
        // so is its capture, by the claim's own sentence.
        let record = run(Topic::Suspend, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record
                .evidence
                .last()
                .is_some_and(|said| said.starts_with("/sys/power/mem_sleep could not be read")),
            "{record:?}"
        );
    }

    #[test]
    fn the_kdf_topic_derives_for_real_and_says_a_machine_without_a_supply() {
        // Argon2id derived for real, 31 times a cost: some ten seconds.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[]);
        let record = run(Topic::Kdf, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "capture-kdf");
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said == "no mains supply said"),
            "{record:?}"
        );
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("Argon2id at m=64 MiB, t=3, p=4, 30 times")),
            "{record:?}"
        );
    }

    #[test]
    fn each_topic_of_tier_two_runs_on_a_machine_and_says_what_it_lacks() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[]);
        for (topic, lacked) in [
            (Topic::Tpm, "the machine has no TPM"),
            (
                Topic::Variables,
                "the machine has no EFI variables (/sys/firmware/efi/efivars is not there)",
            ),
            (Topic::Sound, "the machine has no sound card"),
            (Topic::Camera, "the machine has no V4L2 node"),
            (Topic::Wifi, "the machine has no Wi-Fi radio"),
            (Topic::Bluetooth, "the machine has no Bluetooth adapter"),
        ] {
            let record = run(topic, &machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert_eq!(
                record.evidence.last().map(String::as_str),
                Some(lacked),
                "{record:?}"
            );
        }
        // The trees are there on every machine, if empty: recorded.
        let record = run(Topic::Devices, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "capture-devices");
    }

    #[test]
    fn an_archive_that_cannot_be_written_fails_the_capture() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.last().is_some_and(|said| said.starts_with(
                "the archive was not kept: /run/atomos-hardware-harness/capture-power.tar could not be written: "
            )),
            "{record:?}"
        );
    }

    #[test]
    fn a_record_that_would_say_an_identifier_takes_its_archive_away() {
        // A host named as a word the display's record says, and that no
        // file of the capture holds.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"connectors\n"),
                ("/sys/class/drm/card0-Virtual-1/status", b"connected\n"),
            ],
        );
        let record = run(Topic::Display, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.evidence,
            [
                "the capture's own record held a host name of the machine, as text: its evidence is withheld, and no archive is left; name the machine by a name that is no word (decision 0263), then capture again"
            ]
        );
        assert_eq!(record.measures, Vec::new());
        assert!(!machine.path(&Topic::Display.archive()).exists());
        // A person named so: the record is withheld alike, and nothing is
        // said of renaming the machine.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                (
                    "/etc/passwd",
                    b"connectors:x:1000:1000::/home/connectors:/bin/sh\n",
                ),
                ("/sys/class/drm/card0-Virtual-1/status", b"connected\n"),
            ],
        );
        let record = run(Topic::Display, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.evidence,
            [
                "the capture's own record held a user name of the machine, as text: its evidence is withheld, and no archive is left"
            ]
        );
    }

    #[test]
    fn an_unread_source_whose_path_names_a_person_is_said_by_its_number() {
        // A userdb record is named for its person; one that cannot be read
        // makes the capture invalid, and is said by its number among its
        // directory's records, never by its path.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                (
                    "/etc/passwd",
                    b"grace:x:1000:1000:Grace Hopper:/home/grace:/bin/sh\n",
                ),
                ("/etc/userdb/grace.user/inner", b""),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.evidence.len(), 1, "{record:?}");
        assert!(
            record.evidence[0].starts_with(
                "not every user name of the machine was gathered: /etc/userdb, user record 1 \
                 of 1 is there and was not read ("
            ),
            "{record:?}"
        );
        assert!(!record.evidence[0].contains("grace"), "{record:?}");
    }

    #[test]
    fn an_archive_the_writer_refuses_fails_the_capture() {
        let mut archive = Archive::default();
        archive.put("bad\0name", Vec::new());
        let check = Check::of(&[]).expect("searchable");
        let refused = passed(&check, &archive).expect_err("refused");
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].starts_with("the archive was not written: "),
            "{refused:?}"
        );
        // The members withheld before the writer refused the rest are said
        // with its refusal.
        let mac = Identifier::new(
            Kind::Mac,
            Value::Bytes(vec![0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde]),
        )
        .expect("an identifier");
        let check = Check::of(std::slice::from_ref(&mac)).expect("searchable");
        archive.put("sys/address", b"3c:52:82:0a:bc:de\n".to_vec());
        let refused = passed(&check, &archive).expect_err("refused");
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(
            refused[0],
            "member sys/address is withheld: a MAC address of the machine occurs in it at byte 0, as hexadecimal apart by colons"
        );
        assert!(
            refused[1].starts_with("the archive was not written: "),
            "{refused:?}"
        );
        // A display's serial stored big-endian, its last byte the last of a
        // member and its noughts the tar's padding after it: in no member,
        // and in the archive, which is refused whole -- the members withheld
        // before said with it.
        let serial = Identifier::new(Kind::DisplaySerial, Value::Number(0x0100_0000))
            .expect("an identifier");
        let check = Check::of(&[serial, mac]).expect("searchable");
        let mut archive = Archive::default();
        archive.put("edid", b"x\x01".to_vec());
        archive.put("sys/address", b"3c:52:82:0a:bc:de\n".to_vec());
        let refused = passed(&check, &archive).expect_err("refused");
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(
            refused[0],
            "member sys/address is withheld: a MAC address of the machine occurs in it at byte 0, as hexadecimal apart by colons"
        );
        assert!(
            refused[1]
                .starts_with("a display serial of the machine occurs in the archive at byte "),
            "{refused:?}"
        );
        assert!(
            refused[1].ends_with(
                ", as raw bytes, reversed: the archive is refused and nothing was written"
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_machine_s_bytes_that_look_like_the_harness_s_own_are_searched_all_the_same() {
        // The attacker's view: a host named as a key of the harness's
        // records, and a file of the machine written as such a record. The
        // check exempts no word for where or how it stands, so the file is
        // withheld; the rest is written, and holds nothing of the name.
        let host = Identifier::new(Kind::HostName, Value::Text("verdict".to_owned()))
            .expect("an identifier");
        let check = Check::of(&[host]).expect("searchable");
        let mut archive = Archive::default();
        archive.put(
            "capture/frames/overview/record.json",
            br#"{"claim":"overview","verdict":"held"}"#.to_vec(),
        );
        archive.put("sys/class/thermal/thermal_zone0/type", b"acpitz\n".to_vec());
        let passed = passed(&check, &archive).expect("the rest passed");
        assert_eq!(passed.members, 1);
        assert_eq!(passed.withheld.len(), 1);
        assert_eq!(
            passed.withheld[0].member,
            "capture/frames/overview/record.json"
        );
        assert_eq!(passed.withheld[0].place, Place::Bytes);
        assert_eq!(passed.withheld[0].finding.offset, 21);
        assert!(check.found(&passed.bytes).is_none());
    }

    /// A member drawn from `pieces`, each a plain word or one of the MAC's
    /// and the host name's ways of being written.
    fn member_of(pieces: &[(bool, u8)], written: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (planted, which) in pieces {
            if *planted {
                bytes.extend_from_slice(&written[usize::from(*which) % written.len()]);
            } else {
                bytes.extend_from_slice(b"-word-");
                bytes.push(*which);
            }
        }
        bytes
    }

    /// Whether a pattern of `identifiers` occurs in `bytes`, by a naive
    /// search that shares nothing with the check's.
    fn holds(identifiers: &[Identifier], bytes: &[u8]) -> bool {
        let lowered = bytes.to_ascii_lowercase();
        identifiers
            .iter()
            .flat_map(Identifier::patterns)
            .any(|pattern| {
                let haystack = if pattern.is_folded() { &lowered } else { bytes };
                haystack
                    .windows(pattern.bytes().len())
                    .any(|window| window == pattern.bytes())
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the members' names and bytes hold, the archive written
        /// holds no pattern of any identifier and is every member that
        /// holds none, as it was; every member withheld holds one.
        #[test]
        fn what_is_written_holds_nothing_of_the_machine_and_what_holds_nothing_is_written(
            members in proptest::collection::vec(
                (any::<bool>(), proptest::collection::vec((any::<bool>(), any::<u8>()), 0..6)),
                0..6,
            ),
        ) {
            let identifiers = [
                Identifier::new(Kind::HostName, Value::Text("Laptop".to_owned())).expect("one"),
                Identifier::new(Kind::Mac, Value::Bytes(vec![0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde]))
                    .expect("one"),
            ];
            let written: Vec<Vec<u8>> = identifiers
                .iter()
                .flat_map(Identifier::patterns)
                .map(|pattern| pattern.bytes().to_vec())
                .collect();
            let check = Check::of(&identifiers).expect("searchable");
            let mut archive = Archive::default();
            for (index, (named, pieces)) in members.iter().enumerate() {
                // A name holds the host name, as a Bluetooth battery's holds
                // its address, where it is drawn so.
                let name = if *named { format!("m{index}-LAPTOP") } else { format!("m{index}") };
                archive.put(name, member_of(pieces, &written));
            }
            let holding: Vec<String> = archive
                .members()
                .filter(|(name, bytes)| holds(&identifiers, name.as_bytes()) || holds(&identifiers, bytes))
                .map(|(name, _)| name.to_owned())
                .collect();
            let kept: Vec<(String, Vec<u8>)> = archive
                .members()
                .filter(|(name, _)| !holding.iter().any(|held| held == name))
                .map(|(name, bytes)| (name.to_owned(), bytes.to_vec()))
                .collect();
            match passed(&check, &archive) {
                Ok(passed) => {
                    prop_assert!(!holds(&identifiers, &passed.bytes));
                    let withheld: Vec<String> =
                        passed.withheld.iter().map(|member| member.member.clone()).collect();
                    prop_assert_eq!(&withheld, &holding);
                    prop_assert_eq!(passed.members, kept.len());
                    prop_assert_eq!(members_of(&passed.bytes), kept);
                }
                Err(said) => {
                    // Nothing is written only where every member held an
                    // identifier, or the rest's written bytes did.
                    let mut rest = Archive::default();
                    for (name, bytes) in kept {
                        rest.put(name, bytes);
                    }
                    let rest_holds = rest
                        .written()
                        .is_ok_and(|bytes| holds(&identifiers, &bytes));
                    prop_assert!(
                        (rest.is_empty() && !holding.is_empty()) || rest_holds,
                        "{said:?}"
                    );
                }
            }
        }
    }
}
