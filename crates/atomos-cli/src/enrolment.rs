// SPDX-License-Identifier: Apache-2.0

//! A machine's enrolment record (crypto-policy section 3.6, roadmap M4.26):
//! which of the project's Secure Boot key sets the machine is enrolled with,
//! and, for a set weaker than `rsa-4096`, the firmware that wanted it. A
//! recorded fact, not a choice, so it lives in the machine's keys directory
//! beside the set's certificates and never in the machine's file, which
//! states choices. The record is the one source of the machine's set: the
//! build signs by the set it names, and a db key of another size is refused.
//!
//! `secure-boot-enrolment.yaml`, public:
//!
//! ```yaml
//! set: rsa-3072
//! firmware: HP V75 Ver. 01.13.02
//! ```
//!
//! A machine without one is built with `rsa-4096`, and its first build
//! writes it ([`recorded`]); `atomos key create secure-boot` writes it for
//! a set it makes or finds ([`crate::key`]).

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_cryptography::policy::SecureBootSet as Set;

/// The record's file, in the machine's keys directory.
pub(crate) const RECORD: &str = "secure-boot-enrolment.yaml";

/// The longest name of a firmware a record keeps: a vendor, a model and a
/// version, as a firmware's menu or `dmidecode` says them.
const LONGEST_FIRMWARE: usize = 200;

/// A machine's enrolment record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The set the machine is enrolled with.
    pub(crate) set: Set,
    /// The firmware that wanted a set weaker than `rsa-4096`; none for
    /// `rsa-4096`.
    pub(crate) firmware: Option<String>,
}

/// The record as it is written.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    set: String,
    firmware: Option<String>,
}

impl Record {
    /// The default: `rsa-4096`, which no firmware wanted.
    pub(crate) const DEFAULT: Self = Self {
        set: Set::Rsa4096,
        firmware: None,
    };

    /// The record of the set `set`, wanted by `firmware`: a weaker set than
    /// `rsa-4096` names the firmware that wanted it, and `rsa-4096` none.
    ///
    /// # Errors
    ///
    /// A weaker set without a firmware, `rsa-4096` with one, or a firmware
    /// named by no line of at most 200 printable characters.
    pub(crate) fn of(set: Set, firmware: Option<&str>) -> Result<Self, Error> {
        match (set, firmware) {
            (Set::Rsa4096, None) => Ok(Self::DEFAULT),
            (Set::Rsa4096, Some(_)) => anyhow::bail!(
                "rsa-4096 is the set every firmware is given first, and none is named for it: \
                 leave out --firmware"
            ),
            (weaker, None) => anyhow::bail!(
                "{} is weaker than rsa-4096 and recorded only for a firmware that refused it \
                 (crypto-policy section 3.6): name it with --firmware, as its menu says it",
                weaker.word()
            ),
            (weaker, Some(firmware)) => {
                anyhow::ensure!(
                    !firmware.trim().is_empty()
                        && firmware.trim().chars().count() <= LONGEST_FIRMWARE
                        && firmware.chars().all(|character| !character.is_control()),
                    "{firmware:?} names no firmware: one line of at most {LONGEST_FIRMWARE} \
                     printable characters"
                );
                Ok(Self {
                    set: weaker,
                    firmware: Some(firmware.trim().to_owned()),
                })
            }
        }
    }

    /// The record as its file holds it.
    #[must_use]
    pub(crate) fn text(&self) -> String {
        match &self.firmware {
            Some(firmware) => format!(
                "set: {}\nfirmware: {}\n",
                self.set.word(),
                yaml_string(firmware)
            ),
            None => format!("set: {}\n", self.set.word()),
        }
    }

    /// The record `text` holds, read from `path`.
    ///
    /// # Errors
    ///
    /// A text that is no record: not YAML, a field it has not, no set, a set
    /// atomos does not make, or a firmware where none belongs or none where
    /// one does.
    pub(crate) fn read(text: &str, path: &Path) -> Result<Self, Error> {
        let written: Written = atomos_yaml::read(text).with_context(|| {
            format!(
                "{} is no enrolment record: `set:` and, for a set weaker than rsa-4096, \
                 `firmware:`",
                path.display()
            )
        })?;
        let set = Set::read(&written.set).with_context(|| {
            format!(
                "{}: {:?} is no Secure Boot key set; atomos makes {}",
                path.display(),
                written.set,
                Set::ALL.map(Set::word).join(", ")
            )
        })?;
        Self::of(set, written.firmware.as_deref()).with_context(|| format!("{}", path.display()))
    }
}

/// `text` as a YAML string in double quotes: every character but `"` and
/// `\` as it is, and those escaped -- what [`Record::of`] admits holds no
/// other character a double-quoted scalar escapes.
fn yaml_string(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

/// The record in `keys`, a machine's keys directory, where it holds one.
///
/// # Errors
///
/// A record that cannot be read or is none.
pub(crate) fn kept(keys: &Path) -> Result<Option<Record>, Error> {
    let path = keys.join(RECORD);
    match std::fs::read_to_string(&path) {
        Ok(text) => Record::read(&text, &path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// The record in `keys`, or, where it holds none, the default written there
/// first: what a machine's first build does (crypto-policy section 3.6, "a
/// machine without a record is built with rsa-4096").
///
/// # Errors
///
/// A record that cannot be read or is none, or one that cannot be written.
pub(crate) fn recorded(keys: &Path) -> Result<Record, Error> {
    if let Some(record) = kept(keys)? {
        return Ok(record);
    }
    crate::material::keep_file(keys, RECORD, &Record::DEFAULT.text(), 0o644)?;
    // Another build may have written its own meanwhile: what is there is
    // the record.
    Ok(kept(keys)?.unwrap_or(Record::DEFAULT))
}

/// `record` written in `keys`, in place of the one there.
///
/// # Errors
///
/// A record that cannot be written.
pub(crate) fn write(keys: &Path, record: &Record) -> Result<(), Error> {
    crate::material::replace_file(keys, RECORD, &record.text(), 0o644)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cryptography::policy::SecureBootSet as Set;

    use super::{RECORD, Record, kept, recorded, write};

    #[test]
    fn a_record_names_a_weaker_set_with_its_firmware_and_rsa_4096_alone() {
        // Requirement: crypto-policy section 3.6 ("a recorded fact"; the
        // warning names the firmware) and D-20261225-0925. Technique:
        // partition over (set) x (firmware named or not). Oracle: the
        // section -- rsa-4096 is the default no firmware wanted, a weaker
        // set is recorded for a firmware alone.
        assert_eq!(
            Record::of(Set::Rsa4096, None).expect("the default"),
            Record::DEFAULT
        );
        assert!(Record::of(Set::Rsa4096, Some("HP")).is_err());
        for weaker in [Set::Rsa3072, Set::Rsa2048] {
            let said = format!("{:#}", Record::of(weaker, None).expect_err("refused"));
            assert!(said.contains("--firmware"), "{said}");
            let record = Record::of(weaker, Some(" HP V75 Ver. 01.13.02 ")).expect("recorded");
            assert_eq!(record.set, weaker);
            assert_eq!(record.firmware.as_deref(), Some("HP V75 Ver. 01.13.02"));
        }
        // A firmware named by no line, or by none at all.
        for named in ["", "  ", "two\nlines", &"x".repeat(201)] {
            assert!(Record::of(Set::Rsa3072, Some(named)).is_err(), "{named:?}");
        }
        assert!(Record::of(Set::Rsa3072, Some(&"x".repeat(200))).is_ok());
    }

    #[test]
    fn a_record_written_reads_back_as_it_was() {
        // Technique: property over every set and a firmware with the
        // characters a double-quoted scalar escapes. Oracle: the round trip.
        let path = Path::new(RECORD);
        for record in [
            Record::DEFAULT,
            Record::of(Set::Rsa3072, Some(r#"Vendor "X" 1.0\2"#)).expect("recorded"),
            Record::of(Set::Rsa2048, Some("Insyde: 05.16 #1")).expect("recorded"),
        ] {
            assert_eq!(Record::read(&record.text(), path).expect("read"), record);
        }
        assert_eq!(Record::DEFAULT.text(), "set: rsa-4096\n");
    }

    #[test]
    fn a_record_that_is_none_is_refused_saying_what_one_holds() {
        // Technique: partition of the texts that are no record. Oracle: the
        // record's form (module documentation).
        let path = Path::new(RECORD);
        for (text, says) in [
            (
                "set: rsa-1024\n",
                "is no Secure Boot key set; atomos makes rsa-4096, rsa-3072, rsa-2048",
            ),
            ("set: rsa-4096\nkeys: two\n", "is no enrolment record"),
            ("firmware: HP\n", "is no enrolment record"),
            ("set: rsa-3072\n", "name it with --firmware"),
            ("set: rsa-4096\nfirmware: HP\n", "leave out --firmware"),
        ] {
            let said = format!("{:#}", Record::read(text, path).expect_err(text));
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    #[test]
    fn a_first_build_writes_the_default_and_a_record_there_is_the_one_read() {
        // Requirement: crypto-policy section 3.6, "a machine without a
        // record is built with rsa-4096". Technique: state transition over
        // the record -- absent, then rsa-4096 written by the first build,
        // then a fallback written, then read back by the next build.
        // Oracle: the record is the single source of the machine's set.
        let keys = tempfile::tempdir().expect("a directory");
        assert_eq!(kept(keys.path()).expect("read"), None);
        assert_eq!(recorded(keys.path()).expect("written"), Record::DEFAULT);
        assert_eq!(
            std::fs::read_to_string(keys.path().join(RECORD)).expect("there"),
            "set: rsa-4096\n"
        );
        let fallback = Record::of(Set::Rsa3072, Some("HP")).expect("recorded");
        write(keys.path(), &fallback).expect("written");
        assert_eq!(recorded(keys.path()).expect("read"), fallback);
        // A record that is a directory cannot be read, and is said.
        let other = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(other.path().join(RECORD)).expect("made");
        assert!(kept(other.path()).is_err());
    }
}
