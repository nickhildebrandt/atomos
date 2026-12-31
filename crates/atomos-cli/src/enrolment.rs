// SPDX-License-Identifier: Apache-2.0

//! A machine's enrolment record (crypto-policy section 3.6, roadmap M4.26):
//! which of the project's Secure Boot key sets the machine is enrolled with,
//! by the set's name and by its db certificate's fingerprint, and, for a set
//! weaker than `rsa-4096`, the firmware that wanted it. A recorded fact, not
//! a choice, so it lives in the machine's keys directory and never in the
//! machine's file, which states choices; it is public, and nothing private
//! lies with a machine. The record is the one source of the machine's set:
//! the build signs by the set it names, a further set where the project
//! holds one of that strength and its first set otherwise
//! ([`set_of`]), and a set of another size or another db certificate is
//! refused, never repaired ([`held_to`]).
//!
//! `secure-boot-enrolment.yaml`:
//!
//! ```yaml
//! set: rsa-3072
//! fingerprint: sha256:0f3c...
//! firmware: HP V75 Ver. 01.13.02
//! ```
//!
//! A machine without one is built with the project's first set, and its
//! first build writes it where that set is whole ([`recorded`]); `atomos
//! key create secure-boot --machine` writes it for a set it makes or finds
//! ([`crate::key`]). A project made before the key sets, whose keys hold
//! its one db key pair, goes on as it was: its machines are built with that
//! pair, and none is recorded.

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
    /// The SHA-256 of the set's db certificate as DER, `sha256:` and its
    /// hexadecimal: none in a record asked for and not yet held to a set
    /// ([`Record::of_the_set_in`]), always in one written.
    pub(crate) fingerprint: Option<String>,
}

/// The record as it is written.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    set: String,
    fingerprint: Option<String>,
    firmware: Option<String>,
}

impl Record {
    /// The default: `rsa-4096`, which no firmware wanted.
    pub(crate) const DEFAULT: Self = Self {
        set: Set::Rsa4096,
        firmware: None,
        fingerprint: None,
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
                    fingerprint: None,
                })
            }
        }
    }

    /// The record as its file holds it.
    #[must_use]
    pub(crate) fn text(&self) -> String {
        let fingerprint = self
            .fingerprint
            .as_ref()
            .map(|fingerprint| format!("fingerprint: {fingerprint}\n"));
        let firmware = self
            .firmware
            .as_ref()
            .map(|firmware| format!("firmware: {}\n", yaml_string(firmware)));
        format!(
            "set: {}\n{}{}",
            self.set.word(),
            fingerprint.unwrap_or_default(),
            firmware.unwrap_or_default()
        )
    }

    /// This record held to the set in `directory`: its fingerprint the
    /// set's db certificate's.
    ///
    /// # Errors
    ///
    /// The set cannot be read, or is of another strength than the record's.
    pub(crate) fn of_the_set_in(&self, directory: &Path) -> Result<Self, Error> {
        let (key, certificate) = crate::material::secure_boot(directory, String::new)?;
        let db = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
            .with_context(|| format!("the Secure Boot db key in {}", directory.display()))?;
        anyhow::ensure!(
            db.set() == self.set,
            "the Secure Boot key set in {} is {}, not {}",
            directory.display(),
            db.set(),
            self.set
        );
        Ok(Self {
            fingerprint: Some(fingerprint(&db)),
            ..self.clone()
        })
    }

    /// The record `text` holds, read from `path`.
    ///
    /// # Errors
    ///
    /// A text that is no record: not YAML, a field it has not, no set, a set
    /// atomos does not make, no fingerprint, or a firmware where none belongs
    /// or none where one does.
    pub(crate) fn read(text: &str, path: &Path) -> Result<Self, Error> {
        let written: Written = atomos_yaml::read(text).with_context(|| {
            format!(
                "{} is no enrolment record: `set:`, `fingerprint:` and, for a set weaker \
                 than rsa-4096, `firmware:`",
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
        let fingerprint = written.fingerprint.with_context(|| {
            format!(
                "{} names no `fingerprint:` of its set's db certificate, which a record holds \
                 from when it is written: a record is never repaired -- move it away and record \
                 the machine again with `atomos key create secure-boot --machine`",
                path.display()
            )
        })?;
        let record = Self::of(set, written.firmware.as_deref())
            .with_context(|| format!("{}", path.display()))?;
        Ok(Self {
            fingerprint: Some(fingerprint),
            ..record
        })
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

/// The record in `keys`, or, where it holds none, `first` written there
/// first: what a machine's first build does with the project's first set,
/// where it is whole (crypto-policy section 3.6).
///
/// # Errors
///
/// A record that cannot be read or is none, or one that cannot be written.
pub(crate) fn recorded(keys: &Path, first: &Record) -> Result<Record, Error> {
    if let Some(record) = kept(keys)? {
        return Ok(record);
    }
    crate::material::keep_file(keys, RECORD, &first.text(), 0o644)?;
    // Another build may have written its own meanwhile: what is there is
    // the record.
    Ok(kept(keys)?.unwrap_or_else(|| first.clone()))
}

/// The fingerprint a record names a set's db certificate by: `sha256:` and
/// the SHA-256 of its DER in hexadecimal.
pub(crate) fn fingerprint(db: &atomos_engine::secure_boot::Signer) -> String {
    format!(
        "sha256:{}",
        atomos_hexadecimal::encode(db.certificate_digest())
    )
}

/// The directory of the Secure Boot key set a machine whose keys are
/// `machine_keys` is signed by, of the project whose keys are
/// `project_keys`, and the machine's record: the further set of the
/// strength the record names, where the project holds one, and the
/// project's first set otherwise -- and without a record, the first set.
///
/// # Errors
///
/// A record that cannot be read or is none.
pub(crate) fn set_of(
    project_keys: &Path,
    machine_keys: &Path,
) -> Result<(std::path::PathBuf, Option<Record>), Error> {
    let record = kept(machine_keys)?;
    let directory = match &record {
        Some(record) => {
            let further = crate::material::further_set(project_keys, record.set);
            if further.is_dir() {
                further
            } else {
                project_keys.to_owned()
            }
        }
        None => project_keys.to_owned(),
    };
    Ok((directory, record))
}

/// Refused where `db`, the db key of the set in `directory`, is not the set
/// `record`, the record in `machine_keys`, names: of another strength, or
/// with another db certificate than its fingerprint names. A record is a
/// recorded fact and is never repaired: what the machine's firmware trusts
/// is the person's to know.
///
/// # Errors
///
/// As said, naming both and what to do.
pub(crate) fn held_to(
    record: &Record,
    db: &atomos_engine::secure_boot::Signer,
    (machine_keys, directory): (&Path, &Path),
) -> Result<(), Error> {
    let path = machine_keys.join(RECORD);
    anyhow::ensure!(
        db.set() == record.set,
        "the Secure Boot db key in {} is of the key set {} and the machine's enrolment record, \
         {}, names {}: a machine is signed by its recorded set's db key alone (crypto-policy \
         section 3.6). Give the project the set the record names, or, where the machine is \
         enrolled with another, record that one with `atomos key create secure-boot --machine`",
        directory.display(),
        db.set(),
        path.display(),
        record.set
    );
    let held = fingerprint(db);
    if record.fingerprint.as_deref() != Some(held.as_str()) {
        anyhow::bail!(
            "the machine's enrolment record, {}, names the {} set by the db certificate {}, and \
             the one in {} is {}: the set the machine's firmware was enrolled with is not the one \
             the project holds, and the record is never repaired. Put back the set the record \
             names; where the machine is enrolled with this one instead, move the record away and \
             record the machine again with `atomos key create secure-boot --machine`",
            path.display(),
            record.set,
            record.fingerprint.as_deref().unwrap_or("of none"),
            directory.display(),
            held
        );
    }
    Ok(())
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

    /// A record of `set` for `firmware`, held to a db certificate of the
    /// fingerprint `fingerprint`.
    fn held(set: Set, firmware: Option<&str>, fingerprint: &str) -> Record {
        Record {
            fingerprint: Some(fingerprint.to_owned()),
            ..Record::of(set, firmware).expect("recorded")
        }
    }

    #[test]
    fn a_record_written_reads_back_as_it_was() {
        // Technique: property over every set and a firmware with the
        // characters a double-quoted scalar escapes. Oracle: the round trip.
        let path = Path::new(RECORD);
        for record in [
            held(Set::Rsa4096, None, "sha256:00ff"),
            held(Set::Rsa3072, Some(r#"Vendor "X" 1.0\2"#), "sha256:01"),
            held(Set::Rsa2048, Some("Insyde: 05.16 #1"), "sha256:02"),
        ] {
            assert_eq!(Record::read(&record.text(), path).expect("read"), record);
        }
        assert_eq!(
            held(Set::Rsa4096, None, "sha256:00ff").text(),
            "set: rsa-4096\nfingerprint: sha256:00ff\n"
        );
    }

    #[test]
    fn a_record_that_is_none_is_refused_saying_what_one_holds() {
        // Technique: partition of the texts that are no record. Oracle: the
        // record's form (module documentation).
        let path = Path::new(RECORD);
        for (text, says) in [
            (
                "set: rsa-1024\nfingerprint: sha256:00\n",
                "is no Secure Boot key set; atomos makes rsa-4096, rsa-3072, rsa-2048",
            ),
            (
                "set: rsa-4096\nfingerprint: sha256:00\nkeys: two\n",
                "is no enrolment record",
            ),
            ("firmware: HP\n", "is no enrolment record"),
            ("set: rsa-4096\n", "names no `fingerprint:`"),
            (
                "set: rsa-3072\nfingerprint: sha256:00\n",
                "name it with --firmware",
            ),
            (
                "set: rsa-4096\nfingerprint: sha256:00\nfirmware: HP\n",
                "leave out --firmware",
            ),
        ] {
            let said = format!("{:#}", Record::read(text, path).expect_err(text));
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    #[test]
    fn a_first_build_writes_the_first_set_s_record_and_a_record_there_is_the_one_read() {
        // Requirement: crypto-policy section 3.6, "a machine without a
        // record is built with the project's first set". Technique: state
        // transition over the record -- absent, then the first set's
        // written by the first build, then a further set's written, then
        // read back by the next build. Oracle: the record is the single
        // source of the machine's set.
        let keys = tempfile::tempdir().expect("a directory");
        let first = held(Set::Rsa4096, None, "sha256:aa");
        assert_eq!(kept(keys.path()).expect("read"), None);
        assert_eq!(recorded(keys.path(), &first).expect("written"), first);
        assert_eq!(
            std::fs::read_to_string(keys.path().join(RECORD)).expect("there"),
            "set: rsa-4096\nfingerprint: sha256:aa\n"
        );
        let further = held(Set::Rsa3072, Some("HP"), "sha256:bb");
        write(keys.path(), &further).expect("written");
        assert_eq!(recorded(keys.path(), &first).expect("read"), further);
        // A record that is a directory cannot be read, and is said.
        let other = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(other.path().join(RECORD)).expect("made");
        assert!(kept(other.path()).is_err());
    }
}
