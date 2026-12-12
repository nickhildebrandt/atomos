// SPDX-License-Identifier: Apache-2.0

//! The project's administrators (decision 0057, Q-349): the one list of who
//! is one. Each is a person with a public key, the day it was made and the
//! day it expires, and -- once admitted -- the signature of the
//! administrator who admitted them. Identity never decides who is an
//! administrator, and nothing but this list does (Q-392).
//!
//! ```yaml
//! administrators:
//!   - name: nick
//!     key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
//!     created: 2026-12-12
//!     expires: 2027-12-12
//!     admitted:
//!       by: nick
//!       signature: |
//!         -----BEGIN SSH SIGNATURE-----
//!         ...
//!         -----END SSH SIGNATURE-----
//! ```
//!
//! An entry without `admitted` is a person who asked to be one, by `atomos
//! admin init`, and is not yet: their key signs nothing and the vault is not
//! theirs until an administrator admits them with `atomos admin add`. The
//! project's first administrator admits themselves, and only they may: every
//! other admission is another administrator's, whose own admission leads back
//! to the first.

use atomos_vault::administrator::{self, Day, PublicKey, Signature};
use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::units::{self, NAME};
use crate::error::{Error, Location};

/// One administrator, as the project file lists them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Administrator {
    /// Their name in the project.
    pub name: Spanned<String>,
    /// Their public key, as OpenSSH writes it: `ssh-ed25519 <base64>`.
    pub key: Spanned<String>,
    /// The day the key was made, `YYYY-MM-DD`.
    pub created: Spanned<String>,
    /// The day it expires: it signs until the day before.
    pub expires: Spanned<String>,
    /// Who admitted them, and their signature over this entry.
    #[serde(default)]
    pub admitted: Option<Admission>,
}

/// An administrator's admission of another: who, and their signature.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    /// The administrator who admitted them.
    pub by: Spanned<String>,
    /// Their signature over the entry, armoured as `ssh-keygen -Y sign`
    /// writes it.
    pub signature: Spanned<String>,
}

/// A refusal of one field of an administrator's entry.
fn invalid(
    path: &str,
    location: Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// An entry as atomos's own record of it: its key and its days read.
///
/// # Errors
///
/// [`Error`] at the field that is not what it says it is: a key that is no
/// administrator's, a day the calendar does not have, or one that expires
/// before it was made.
pub fn read(path: &str, entry: &Administrator) -> Result<administrator::Administrator, Error> {
    let key = PublicKey::read(&entry.key.value).map_err(|error| {
        invalid(
            path,
            at(&entry.key),
            "administrators.key",
            ("not an administrator's key", "ssh-ed25519 and its base64"),
            format!("{:?}: {error}", entry.key.value),
            "write the public key `atomos admin init` printed, as its `.pub` file has it",
        )
    })?;
    let day = |field: &Spanned<String>, name: &str| {
        field.value.parse::<Day>().map_err(|_| {
            invalid(
                path,
                at(field),
                name,
                ("not a date", "YYYY-MM-DD, a day the calendar has"),
                format!("{:?}", field.value),
                "write the day as `atomos admin init` wrote it",
            )
        })
    };
    let created = day(&entry.created, "administrators.created")?;
    let expires = day(&entry.expires, "administrators.expires")?;
    if expires <= created {
        return Err(invalid(
            path,
            at(&entry.expires),
            "administrators.expires",
            (
                "a key that expires before it was made",
                "a day after `created`",
            ),
            format!("{expires}, and it was made {created}"),
            "a key is good for a year unless the configuration says otherwise (Q-389)",
        ));
    }
    Ok(administrator::Administrator {
        name: entry.name.value.clone(),
        key,
        created,
        expires,
    })
}

/// The list on its own terms: every name and every key once, each entry
/// read, and every admission made by an administrator admitted themselves
/// -- the first by themselves, every other by another -- and their key's
/// over the entry.
///
/// # Errors
///
/// [`Error`] at the first field that is wrong.
pub fn validate(path: &str, list: &[Administrator]) -> Result<(), Error> {
    let mut read_entries = Vec::with_capacity(list.len());
    for entry in list {
        units::named(
            path,
            "administrators.name",
            &entry.name,
            NAME,
            "names an administrator, and an admission names them by it",
        )?;
        read_entries.push(read(path, entry)?);
    }
    let names: Vec<Spanned<String>> = list.iter().map(|entry| entry.name.clone()).collect();
    super::once(path, &names, "administrators.name", "administrator")?;
    for (index, entry) in read_entries.iter().enumerate() {
        if read_entries[..index]
            .iter()
            .any(|earlier| earlier.key == entry.key)
        {
            return Err(invalid(
                path,
                at(&list[index].key),
                "administrators.key",
                ("the same key twice", "each administrator's own key"),
                format!("{}, which an administrator above holds", entry.key),
                "a key is one person's: each administrator makes their own with `atomos admin \
                 init`",
            ));
        }
    }
    admissions(path, list, &read_entries)
}

/// Every admission in `list`, whose entries `read` are, checked.
fn admissions(
    path: &str,
    list: &[Administrator],
    read: &[administrator::Administrator],
) -> Result<(), Error> {
    let mut founder: Option<&Spanned<String>> = None;
    for (entry, record) in list.iter().zip(read) {
        let Some(admission) = &entry.admitted else {
            continue;
        };
        let Some(admitter) = read.iter().find(|other| other.name == admission.by.value) else {
            return Err(invalid(
                path,
                at(&admission.by),
                "administrators.admitted.by",
                ("nobody the list names", "an administrator of the list"),
                format!("{:?}", admission.by.value),
                "an administrator admits another with `atomos admin add`; one removed is \
                 replaced as the admitter by whoever removed them",
            ));
        };
        if admission.by.value == entry.name.value {
            if let Some(first) = founder {
                return Err(invalid(
                    path,
                    at(&admission.by),
                    "administrators.admitted.by",
                    (
                        "an administrator who admits themselves, beside the first",
                        "another administrator",
                    ),
                    format!(
                        "{:?}, where {:?} admitted themselves already",
                        admission.by.value, first.value
                    ),
                    "only the project's first administrator admits themselves; every other \
                     is admitted by one who is, with `atomos admin add`",
                ));
            }
            founder = Some(&entry.name);
        }
        let signature = Signature::read(&admission.signature.value)
            .and_then(|signature| record.is_admitted(&signature, admitter))
            .map_err(|error| {
                invalid(
                    path,
                    at(&admission.signature),
                    "administrators.admitted.signature",
                    (
                        "not the admitter's signature over this entry",
                        "the signature `atomos admin add` wrote",
                    ),
                    error.to_string(),
                    "an entry changed after it was admitted is admitted again, by an \
                     administrator, with `atomos admin add`",
                )
            });
        signature?;
    }
    // Each admission leads back to the first administrator: one whose admitter
    // is admitted by nobody, or only by another such, is admitted by nobody.
    let mut admitted: Vec<&str> = founder.iter().map(|name| name.value.as_str()).collect();
    loop {
        let more: Vec<&str> = list
            .iter()
            .filter(|entry| !admitted.contains(&entry.name.value.as_str()))
            .filter(|entry| {
                entry
                    .admitted
                    .as_ref()
                    .is_some_and(|admission| admitted.contains(&admission.by.value.as_str()))
            })
            .map(|entry| entry.name.value.as_str())
            .collect();
        if more.is_empty() {
            break;
        }
        admitted.extend(more);
    }
    if let Some((entry, admission)) = list.iter().find_map(|entry| {
        let admission = entry.admitted.as_ref()?;
        (!admitted.contains(&entry.name.value.as_str())).then_some((entry, admission))
    }) {
        return Err(invalid(
            path,
            at(&admission.by),
            "administrators.admitted.by",
            (
                "an admitter whose own admission leads back to no first administrator",
                "an administrator admitted themselves",
            ),
            format!("{:?}, for {:?}", admission.by.value, entry.name.value),
            "an administrator admitted by the first, or by one they admitted, admits them \
             again with `atomos admin add`",
        ));
    }
    Ok(())
}

/// The administrators of `list` who are admitted, as atomos's record of them:
/// what signs, and what the vault is encrypted to. An entry not admitted is
/// none of them. Read from a list [`validate`] passed.
#[must_use]
pub fn admitted(path: &str, list: &[Administrator]) -> Vec<administrator::Administrator> {
    list.iter()
        .filter(|entry| entry.admitted.is_some())
        .filter_map(|entry| read(path, entry).ok())
        .collect()
}

/// Whether every admitted administrator's key still signs on `today`: a key
/// past its day is refused, as it signs nothing new (Q-389).
///
/// # Errors
///
/// [`Error`] at the `expires` of the first that does not.
pub fn current(path: &str, list: &[Administrator], today: Day) -> Result<(), Error> {
    for entry in list.iter().filter(|entry| entry.admitted.is_some()) {
        let record = read(path, entry)?;
        if record.expires <= today {
            return Err(invalid(
                path,
                at(&entry.expires),
                "administrators.expires",
                (
                    "a key that has expired",
                    "a day after today, for an administrator's key",
                ),
                format!(
                    "{} for {}, and today is {today}",
                    record.expires, record.name
                ),
                "an expired key signs nothing new: renew it with `atomos admin renew` once it \
                 is built (M18.29), or remove the administrator with `atomos admin remove`",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{self, PrivateKey};

    use super::{admitted, current, validate};
    use crate::project::{Project, read};

    /// A key, and its entry admitted by `by` with `admitter`'s key.
    struct Person {
        key: PrivateKey,
        name: &'static str,
    }

    impl Person {
        fn new(name: &'static str) -> Self {
            Self {
                key: PrivateKey::generate().expect("a key"),
                name,
            }
        }

        fn record(&self, created: &str, expires: &str) -> administrator::Administrator {
            administrator::Administrator {
                name: self.name.to_owned(),
                key: self.key.public().expect("public"),
                created: created.parse().expect("a day"),
                expires: expires.parse().expect("a day"),
            }
        }

        /// The entry, admitted by `by` where there is one.
        fn entry(&self, by: Option<&Self>, (created, expires): (&str, &str)) -> String {
            let record = self.record(created, expires);
            let entry = format!(
                "  - name: {}\n    key: {}\n    created: {created}\n    expires: {expires}\n",
                self.name, record.key
            );
            let Some(by) = by else {
                return entry;
            };
            let signature = record.admitted_by(&by.key).expect("signed").to_string();
            format!(
                "{entry}    admitted:\n      by: {}\n      signature: |\n{}\n",
                by.name,
                signature
                    .lines()
                    .map(|line| format!("        {line}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        }
    }

    const YEAR: (&str, &str) = ("2026-12-12", "2027-12-12");

    fn project(entries: &[String]) -> Result<Project, crate::error::Error> {
        read(
            "atomos.project.yaml",
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n{}",
                entries.concat()
            ),
        )
    }

    fn refused(entries: &[String]) -> String {
        project(entries).expect_err("refused").to_string()
    }

    #[test]
    fn the_first_administrator_admits_themselves_and_admits_the_next() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let read = project(&[
            nick.entry(Some(&nick), YEAR),
            anna.entry(Some(&nick), ("2026-12-13", "2027-12-13")),
        ])
        .expect("it reads");
        let records = admitted("atomos.project.yaml", &read.administrators);
        assert_eq!(
            records
                .iter()
                .map(|record| record.name.as_str())
                .collect::<Vec<_>>(),
            ["nick", "anna"]
        );
        assert_eq!(records[1], anna.record("2026-12-13", "2027-12-13"));
        validate("atomos.project.yaml", &read.administrators).expect("valid");
    }

    #[test]
    fn a_person_not_admitted_yet_is_listed_and_no_administrator() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let read =
            project(&[nick.entry(Some(&nick), YEAR), anna.entry(None, YEAR)]).expect("it reads");
        assert_eq!(read.administrators.len(), 2);
        assert_eq!(
            admitted("atomos.project.yaml", &read.administrators).len(),
            1
        );
    }

    #[test]
    fn a_duplicate_a_malformed_and_a_backwards_entry_are_refused_at_their_field() {
        let nick = Person::new("nick");
        let said = refused(&[nick.entry(Some(&nick), YEAR), nick.entry(None, YEAR)]);
        assert!(
            said.contains("administrators.name") && said.contains("twice"),
            "{said}"
        );

        let again = nick.entry(None, YEAR).replace("name: nick", "name: anna");
        let said = refused(&[nick.entry(Some(&nick), YEAR), again]);
        assert!(
            said.contains("administrators.key") && said.contains("the same key twice"),
            "{said}"
        );

        let malformed = nick.entry(None, YEAR).replace("ssh-ed25519 ", "ssh-rsa ");
        let said = refused(&[malformed]);
        assert!(
            said.contains("administrators.key") && said.contains("Ed25519"),
            "{said}"
        );

        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("created: 2026-12-12", "created: 2026-02-30")]);
        assert!(
            said.contains("administrators.created") && said.contains("not a date"),
            "{said}"
        );
        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("expires: 2027-12-12", "expires: soon")]);
        assert!(
            said.contains("administrators.expires") && said.contains("not a date"),
            "{said}"
        );
        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("expires: 2027-12-12", "expires: 2026-12-12")]);
        assert!(
            said.contains("administrators.expires") && said.contains("before it was made"),
            "{said}"
        );

        let said = refused(&[nick.entry(None, YEAR).replace("name: nick", "name: Nick!")]);
        assert!(said.contains("administrators.name"), "{said}");
    }

    #[test]
    fn an_admission_nobody_could_have_made_is_refused_at_its_field() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let eve = Person::new("eve");

        // By somebody the list does not name.
        let said = refused(&[nick.entry(Some(&nick), YEAR), anna.entry(Some(&eve), YEAR)]);
        assert!(
            said.contains("administrators.admitted.by") && said.contains("\"eve\""),
            "{said}"
        );

        // Signed by another key than the admitter's.
        let forged = anna.entry(Some(&eve), YEAR).replace("by: eve", "by: nick");
        let said = refused(&[nick.entry(Some(&nick), YEAR), forged]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // An entry changed after its admission.
        let changed = anna
            .entry(Some(&nick), YEAR)
            .replace("expires: 2027-12-12", "expires: 2030-12-12");
        let said = refused(&[nick.entry(Some(&nick), YEAR), changed]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // A signature that is none.
        let none = anna
            .entry(Some(&nick), YEAR)
            .replace("BEGIN SSH SIGNATURE", "BEGIN NOTHING");
        let said = refused(&[nick.entry(Some(&nick), YEAR), none]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // Two who admit themselves.
        let said = refused(&[nick.entry(Some(&nick), YEAR), anna.entry(Some(&anna), YEAR)]);
        assert!(said.contains("beside the first"), "{said}");

        // Two who admit each other, and nobody leads back to the first.
        let said = refused(&[anna.entry(Some(&eve), YEAR), eve.entry(Some(&anna), YEAR)]);
        assert!(
            said.contains("leads back to no first administrator"),
            "{said}"
        );
    }

    #[test]
    fn an_expired_key_is_refused_at_its_expires_and_one_asking_is_not() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let read = project(&[
            nick.entry(Some(&nick), YEAR),
            anna.entry(None, ("2020-01-01", "2021-01-01")),
        ])
        .expect("it reads");
        current(
            "atomos.project.yaml",
            &read.administrators,
            "2027-12-11".parse().expect("a day"),
        )
        .expect("nick's key signs, and anna is no administrator yet");
        let said = current(
            "atomos.project.yaml",
            &read.administrators,
            "2027-12-12".parse().expect("a day"),
        )
        .expect_err("expired")
        .to_string();
        assert!(
            said.contains("administrators.expires") && said.contains("2027-12-12 for nick"),
            "{said}"
        );
    }
}
