// SPDX-License-Identifier: Apache-2.0

//! A project's administrators and their personal keys (decision 0057,
//! Q-349): who they are, what their keys sign, and how the vault is opened
//! for each of them.
//!
//! An administrator is a person listed with their public key in the
//! project's configuration; [`Administrator`] is that entry as the rest of
//! this crate reads it. Each holds one key, [`PrivateKey`], Ed25519 under a
//! passphrase of their own, which serves everything: Git signs commits with
//! it -- [`Commit`] says which administrator signed one -- an administrator
//! admits another with it -- [`Signature`] over the new entry's
//! [`Administrator::statement`] -- and the project's vault is encrypted to
//! it ([`crate::project`]). The formats are argued in
//! [decision 0060](../../../../docs/decisions/0060-the-administrators-keys.md).

mod commit;
mod day;
mod key;
pub(crate) mod recipient;
mod signature;
mod wire;

pub use commit::Commit;
pub use day::Day;
pub use key::{PrivateKey, PublicKey};
pub use signature::Signature;

/// The namespace an administrator's admission is signed for: no signature
/// made for Git or anything else is one.
pub const ADMISSION: &str = "atomos-administrator";

/// How long a key is good for unless the configuration says otherwise: a
/// year (Q-389).
pub const YEARS: i64 = 1;

/// What is wrong with a key, a signature or a commit.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not an administrator's key.
    #[error("this is not an administrator's key: {why}")]
    Key {
        /// What about it.
        why: String,
    },

    /// The passphrase does not open the key.
    #[error(
        "this passphrase does not open the key. Whether the passphrase or the file is wrong, \
         the file cannot tell"
    )]
    Passphrase,

    /// Not a signature, or not the one it claims to be.
    #[error("this is not a good signature: {why}")]
    Signature {
        /// What about it.
        why: String,
    },

    /// Not a commit, or one that carries no signature.
    #[error("this is not a signed commit: {why}")]
    Commit {
        /// What about it.
        why: String,
    },

    /// Signed with a key no administrator of the project holds.
    #[error("it is signed with the key {fingerprint}, which no administrator of the project holds")]
    Signer {
        /// The key's fingerprint.
        fingerprint: String,
    },

    /// Signed on a day the key signs nothing on.
    #[error(
        "{name}'s key signs from {created} to the day before {expires}, and not on {day}: an \
         expired key signs nothing new (Q-389)"
    )]
    Expired {
        /// The administrator.
        name: String,
        /// The day the key was made.
        created: Day,
        /// The day it no longer signs.
        expires: Day,
        /// The day it was asked to sign on.
        day: Day,
    },

    /// Not a date.
    #[error("{written:?} is not a date of the calendar, written YYYY-MM-DD")]
    Day {
        /// What was written.
        written: String,
    },

    /// The machine could not do something this needs.
    #[error("{what}")]
    Unusable {
        /// What it could not do.
        what: String,
    },
}

/// What OpenSSL could not do, said as what it was asked: `map_err`'s
/// argument wherever a call into it fails only with the machine.
pub(crate) fn unusable(what: &'static str) -> impl FnOnce(openssl::error::ErrorStack) -> Error {
    move |error| Error::Unusable {
        what: format!("{what}: {error}"),
    }
}

/// An administrator, as the project's configuration lists them: a record of
/// what the configuration says, checked there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administrator {
    /// Their name in the project.
    pub name: String,
    /// Their public key.
    pub key: PublicKey,
    /// The day the key was made: it signs from then.
    pub created: Day,
    /// The day it expires: it signs until the day before.
    pub expires: Day,
}

impl Administrator {
    /// What an admission of this administrator is a signature over: every
    /// field of the entry, one a line, so that a signature for one entry is
    /// none for another.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos administrator\nname: {}\nkey: {}\ncreated: {}\nexpires: {}\n",
            self.name, self.key, self.created, self.expires
        )
        .into_bytes()
    }

    /// Whether the key signs on `day`: from the day it was made to the day
    /// before it expires.
    ///
    /// # Errors
    ///
    /// [`Error::Expired`] where it does not.
    pub fn signs_on(&self, day: Day) -> Result<(), Error> {
        if self.created <= day && day < self.expires {
            return Ok(());
        }
        Err(Error::Expired {
            name: self.name.clone(),
            created: self.created,
            expires: self.expires,
            day,
        })
    }

    /// This administrator admitted by the holder of `key`: their signature
    /// over [`Self::statement`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn admitted_by(&self, key: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(key, ADMISSION, &self.statement())
    }

    /// Whether `signature` admits this administrator, made by `admitter`:
    /// their key's, over this entry, on a day their key signed on -- one on
    /// which this entry was there to sign, the day its key was made or the
    /// admitter's own first, whichever is later: an administrator who stands
    /// in for a removed one admits those it admitted on the day they do.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else, [`Error::Expired`] where the
    /// admitter's key did not sign then.
    pub fn is_admitted(&self, signature: &Signature, admitter: &Self) -> Result<(), Error> {
        if signature.signer() != &admitter.key {
            return Err(Error::Signer {
                fingerprint: signature.signer().fingerprint(),
            });
        }
        signature.verify(ADMISSION, &self.statement())?;
        admitter.signs_on(self.created.max(admitter.created))
    }
}

#[cfg(test)]
mod tests {
    use super::{Administrator, Error, PrivateKey, unusable};

    fn entry(name: &str, key: &PrivateKey, created: &str, expires: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: created.parse().expect("a day"),
            expires: expires.parse().expect("a day"),
        }
    }

    #[test]
    fn what_openssl_could_not_do_is_said_with_what_it_was_asked() {
        let said = unusable("the key could not be made")(openssl::error::ErrorStack::get());
        assert!(
            matches!(&said, Error::Unusable { what } if what.starts_with("the key could not be made: ")),
            "{said}"
        );
    }

    #[test]
    fn a_statement_names_every_field_of_the_entry() {
        let key = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &key, "2026-12-12", "2027-12-12");
        let said = String::from_utf8(nick.statement()).expect("text");
        assert_eq!(
            said,
            format!(
                "atomos administrator\nname: nick\nkey: {}\ncreated: 2026-12-12\nexpires: \
                 2027-12-12\n",
                nick.key
            )
        );
    }

    #[test]
    fn an_administrator_admitted_by_another_is_said_to_be_and_no_one_else() {
        let first = PrivateKey::generate().expect("a key");
        let second = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &first, "2026-01-01", "2027-01-01");
        let anna = entry("anna", &second, "2026-06-01", "2027-06-01");
        let admission = anna.admitted_by(&first).expect("signed");
        anna.is_admitted(&admission, &nick).expect("admitted");

        // Signed by anna herself, or over another entry.
        let own = anna.admitted_by(&second).expect("signed");
        assert!(matches!(
            anna.is_admitted(&own, &nick),
            Err(Error::Signer { .. })
        ));
        let mut changed = anna.clone();
        changed.expires = "2030-01-01".parse().expect("a day");
        assert!(matches!(
            changed.is_admitted(&admission, &nick),
            Err(Error::Signature { .. })
        ));

        // By a key that did not sign on the day anna's was made.
        let late = entry("anna", &second, "2027-02-01", "2028-02-01");
        let admission = late.admitted_by(&first).expect("signed");
        assert!(matches!(
            late.is_admitted(&admission, &nick),
            Err(Error::Expired { .. })
        ));
    }

    #[test]
    fn a_key_signs_from_the_day_it_was_made_to_the_day_before_it_expires() {
        let key = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &key, "2026-12-12", "2027-12-12");
        for (day, signs) in [
            ("2026-12-11", false),
            ("2026-12-12", true),
            ("2027-12-11", true),
            ("2027-12-12", false),
        ] {
            assert_eq!(
                nick.signs_on(day.parse().expect("a day")).is_ok(),
                signs,
                "{day}"
            );
        }
        let said = nick
            .signs_on("2028-01-01".parse().expect("a day"))
            .expect_err("expired")
            .to_string();
        assert!(
            said.contains("nick's key signs from 2026-12-12 to the day before 2027-12-12")
                && said.contains("not on 2028-01-01"),
            "{said}"
        );
    }
}
