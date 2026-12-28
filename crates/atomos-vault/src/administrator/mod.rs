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
//! [`Administrator::statement`] -- and renews it with it: the key before signs
//! the entry of the key after ([`Administrator::renewed_with`]). The
//! project's vault is encrypted to it ([`crate::project`]). Beside the
//! administrators stands the project's one recovery key, [`RecoveryKey`]
//! (Q-384): kept on paper as the words of a recovery code rather than in a
//! file, a recipient of the vault too, and an admitter -- every use of it recorded, [`RecoveryUse`]. A
//! machine admits a connection of `atomos publish` by the certificate an
//! administrator's key issues for it ([`admission`]). The formats are argued in
//! [decision 0060](../../../../docs/decisions/0060-the-administrators-keys.md).
//!
//! An admission vouches for more than the key: the person's [`Appointment`]
//! -- their mail, whether they are staff, and the rights of the fixed
//! catalogue they hold, and where ([`rights`], [decision
//! 0096](../../../../docs/decisions/0096-the-administrators-rights.md)). A
//! renewal vouches for the key alone, so that a key renews itself and never
//! its holder's rights.

pub mod admission;
mod commit;
mod day;
pub(crate) mod key;
pub(crate) mod recipient;
mod recovery;
pub mod rights;
mod schemed;
mod signature;

pub use commit::Commit;
pub use day::Day;
pub use key::{PrivateKey, PublicKey};
pub use recovery::{
    Confirmation, RECOVERY_CONFIRMATION, RECOVERY_KEY, RECOVERY_ROTATION, RECOVERY_USE, Recovery,
    RecoveryKey, RecoveryUse, Rotation, Typed, covered,
};
pub use schemed::{Malformed, Schemed};
pub use signature::Signature;

/// The namespace an administrator's admission is signed for: no signature
/// made for Git or anything else is one.
pub const ADMISSION: &str = "atomos-administrator";

/// The namespace a key's renewal is signed for: the key before over the
/// entry of the key after. Neither an admission nor a commit's signature is
/// one, nor one of these either of them.
pub const RENEWAL: &str = "atomos-administrator-renewal";

/// How long a key is good for unless the configuration says otherwise: a
/// year (Q-389).
pub const YEARS: i64 = 1;

/// The days after a key expired in which it still signs its own renewal,
/// and nothing else (Q-389): a month, the longest absence a person's year
/// commonly has -- a holiday, an illness -- so that a reminder missed while
/// away does not cost another administrator's admission, and no longer, as
/// a stolen key could renew itself in that time as well. Past it, another
/// administrator admits a new key, or the recovery key does (Q-384).
pub const GRACE: i64 = 30;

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

    /// Asked to renew past the days a key renews on.
    #[error(
        "{name}'s key expired on {expires} and renewed itself until the day before {until}, \
         and not on {day}: another administrator admits a new key for them, or the recovery \
         key does (Q-389)"
    )]
    Lapsed {
        /// The administrator.
        name: String,
        /// The day the key expired.
        expires: Day,
        /// The day it no longer renews itself, [`GRACE`] days later.
        until: Day,
        /// The day it was asked to renew on.
        day: Day,
    },

    /// Good for longer than a key is.
    #[error(
        "{name}'s key is said to be good from {created} to the day before {expires}: longer \
         than a key is good for, a year at most (Q-389)"
    )]
    Unbounded {
        /// The administrator.
        name: String,
        /// The day the key was made.
        created: Day,
        /// The day it is said to expire.
        expires: Day,
    },

    /// Made on a day that has not come yet.
    #[error(
        "{name}'s key is said to be made on {created}, and today is {today}: a key is made on \
         a day that has come"
    )]
    Future {
        /// The administrator.
        name: String,
        /// The day it is said to be made.
        created: Day,
        /// Today.
        today: Day,
    },

    /// Words that are not the project's recovery key.
    #[error("these words are not the project's recovery key: {why}")]
    Words {
        /// What about them.
        why: String,
    },

    /// Not a date.
    #[error("{written:?} is not a date of the calendar, written YYYY-MM-DD")]
    Day {
        /// What was written.
        written: String,
    },

    /// A line that is not an administrator as [`Administrator::line`]
    /// writes them: fewer than four words apart by spaces.
    #[error("not a name, the day its key was made, the day it expires and the key")]
    Line,

    /// A recovery code's key could not be derived.
    #[error("the recovery key's seed could not be derived")]
    Underived(#[from] atomos_cryptography::derive::Underived),

    /// The machine could not do something this needs.
    #[error("{what}")]
    Unusable {
        /// What it could not do.
        what: String,
    },

    /// A field longer than SSH's wire encoding holds.
    #[error(transparent)]
    TooLong(#[from] atomos_cryptography::ssh::wire::TooLong),
}

/// What the cryptography could not do, said as what it was asked:
/// `map_err`'s argument wherever a call into it fails only with the machine.
pub(crate) fn unusable(what: &'static str) -> impl FnOnce(atomos_cryptography::Refused) -> Error {
    move |error| Error::Unusable {
        what: format!("{what}: {}", atomos_error::said(&error)),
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

/// What an admission vouches for beside the key (decision 0096): the
/// person's mail, whether they are staff of the organisation the project is
/// or an external, and the rights they hold. Checked where it is read; the
/// statement writes it as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appointment {
    /// Their mail address.
    pub mail: String,
    /// Whether they are no member of the organisation's staff: a contractor,
    /// a service provider.
    pub external: bool,
    /// The rights they hold, and where.
    pub rights: rights::Grants,
}

impl Appointment {
    /// An owner's, at `mail`: `full`, and staff -- what the project's first
    /// administrator admits themselves to.
    #[must_use]
    pub fn owner(mail: &str) -> Self {
        Self {
            mail: mail.to_owned(),
            external: false,
            rights: rights::Grants::full(),
        }
    }

    /// Its lines in an admission's statement: `mail`, `external`, and each
    /// right.
    fn said(&self) -> String {
        format!(
            "mail: {}\nexternal: {}\n{}",
            self.mail,
            if self.external { "yes" } else { "no" },
            self.rights.said()
        )
    }

    /// Its lines in an admission's statement on one, `; ` between them: what
    /// a project vault's anchor keeps of the appointment of an administrator
    /// who holds no `full` (decision 0096).
    #[must_use]
    pub fn line(&self) -> String {
        self.said().trim_end().replace('\n', "; ")
    }
}

impl Administrator {
    /// What a renewal of this administrator's key is a signature over: every
    /// field of the key's entry, one a line, so that a signature for one
    /// entry is none for another.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos administrator\nname: {}\nkey: {}\ncreated: {}\nexpires: {}\n",
            self.name, self.key, self.created, self.expires
        )
        .into_bytes()
    }

    /// This administrator on a line: the name, the day the key was made,
    /// the day it expires and the key as OpenSSH writes it, each after a
    /// space -- the one way of writing an administrator on a line, which
    /// the list of administrators an image carries and the declaration of
    /// a version (decision 0097) both write, and [`Self::read_line`] reads.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{} {} {} {}",
            self.name, self.created, self.expires, self.key
        )
    }

    /// The administrator `line` says, as [`Self::line`] writes them: a
    /// name, two days and the key, apart by a space, the key the rest of
    /// the line.
    ///
    /// # Errors
    ///
    /// [`Error::Line`] for fewer than four words, [`Error::Day`] for a day
    /// that is none, and [`Error::Key`] for what is no administrator's key.
    pub fn read_line(line: &str) -> Result<Self, Error> {
        let mut words = line.splitn(4, ' ');
        let (Some(name), Some(created), Some(expires), Some(key)) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(Error::Line);
        };
        Ok(Self {
            name: name.to_owned(),
            created: created.parse()?,
            expires: expires.parse()?,
            key: PublicKey::read(key)?,
        })
    }

    /// What an admission of this administrator to `appointment` is a
    /// signature over: [`Self::statement`], then the appointment's lines --
    /// so that an admission for one appointment is none for another, and a
    /// right changed is admitted again.
    #[must_use]
    pub fn admission(&self, appointment: &Appointment) -> Vec<u8> {
        let mut statement = self.statement();
        statement.extend(appointment.said().into_bytes());
        statement
    }

    /// Whether the entry's days are a key's: good for [`YEARS`] at most from
    /// the day it was made. A longer one would let a renewal backdated into
    /// the grace of a key long expired reach today in one step.
    ///
    /// # Errors
    ///
    /// [`Error::Unbounded`] where it is good for longer.
    pub fn bounded(&self) -> Result<(), Error> {
        if self.expires <= self.created.years_later(YEARS) {
            return Ok(());
        }
        Err(Error::Unbounded {
            name: self.name.clone(),
            created: self.created,
            expires: self.expires,
        })
    }

    /// Whether the key was made by `today`: a day that has come.
    ///
    /// # Errors
    ///
    /// [`Error::Future`] for a day after it.
    pub fn made_by(&self, today: Day) -> Result<(), Error> {
        if self.created <= today {
            return Ok(());
        }
        Err(Error::Future {
            name: self.name.clone(),
            created: self.created,
            today,
        })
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

    /// Whether the key signs its own renewal on `day`: from the day it was
    /// made to the day before it expired, and the [`GRACE`] days after.
    ///
    /// # Errors
    ///
    /// [`Error::Expired`] before it was made, [`Error::Lapsed`] past the
    /// grace.
    pub fn renews_on(&self, day: Day) -> Result<(), Error> {
        let until = self.expires.days_later(GRACE);
        if day < self.created {
            return self.signs_on(day);
        }
        if day < until {
            return Ok(());
        }
        Err(Error::Lapsed {
            name: self.name.clone(),
            expires: self.expires,
            until,
            day,
        })
    }

    /// This entry, of the key after, renewed by the key before, `previous`:
    /// its signature over [`Self::statement`], for [`RENEWAL`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn renewed_with(&self, previous: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(previous, RENEWAL, &self.statement())
    }

    /// Whether `signature` renews `previous`, the same administrator's entry
    /// of the key before, to this one: made by that key, for [`RENEWAL`],
    /// over this entry, and on a day it renewed on -- the day this key was
    /// made, not before the key before was, and before it expired or within
    /// the [`GRACE`] after -- to a key that is not that one, each good for
    /// [`YEARS`] at most.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] for another administrator's entry or the same key
    /// again, [`Error::Unbounded`] for either good longer than a key is,
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else or for another purpose,
    /// [`Error::Expired`] or [`Error::Lapsed`] where the key before did not
    /// renew on that day.
    pub fn is_renewal_of(&self, signature: &Signature, previous: &Self) -> Result<(), Error> {
        if previous.name != self.name {
            return Err(Error::Key {
                why: format!(
                    "a key of {}'s renews no key of {}'s: each renews their own",
                    previous.name, self.name
                ),
            });
        }
        if previous.key == self.key {
            return Err(Error::Key {
                why: format!("{} renews itself, and a renewal is a new key", self.key),
            });
        }
        previous.bounded()?;
        self.bounded()?;
        if signature.signer() != &previous.key {
            return Err(Error::Signer {
                fingerprint: signature.signer().fingerprint(),
            });
        }
        signature.verify(RENEWAL, &self.statement())?;
        previous.renews_on(self.created)
    }

    /// This administrator admitted to `appointment` by the holder of `key`:
    /// their signature over [`Self::admission`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn admitted_by(
        &self,
        key: &PrivateKey,
        appointment: &Appointment,
    ) -> Result<Signature, Error> {
        Signature::made(key, ADMISSION, &self.admission(appointment))
    }

    /// Whether `signature` admits this administrator to `appointment`, made
    /// by `admitter`: their key's, over this entry and that appointment, on a
    /// day their key signed on -- one on
    /// which this entry was there to sign, the day its key was made or the
    /// admitter's own first, whichever is later: an administrator who stands
    /// in for a removed one admits those it admitted on the day they do.
    ///
    /// # Errors
    ///
    /// [`Error::Unbounded`] for an entry good longer than a key is,
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else, [`Error::Expired`] where the
    /// admitter's key did not sign then.
    pub fn is_admitted(
        &self,
        signature: &Signature,
        admitter: &Self,
        appointment: &Appointment,
    ) -> Result<(), Error> {
        self.bounded()?;
        if signature.signer() != &admitter.key {
            return Err(Error::Signer {
                fingerprint: signature.signer().fingerprint(),
            });
        }
        signature.verify(ADMISSION, &self.admission(appointment))?;
        admitter.signs_on(self.created.max(admitter.created))
    }
}

#[cfg(test)]
mod tests {
    use super::rights::{Grant, Grants, Right, Scope};
    use super::{ADMISSION, Administrator, Appointment, Error, GRACE, PrivateKey, unusable};

    /// An owner's appointment, at `mail`.
    fn owner(mail: &str) -> Appointment {
        Appointment {
            mail: mail.to_owned(),
            external: false,
            rights: Grants::full(),
        }
    }

    fn entry(name: &str, key: &PrivateKey, created: &str, expires: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: created.parse().expect("a day"),
            expires: expires.parse().expect("a day"),
        }
    }

    #[test]
    fn what_the_cryptography_could_not_do_is_said_with_what_it_was_asked() {
        let refused =
            atomos_cryptography::key::PublicKey::read_pem(b"no key").expect_err("refused");
        let said = unusable("the key could not be made")(refused);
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

    /// Verifies: REQ-UPDATE-185. Technique: partition. Oracle:
    /// specification -- an administrator written on a line is the name, the
    /// two days and the key, a space apart, and reads back as themselves; a
    /// comment OpenSSH writes after a key is not part of it.
    #[test]
    fn an_administrator_on_a_line_is_the_name_the_days_and_the_key() {
        let key = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &key, "2026-12-12", "2027-12-12");
        let line = nick.line();
        assert_eq!(line, format!("nick 2026-12-12 2027-12-12 {}", nick.key));
        assert_eq!(Administrator::read_line(&line).expect("read"), nick);
        assert_eq!(
            Administrator::read_line(&format!("{line} nick@laptop")).expect("read"),
            nick
        );
    }

    /// Verifies: REQ-UPDATE-185. Technique: partition and boundary -- an
    /// empty line, one byte, three words, a day left out, a day that is
    /// none, a key that is none. Oracle: specification -- each refused by
    /// what it lacks.
    #[test]
    fn a_line_that_is_no_administrator_is_refused_by_what_it_lacks() {
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public");
        for short in ["", "n", "nick 2026-12-12 2027-12-12"] {
            assert!(
                matches!(Administrator::read_line(short), Err(Error::Line)),
                "{short:?}"
            );
        }
        assert_eq!(
            Error::Line.to_string(),
            "not a name, the day its key was made, the day it expires and the key"
        );
        // A day left out: the key's kind is read as the day it expires.
        assert!(matches!(
            Administrator::read_line(&format!("nick 2026-12-12 {public}")),
            Err(Error::Day { written }) if written == "ssh-ed25519"
        ));
        assert!(matches!(
            Administrator::read_line(&format!("nick 2026-02-30 2027-12-12 {public}")),
            Err(Error::Day { written }) if written == "2026-02-30"
        ));
        assert!(matches!(
            Administrator::read_line("nick 2026-12-12 2027-12-12 ssh-rsa AAAA"),
            Err(Error::Key { .. })
        ));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-UPDATE-185. Technique: property (round trip).
        /// Oracle: relation -- any administrator, a name without a space
        /// and days of the calendar's years, written on a line reads back
        /// as themselves.
        #[test]
        fn any_administrator_written_on_a_line_reads_back_as_themselves(
            name in "[a-z][a-z0-9_.-]{0,31}",
            created in 0i64..2_900_000,
            days in 0i64..=366,
        ) {
            let key = PrivateKey::generate().expect("a key");
            let administrator = Administrator {
                name,
                key: key.public().expect("public"),
                created: super::Day::at(created * 86_400),
                expires: super::Day::at((created + days) * 86_400),
            };
            proptest::prop_assert_eq!(
                Administrator::read_line(&administrator.line()).ok(),
                Some(administrator)
            );
        }
    }

    #[test]
    fn an_admission_names_the_entry_and_then_the_appointment() {
        let key = PrivateKey::generate().expect("a key");
        let anna = entry("anna", &key, "2026-12-12", "2027-12-12");
        let appointed = Appointment {
            mail: "anna@example.org".to_owned(),
            external: true,
            rights: Grants::new(vec![Grant {
                right: Right::Lock,
                scope: Scope::Sites(["berlin".to_owned()].into()),
            }])
            .expect("grants"),
        };
        let said = String::from_utf8(anna.admission(&appointed)).expect("text");
        assert_eq!(
            said,
            format!(
                "{}mail: anna@example.org\nexternal: yes\nright: lock sites berlin\n",
                String::from_utf8(anna.statement()).expect("text")
            )
        );
        let staff = String::from_utf8(anna.admission(&owner("anna@example.org"))).expect("text");
        assert!(staff.ends_with("external: no\nright: full\n"), "{staff}");
        // The anchor's line is the appointment's lines on one.
        assert_eq!(
            appointed.line(),
            "mail: anna@example.org; external: yes; right: lock sites berlin"
        );
    }

    #[test]
    fn an_administrator_admitted_by_another_is_said_to_be_and_no_one_else() {
        let first = PrivateKey::generate().expect("a key");
        let second = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &first, "2026-01-01", "2027-01-01");
        let anna = entry("anna", &second, "2026-06-01", "2027-06-01");
        let appointed = owner("anna@example.org");
        let admission = anna.admitted_by(&first, &appointed).expect("signed");
        anna.is_admitted(&admission, &nick, &appointed)
            .expect("admitted");

        // Signed by anna herself, or over another entry.
        let own = anna.admitted_by(&second, &appointed).expect("signed");
        assert!(matches!(
            anna.is_admitted(&own, &nick, &appointed),
            Err(Error::Signer { .. })
        ));
        let mut changed = anna.clone();
        changed.expires = "2027-05-01".parse().expect("a day");
        assert!(matches!(
            changed.is_admitted(&admission, &nick, &appointed),
            Err(Error::Signature { .. })
        ));
        // Another appointment: a mail, a right, or staff said otherwise.
        let mut elsewhere = appointed.clone();
        elsewhere.mail = "eve@example.org".to_owned();
        let mut external = appointed.clone();
        external.external = true;
        let mut narrowed = appointed.clone();
        narrowed.rights = Grants::new(vec![Grant {
            right: Right::Diagnostics,
            scope: Scope::Project,
        }])
        .expect("grants");
        for other in [elsewhere, external, narrowed] {
            assert!(matches!(
                anna.is_admitted(&admission, &nick, &other),
                Err(Error::Signature { .. })
            ));
        }
        // Good for longer than a year, whoever signed it.
        let mut stretched = anna.clone();
        stretched.expires = "2030-01-01".parse().expect("a day");
        let admission = stretched.admitted_by(&first, &appointed).expect("signed");
        assert!(matches!(
            stretched.is_admitted(&admission, &nick, &appointed),
            Err(Error::Unbounded { .. })
        ));

        // By a key that did not sign on the day anna's was made.
        let late = entry("anna", &second, "2027-02-01", "2028-02-01");
        let admission = late.admitted_by(&first, &appointed).expect("signed");
        assert!(matches!(
            late.is_admitted(&admission, &nick, &appointed),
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

    #[test]
    fn a_key_renews_itself_until_a_month_after_it_expired_and_no_longer() {
        assert_eq!(GRACE, 30);
        let key = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &key, "2026-12-12", "2027-12-12");
        for (day, renews) in [
            ("2026-12-11", false),
            ("2026-12-12", true),
            ("2027-12-11", true),
            ("2027-12-12", true),
            ("2028-01-10", true),
            ("2028-01-11", false),
        ] {
            assert_eq!(
                nick.renews_on(day.parse().expect("a day")).is_ok(),
                renews,
                "{day}"
            );
        }
        let error = nick
            .renews_on("2028-01-11".parse().expect("a day"))
            .expect_err("lapsed");
        assert!(
            matches!(error, Error::Lapsed { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let said = error.to_string();
        assert!(
            said.contains("expired on 2027-12-12")
                && said.contains("until the day before 2028-01-11")
                && said.contains("recovery key"),
            "{said}"
        );
        assert!(matches!(
            nick.renews_on("2026-12-11".parse().expect("a day")),
            Err(Error::Expired { .. })
        ));
    }

    #[test]
    fn a_renewal_is_the_key_before_s_over_the_same_administrator_s_next_entry() {
        let before = PrivateKey::generate().expect("a key");
        let after = PrivateKey::generate().expect("a key");
        let previous = entry("nick", &before, "2026-12-12", "2027-12-12");
        let next = entry("nick", &after, "2027-12-01", "2028-12-01");
        let renewal = next.renewed_with(&before).expect("signed");
        next.is_renewal_of(&renewal, &previous).expect("a renewal");

        // Within the grace after the key before expired, and past it.
        let late = entry("nick", &after, "2028-01-10", "2029-01-10");
        late.is_renewal_of(&late.renewed_with(&before).expect("signed"), &previous)
            .expect("within the grace");
        let lapsed = entry("nick", &after, "2028-01-11", "2029-01-11");
        assert!(matches!(
            lapsed.is_renewal_of(&lapsed.renewed_with(&before).expect("signed"), &previous),
            Err(Error::Lapsed { .. })
        ));

        // Signed by the new key itself, by another's, over another entry, or
        // as an admission rather than a renewal.
        let own = next.renewed_with(&after).expect("signed");
        assert!(matches!(
            next.is_renewal_of(&own, &previous),
            Err(Error::Signer { .. })
        ));
        let mut shorter = next.clone();
        shorter.expires = "2028-06-01".parse().expect("a day");
        assert!(matches!(
            shorter.is_renewal_of(&renewal, &previous),
            Err(Error::Signature { .. })
        ));
        // Longer than a year, signed so or not: the next, or the one before.
        let mut longer = next.clone();
        longer.expires = "2030-12-01".parse().expect("a day");
        let error = longer
            .is_renewal_of(&longer.renewed_with(&before).expect("signed"), &previous)
            .expect_err("unbounded");
        assert!(
            matches!(error, Error::Unbounded { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("at most"),
            "{}",
            atomos_error::said(&error)
        );
        let mut long_before = previous.clone();
        long_before.expires = "2029-12-12".parse().expect("a day");
        assert!(matches!(
            next.is_renewal_of(&renewal, &long_before),
            Err(Error::Unbounded { .. })
        ));
        // Made before the key before was: not monotonic.
        let earlier = entry("nick", &after, "2026-12-01", "2027-12-01");
        assert!(matches!(
            earlier.is_renewal_of(&earlier.renewed_with(&before).expect("signed"), &previous),
            Err(Error::Expired { .. })
        ));
        let admission = next
            .admitted_by(&before, &owner("nick@example.org"))
            .expect("signed");
        assert!(matches!(
            next.is_renewal_of(&admission, &previous),
            Err(Error::Signature { .. })
        ));
        assert_eq!(super::RENEWAL, "atomos-administrator-renewal");
        assert_ne!(super::RENEWAL, ADMISSION);

        // Another administrator's key, or the same key again.
        let anna = entry("anna", &after, "2027-12-01", "2028-12-01");
        let said = anna
            .is_renewal_of(&anna.renewed_with(&before).expect("signed"), &previous)
            .expect_err("another's")
            .to_string();
        assert!(said.contains("renews no key of anna's"), "{said}");
        let same = entry("nick", &before, "2027-12-01", "2028-12-01");
        let said = same
            .is_renewal_of(&same.renewed_with(&before).expect("signed"), &previous)
            .expect_err("the same key")
            .to_string();
        assert!(said.contains("renews itself"), "{said}");
    }

    #[test]
    fn a_key_is_made_on_a_day_that_has_come_and_good_for_a_year_at_most() {
        let key = PrivateKey::generate().expect("a key");
        let nick = entry("nick", &key, "2026-12-12", "2027-12-12");
        nick.bounded().expect("a year");
        nick.made_by("2026-12-12".parse().expect("a day"))
            .expect("made today");
        let said = nick
            .made_by("2026-12-11".parse().expect("a day"))
            .expect_err("tomorrow")
            .to_string();
        assert!(
            said.contains("made on 2026-12-12, and today is 2026-12-11"),
            "{said}"
        );
        let leap = entry("nick", &key, "2024-02-29", "2025-02-28");
        leap.bounded().expect("a leap day's year");
        let day_more = entry("nick", &key, "2026-12-12", "2027-12-13");
        assert!(matches!(day_more.bounded(), Err(Error::Unbounded { .. })));
    }
}
