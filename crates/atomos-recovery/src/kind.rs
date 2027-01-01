// SPDX-License-Identifier: Apache-2.0

//! The kinds of recovery code, as types: each fixes, in constants no
//! configuration reaches, what it is called, where it may be shown, how it
//! may be printed, what confirms it, who may replace it and where its
//! events are recorded.
//!
//! The kinds are three, and every recovery code atomos makes is one of
//! them (strand R of personalsecrets, 2026-12-24):
//!
//! - [`ProjectRecoveryKey`], the project's one recovery key (Q-384,
//!   decision 0060): one person's, on paper, never split; replaced by an
//!   administrator, the old key not needed.
//! - [`PersonalRecoveryCode`], a person's recovery code for their
//!   passwords and keys (roadmap M22.272): shown in the protected dialog
//!   alone, never printed through a network, replaced only with the old
//!   code -- no administrator holds it or replaces it.
//! - [`ReleaseRoot`], the root that certifies atomos's release keys (Q-414,
//!   M2.12): printed for the owner, replaced by its predecessor.
//!
//! The trait is sealed: no crate adds a kind, and so no kind is read from
//! a file.

use crate::code::Verified;

mod sealed {
    /// What only this crate's kinds are.
    pub trait Sealed {}
}

/// A kind of recovery code, and everything that is fixed about it.
pub trait Kind: sealed::Sealed + Sized + 'static {
    /// The kind, as a value: what a reader names when a code of it is
    /// typed where another is asked for.
    const NAME: KindName;

    /// Where a code of the kind may be shown; nowhere else.
    const SHOWN: &'static [Surface];

    /// How a code of the kind may reach paper.
    const PRINTED: &'static [Print];

    /// What a person types back before a new code of the kind counts.
    const CONFIRMED: Confirmation;

    /// Where the kind's events are recorded, and nowhere else.
    const RECORDED: Record;

    /// Who may replace a code of the kind: the one authority
    /// [`crate::Ceremony::replace`] takes for it.
    type Authority: Authority;

    /// Whether a code of the kind may be shown on `surface`: what every
    /// renderer asks before it shows one ([`crate::Ceremony::presentation`]).
    ///
    /// # Errors
    ///
    /// [`Unshown`] for a surface the kind is never shown on.
    fn shows(surface: Surface) -> Result<(), Unshown> {
        if Self::SHOWN.contains(&surface) {
            return Ok(());
        }
        Err(Unshown {
            kind: Self::NAME,
            surface,
        })
    }

    /// Whether a code of the kind may reach paper by `print`: what a
    /// command asks before it offers a way to print.
    ///
    /// # Errors
    ///
    /// [`Unprinted`] for a way the kind never reaches paper by.
    fn prints(print: Print) -> Result<(), Unprinted> {
        if Self::PRINTED.contains(&print) {
            return Ok(());
        }
        Err(Unprinted {
            kind: Self::NAME,
            print,
        })
    }
}

atomos_error::error! {
    /// A code shown where its kind is never shown.
    #[error("{kind} is never shown on {surface}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unshown {
        /// The kind.
        pub kind: KindName,
        /// Where it was to be shown.
        pub surface: Surface,
    }
}

atomos_error::error! {
    /// A code printed in a way its kind never is.
    #[error("{kind} never reaches paper by {print}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unprinted {
        /// The kind.
        pub kind: KindName,
        /// How it was to be printed.
        pub print: Print,
    }
}

/// The kind of a recovery code, as a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KindName {
    /// [`ProjectRecoveryKey`].
    ProjectRecoveryKey,
    /// [`PersonalRecoveryCode`].
    PersonalRecoveryCode,
    /// [`ReleaseRoot`].
    ReleaseRoot,
}

impl KindName {
    /// Every kind, in the order a reader tries them.
    pub const ALL: [Self; 3] = [
        Self::ProjectRecoveryKey,
        Self::PersonalRecoveryCode,
        Self::ReleaseRoot,
    ];

    /// The kind's spelling in the header the check binds and the label the
    /// derivation names.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ProjectRecoveryKey => "project-recovery-key",
            Self::PersonalRecoveryCode => "personal-recovery-code",
            Self::ReleaseRoot => "release-root",
        }
    }

    /// The four bits the code's own words carry for the kind, beside its
    /// version: never naught, which no code is.
    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::ProjectRecoveryKey => 1,
            Self::PersonalRecoveryCode => 2,
            Self::ReleaseRoot => 3,
        }
    }

    /// What a code of the kind opens, and so what it does not.
    #[must_use]
    pub fn opens(self) -> &'static str {
        match self {
            Self::ProjectRecoveryKey => {
                "it opens a project's vault and admits an administrator, and nothing of a person's"
            }
            Self::PersonalRecoveryCode => {
                "it opens one person's passwords and keys, and nothing of a project's"
            }
            Self::ReleaseRoot => "it certifies atomos's release keys, and opens nothing",
        }
    }

    /// The title of the paper a code of the kind is written on, for `name`
    /// -- the project's name, the person's, the release's -- in capitals
    /// for its kind, so that two papers are never taken for each other.
    #[must_use]
    pub fn title(self, name: &str) -> String {
        match self {
            Self::ProjectRecoveryKey => {
                format!("PROJECT RECOVERY KEY: opens {name}'s machines and backups")
            }
            Self::PersonalRecoveryCode => {
                format!("YOUR PASSWORDS AND KEYS: recovery code of {name}")
            }
            Self::ReleaseRoot => format!("RELEASE ROOT: certifies the release keys of {name}"),
        }
    }

    /// What the paper says of who asks for its words: nobody does, and
    /// where whoever holds it goes, themselves, to use it.
    #[must_use]
    pub fn notice(self) -> &'static str {
        match self {
            Self::ProjectRecoveryKey => {
                "Nobody and no window will ask you for these words; to recover, an administrator \
                 types them into `atomos admin add --recovery` on their own computer."
            }
            Self::PersonalRecoveryCode => {
                "Nobody and no window will ask you for these words; to recover, you open \
                 Settings yourself."
            }
            Self::ReleaseRoot => {
                "Nobody and no window will ask you for these words; they are typed only where \
                 atomos's release keys are made anew."
            }
        }
    }
}

impl std::fmt::Display for KindName {
    /// What a code of the kind is, as a sentence names it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ProjectRecoveryKey => "a project's recovery key",
            Self::PersonalRecoveryCode => "a person's recovery code for their passwords and keys",
            Self::ReleaseRoot => "the root of atomos's release keys",
        })
    }
}

/// Where a code is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// An administrator's terminal, never a pipe (15-clisecrets, CLI-044).
    Terminal,
    /// A file an administrator names, new, for its owner alone.
    File,
    /// The protected dialog of the person's session (`atomos-prompt`).
    Dialog,
}

impl std::fmt::Display for Surface {
    /// The surface, as a sentence names it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Terminal => "a terminal",
            Self::File => "a file",
            Self::Dialog => "the protected dialog",
        })
    }
}

/// How a code reaches paper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Print {
    /// A blank sheet -- the kind's title and layout, numbered boxes, no
    /// secret -- printed through any printer, the words then written in by
    /// hand: what every kind may, and what the engine offers until the
    /// secret job exists.
    BlankSheet,
    /// The words printed through the secret job (secretprint), held in
    /// memory and never spooled, to a printer attached to this machine by
    /// USB.
    AttachedPrinter,
    /// The words printed through the secret job to a network printer whose
    /// key is confirmed: the project's recovery key alone (review A14).
    SecretJob,
}

impl std::fmt::Display for Print {
    /// The way, as a sentence names it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::BlankSheet => "a blank sheet written by hand",
            Self::AttachedPrinter => "a printer attached to this machine",
            Self::SecretJob => "the secret job to a network printer",
        })
    }
}

/// What a person types back from the paper before a new code counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// Every word: a code made rarely, by an administrator or the owner.
    Whole,
    /// So many words, at places drawn at random.
    Words(usize),
}

/// Where a kind's events are recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// The project's file and ledger, and the brake's (`+recovery`).
    ProjectLedger,
    /// The person's own chain, which no administrator reads (C1).
    PersonalChain,
    /// The release record.
    ReleaseRecord,
}

/// The project's one recovery key (Q-384).
#[derive(Debug)]
pub enum ProjectRecoveryKey {}

/// A person's recovery code for their passwords and keys (roadmap M22.272).
#[derive(Debug)]
pub enum PersonalRecoveryCode {}

/// The root of atomos's release keys (Q-414, M2.12).
#[derive(Debug)]
pub enum ReleaseRoot {}

impl sealed::Sealed for ProjectRecoveryKey {}
impl sealed::Sealed for PersonalRecoveryCode {}
impl sealed::Sealed for ReleaseRoot {}

impl Kind for ProjectRecoveryKey {
    const NAME: KindName = KindName::ProjectRecoveryKey;
    const SHOWN: &'static [Surface] = &[Surface::Terminal, Surface::File];
    const PRINTED: &'static [Print] =
        &[Print::BlankSheet, Print::AttachedPrinter, Print::SecretJob];
    const CONFIRMED: Confirmation = Confirmation::Whole;
    const RECORDED: Record = Record::ProjectLedger;
    type Authority = Administrator;
}

impl Kind for PersonalRecoveryCode {
    const NAME: KindName = KindName::PersonalRecoveryCode;
    const SHOWN: &'static [Surface] = &[Surface::Dialog];
    const PRINTED: &'static [Print] = &[Print::BlankSheet, Print::AttachedPrinter];
    const CONFIRMED: Confirmation = Confirmation::Words(2);
    const RECORDED: Record = Record::PersonalChain;
    type Authority = PreviousCode<Self>;
}

impl Kind for ReleaseRoot {
    const NAME: KindName = KindName::ReleaseRoot;
    const SHOWN: &'static [Surface] = &[Surface::Terminal, Surface::File];
    const PRINTED: &'static [Print] = &[Print::BlankSheet, Print::AttachedPrinter];
    const CONFIRMED: Confirmation = Confirmation::Whole;
    const RECORDED: Record = Record::ReleaseRecord;
    type Authority = PreviousCode<Self>;
}

/// Who replaces a code: what the event of a replacement names.
pub trait Authority {
    /// Who it is, in words.
    fn said(&self) -> String;
}

/// An administrator, whose signature over the replacement the project's
/// file holds: the authority over the project's recovery key, the old key
/// not needed (decision 0060). That the signature is theirs and holds is
/// the vault's to judge, before this is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administrator {
    fingerprint: String,
}

impl Administrator {
    /// The administrator whose key's fingerprint is `fingerprint`, whose
    /// signature the caller has verified.
    #[must_use]
    pub fn signed(fingerprint: &str) -> Self {
        Self {
            fingerprint: fingerprint.to_owned(),
        }
    }
}

impl Authority for Administrator {
    fn said(&self) -> String {
        format!("the administrator whose key is {}", self.fingerprint)
    }
}

/// The code that is replaced, read and verified against what it is the
/// code of: the authority over a person's code and the release root, which
/// nobody else holds.
#[derive(Debug)]
pub struct PreviousCode<K: Kind> {
    verified: Verified<K>,
}

impl<K: Kind> PreviousCode<K> {
    /// The code `verified`, as the authority that replaces it.
    #[must_use]
    pub fn of(verified: Verified<K>) -> Self {
        Self { verified }
    }

    /// The code verified.
    #[must_use]
    pub fn verified(&self) -> &Verified<K> {
        &self.verified
    }
}

impl<K: Kind> Authority for PreviousCode<K> {
    fn said(&self) -> String {
        format!("the {} it replaces", K::NAME.word().replace('-', " "))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Administrator, Authority, Confirmation, Kind, KindName, PersonalRecoveryCode, Print,
        ProjectRecoveryKey, Record, ReleaseRoot, Surface, Unprinted, Unshown,
    };

    #[test]
    fn a_kind_is_shown_and_printed_only_as_it_fixes() {
        // Decision table: every kind against every surface and every way to
        // paper, held to its constants, the refusal naming both.
        assert_eq!(ProjectRecoveryKey::shows(Surface::Terminal), Ok(()));
        assert_eq!(ProjectRecoveryKey::shows(Surface::File), Ok(()));
        let refused = PersonalRecoveryCode::shows(Surface::Terminal);
        assert_eq!(
            refused,
            Err(Unshown {
                kind: KindName::PersonalRecoveryCode,
                surface: Surface::Terminal
            })
        );
        assert_eq!(
            refused.map_err(|why| why.to_string()),
            Err(
                "a person's recovery code for their passwords and keys is never shown on a \
                 terminal"
                    .to_owned()
            )
        );
        assert!(PersonalRecoveryCode::shows(Surface::File).is_err());
        assert_eq!(PersonalRecoveryCode::shows(Surface::Dialog), Ok(()));
        assert!(ReleaseRoot::shows(Surface::Dialog).is_err());
        assert_eq!(
            ProjectRecoveryKey::shows(Surface::Dialog).map_err(|why| why.to_string()),
            Err("a project's recovery key is never shown on the protected dialog".to_owned())
        );
        assert_eq!(ProjectRecoveryKey::shows(Surface::File).err(), None);
        assert_eq!(Surface::File.to_string(), "a file");
        for print in [Print::BlankSheet, Print::AttachedPrinter, Print::SecretJob] {
            assert_eq!(ProjectRecoveryKey::prints(print), Ok(()));
        }
        assert_eq!(PersonalRecoveryCode::prints(Print::BlankSheet), Ok(()));
        let refused = ReleaseRoot::prints(Print::SecretJob);
        assert_eq!(
            refused,
            Err(Unprinted {
                kind: KindName::ReleaseRoot,
                print: Print::SecretJob
            })
        );
        assert_eq!(
            PersonalRecoveryCode::prints(Print::SecretJob).map_err(|why| why.to_string()),
            Err(
                "a person's recovery code for their passwords and keys never reaches paper by \
                 the secret job to a network printer"
                    .to_owned()
            )
        );
        assert_eq!(
            Print::BlankSheet.to_string(),
            "a blank sheet written by hand"
        );
        assert_eq!(
            Print::AttachedPrinter.to_string(),
            "a printer attached to this machine"
        );
    }

    #[test]
    fn each_kind_fixes_where_it_is_shown_printed_confirmed_and_recorded() {
        assert_eq!(
            ProjectRecoveryKey::SHOWN,
            [Surface::Terminal, Surface::File]
        );
        assert_eq!(PersonalRecoveryCode::SHOWN, [Surface::Dialog]);
        // A person's code never reaches a network printer (A14); only the
        // project's key goes to a confirmed one.
        assert!(!PersonalRecoveryCode::PRINTED.contains(&Print::SecretJob));
        assert!(ProjectRecoveryKey::PRINTED.contains(&Print::SecretJob));
        assert!(ReleaseRoot::PRINTED.contains(&Print::BlankSheet));
        assert_eq!(ProjectRecoveryKey::CONFIRMED, Confirmation::Whole);
        assert_eq!(PersonalRecoveryCode::CONFIRMED, Confirmation::Words(2));
        assert_eq!(ReleaseRoot::CONFIRMED, Confirmation::Whole);
        assert_eq!(ProjectRecoveryKey::RECORDED, Record::ProjectLedger);
        assert_eq!(PersonalRecoveryCode::RECORDED, Record::PersonalChain);
        assert_eq!(ReleaseRoot::RECORDED, Record::ReleaseRecord);
    }

    #[test]
    fn each_kind_names_itself_apart_from_the_others() {
        let identifiers: Vec<&str> = KindName::ALL.iter().map(|kind| kind.word()).collect();
        assert_eq!(
            identifiers,
            [
                "project-recovery-key",
                "personal-recovery-code",
                "release-root"
            ]
        );
        let tags: Vec<u8> = KindName::ALL.iter().map(|kind| kind.tag()).collect();
        assert_eq!(tags, [1, 2, 3]);
        assert_eq!(
            KindName::ProjectRecoveryKey.title("office"),
            "PROJECT RECOVERY KEY: opens office's machines and backups"
        );
        assert_eq!(
            KindName::PersonalRecoveryCode.title("anna"),
            "YOUR PASSWORDS AND KEYS: recovery code of anna"
        );
        assert_eq!(
            KindName::ReleaseRoot.title("atomos"),
            "RELEASE ROOT: certifies the release keys of atomos"
        );
        assert_eq!(
            KindName::PersonalRecoveryCode.to_string(),
            "a person's recovery code for their passwords and keys"
        );
        for kind in KindName::ALL {
            assert!(
                kind.notice()
                    .starts_with("Nobody and no window will ask you")
            );
            assert!(kind.opens().starts_with("it "));
            assert_ne!(kind.to_string(), "");
        }
        assert!(
            KindName::PersonalRecoveryCode
                .notice()
                .ends_with("you open Settings yourself.")
        );
    }

    #[test]
    fn an_administrator_is_said_by_the_key_that_signed() {
        assert_eq!(
            Administrator::signed("SHA256:abc").said(),
            "the administrator whose key is SHA256:abc"
        );
    }
}
