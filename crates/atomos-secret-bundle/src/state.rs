// SPDX-License-Identifier: Apache-2.0

//! The register's state a bundle carries (decision 0379 item 16): its
//! newest certified checkpoint, the acts that make the administrator list
//! and the acts of the restrictions in force -- each an act the register
//! logged, of the bundle's project -- and what Setup asks of it: how old it
//! is, and whether the key at the machine may sign its admission.
//!
//! **Only `enrol`, and nothing beyond it** (roadmap M8.14). Setup runs
//! on hardware nobody has proven yet, and whatever key is handed to it
//! signs whatever it is shown: so Setup takes a key that the list holds
//! admitted with the right `enrol` on the machine and with no other right
//! anywhere ([`enrolling`]). Whether the key's entry had run out, or its
//! count of devices was spent, when the act was made is the register's to
//! judge where it logs the act: Setup's clock is not trusted.

use std::collections::BTreeMap;
use std::fmt;

use atomos_register::act::{self, Kind, Signed};
use atomos_register::checkpoint::{self, Head};
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::Read;
use atomos_register::standing::{Administrator, Refusal, Register, Standing};
use atomos_vault::administrator::PublicKey;
use atomos_vault::administrator::rights::{Place, Right};

/// How old the register's state may be before Setup warns: a day
/// (decision 0379 item 16).
pub const STALE: u64 = 24 * 60 * 60;

/// The administrator list's acts, as a refusal names them.
pub(crate) const ADMINISTRATORS: &str = "the administrator list's acts";

/// The restrictions' acts, as a refusal names them.
pub(crate) const RESTRICTIONS: &str = "the restrictions' acts";

atomos_error::error! {
    /// Why a bundle's contents are not what a bundle carries.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// They end before a part, or within it.
        #[error("they end before {0}")]
        Ends(&'static str),
        /// A part longer than a bundle writes it.
        #[error("{what} is longer than a bundle writes it: at most {largest} bytes")]
        Long {
            /// The part.
            what: &'static str,
            /// The most it is.
            largest: usize,
        },
        /// A list of more than a bundle writes.
        #[error("{what} are more than a bundle names: at most {most}")]
        Many {
            /// The list.
            what: &'static str,
            /// The most it holds.
            most: usize,
        },
        /// A part that is no text.
        #[error("{0} is not text")]
        Text(&'static str),
        /// A disk's serial that is none, or named twice.
        #[error("{0:?} is no disk's serial a bundle names once: printable ASCII without a space")]
        Serial(String),
        /// Bytes after the last part.
        #[error("{bytes} bytes follow the disks named to be erased")]
        After {
            /// How many.
            bytes: usize,
        },
        /// The checkpoint, not a register's.
        #[error("the checkpoint does not read: {0}")]
        Checkpoint(String),
        /// An act that does not read.
        #[error("act {index} of {list} does not read: {why}")]
        Act {
            /// The list it is carried in.
            list: &'static str,
            /// Its place, from nought.
            index: usize,
            /// Why.
            why: String,
        },
        /// Something of another project.
        #[error("{what} is the project {found}'s, and the bundle is {expected}'s")]
        Project {
            /// What it is.
            what: String,
            /// Its project.
            found: String,
            /// The bundle's.
            expected: String,
        },
        /// An act that is no act of the list it is carried in.
        #[error("act {index}, a `{kind}` of a {subject}, is none of {list}")]
        Kind {
            /// Its place, from nought.
            index: usize,
            /// Its kind.
            kind: String,
            /// Its subject's kind.
            subject: Subject,
            /// The list.
            list: &'static str,
        },
    }
}

/// The register's state as a bundle carries it.
#[derive(Debug, Clone)]
pub struct State {
    /// The project whose register it is.
    project: String,
    /// Its newest certified checkpoint, as the register wrote it.
    checkpoint: String,
    /// The head that checkpoint names.
    head: Head,
    /// The acts that make the administrator list, in the log's order.
    administrators: Vec<Signed>,
    /// The acts of the restrictions in force.
    restrictions: Vec<Signed>,
}

/// Whether `signed` is an act of the administrator list: a key's grant,
/// renewal, scope, removal, suspension or release, or the recovery key's
/// naming.
fn listing(signed: &Signed) -> bool {
    signed.act().subject == Subject::Administrator
        && matches!(
            signed.act().kind,
            Kind::Grant
                | Kind::Renewal
                | Kind::Scope
                | Kind::Removal
                | Kind::Suspend
                | Kind::Release
                | Kind::Recovery
        )
}

/// Whether `signed` is an act of a restriction: a lock, a wipe, a revoke or
/// a suspension of anything but an administrator's key, which the list
/// carries.
fn restriction(signed: &Signed) -> bool {
    signed.act().subject != Subject::Administrator
        && matches!(
            signed.act().kind,
            Kind::Lock | Kind::Wipe | Kind::Revoke | Kind::Suspend
        )
}

/// A list of acts a state carries: its acts, whether an act belongs in it,
/// its name and what it holds, as a refusal says them.
type List<'a> = (
    &'a [Signed],
    fn(&Signed) -> bool,
    &'static str,
    &'static str,
);

impl State {
    /// The state of `project`'s register: its checkpoint `checkpoint`, the
    /// administrator list's acts `administrators` in the log's order, and
    /// the acts of its restrictions in force, `restrictions` -- as the
    /// bundle's reader takes them, which holds them to their bounds alone.
    /// The crate's own: a state is written of a register's log by
    /// [`State::of`] alone, so that no act its log does not hold is ever
    /// in a bundle (decision 0379 item 16).
    ///
    /// # Errors
    ///
    /// [`Unread`]: a checkpoint that is no register's, or another
    /// project's; an act of another project; an act that is none of the
    /// list it is given in; an act its reader does not take, as one longer
    /// written than an act is.
    pub(crate) fn new(
        project: &str,
        checkpoint: String,
        administrators: Vec<Signed>,
        restrictions: Vec<Signed>,
    ) -> Result<Self, Unread> {
        let read = checkpoint::read(&checkpoint)
            .map_err(|why| Unread::Checkpoint(atomos_error::said(&why)))?;
        if read.project != project {
            return Err(Unread::Project {
                what: "the checkpoint".to_owned(),
                found: read.project,
                expected: project.to_owned(),
            });
        }
        let lists: [List<'_>; 2] = [
            (
                &administrators,
                listing,
                ADMINISTRATORS,
                "the administrator list's acts: a grant, a renewal, a scope, a removal, a \
                 suspension or a release of an administrator's key, or the recovery key's naming",
            ),
            (
                &restrictions,
                restriction,
                RESTRICTIONS,
                "the restrictions' acts: a lock, a wipe, a revoke, or a suspension of what is no \
                 administrator's key",
            ),
        ];
        for (acts, belongs, named, list) in lists {
            for (index, signed) in acts.iter().enumerate() {
                if signed.act().project != project {
                    return Err(Unread::Project {
                        what: format!("act {index} of {named}"),
                        found: signed.act().project.clone(),
                        expected: project.to_owned(),
                    });
                }
                if !belongs(signed) {
                    return Err(Unread::Kind {
                        index,
                        kind: signed.act().kind.to_string(),
                        subject: signed.act().subject,
                        list,
                    });
                }
                // Read back as its reader will read it, so that no state is
                // written that does not read.
                act::read(signed.text().as_bytes()).map_err(|why| Unread::Act {
                    list: named,
                    index,
                    why: atomos_error::said(&why),
                })?;
            }
        }
        Ok(Self {
            project: project.to_owned(),
            head: Head::of(&read.checkpoint),
            checkpoint,
            administrators,
            restrictions,
        })
    }

    /// The state of the register `read` as it was read at its head: its
    /// checkpoint as its writer signed it, every act of the administrator
    /// list in the log's order, and the acts of the restrictions still in
    /// force -- each lock, wipe, revoke and suspension of a subject since
    /// the last unlock, lift or release made it admitted again -- in the
    /// log's order. Never the admissions:
    /// the device inventory stays in the register (decision 0379 item 16).
    ///
    /// # Errors
    ///
    /// [`Unread`], as the bundle's reader refuses it, for a register whose
    /// head is no register's checkpoint.
    pub fn of(read: &Read) -> Result<Self, Unread> {
        let mut administrators = Vec::new();
        // Each subject's restricting acts not ended since, by their place
        // in the log.
        let mut restricting: BTreeMap<Id, Vec<(usize, &Signed)>> = BTreeMap::new();
        for (index, entry) in read.entries.iter().enumerate() {
            let signed = &entry.act;
            if listing(signed) {
                administrators.push(signed.clone());
                continue;
            }
            // An unlock, a lift and a release each make the subject
            // admitted again, whatever restricted it before -- a revoke of a
            // locked machine lifted is neither locked nor revoked -- as the
            // register's own rule stands it.
            let acts = restricting.entry(signed.act().about).or_default();
            if matches!(signed.act().kind, Kind::Unlock | Kind::Lift | Kind::Release) {
                acts.clear();
            } else if restriction(signed) {
                acts.push((index, signed));
            }
        }
        let mut restrictions: Vec<(usize, &Signed)> = restricting.into_values().flatten().collect();
        restrictions.sort_by_key(|(index, _)| *index);
        Self::new(
            read.register.project(),
            read.note.clone(),
            administrators,
            restrictions
                .into_iter()
                .map(|(_, signed)| signed.clone())
                .collect(),
        )
    }

    /// The project whose register it is.
    #[must_use]
    pub fn project(&self) -> &str {
        &self.project
    }

    /// The checkpoint, as the register wrote it.
    #[must_use]
    pub fn checkpoint(&self) -> &str {
        &self.checkpoint
    }

    /// The head its checkpoint names: what Setup's admission names it by.
    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }

    /// The acts that make the administrator list, in the log's order.
    #[must_use]
    pub fn administrators(&self) -> &[Signed] {
        &self.administrators
    }

    /// The acts of the restrictions in force.
    #[must_use]
    pub fn restrictions(&self) -> &[Signed] {
        &self.restrictions
    }

    /// The administrator list its acts make, replayed by the register's own
    /// rule from the register of its project before its first act.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of the first act the rule refuses: a list no
    /// register logged.
    pub fn listed(&self) -> Result<Register, Refusal> {
        let mut register = Register::new(&self.project);
        for signed in &self.administrators {
            register.apply(signed)?;
        }
        Ok(register)
    }
}

/// How old a register's state is, as Setup's clock says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Age {
    /// A day old or less.
    Fresh,
    /// Older than a day: Setup warns.
    Stale {
        /// How many seconds older than written.
        seconds: u64,
    },
    /// Written later than Setup's clock says: a clock not to be trusted --
    /// a firmware clock whose battery ran out reads its build's date -- by
    /// which no age is judged. Setup says so, and takes it as no fresh
    /// state.
    Unjudged {
        /// How many seconds Setup's clock reads before the writing.
        seconds: u64,
    },
}

impl Age {
    /// The age at `now` of a state written at `written`, both seconds since
    /// the epoch.
    #[must_use]
    pub fn of(written: u64, now: u64) -> Self {
        match now.checked_sub(written) {
            Some(seconds) if seconds > STALE => Self::Stale { seconds },
            Some(_) => Self::Fresh,
            None => Self::Unjudged {
                seconds: written - now,
            },
        }
    }
}

impl fmt::Display for Age {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh => formatter.write_str("a day old or less"),
            Self::Stale { seconds } => write!(
                formatter,
                "the register's state the bundle carries was written {} hours ago, more than a \
                 day: an act logged since -- a lock, a revoke, a key removed -- is not in it; \
                 write the medium again where that matters",
                seconds / 3600
            ),
            Self::Unjudged { seconds } => write!(
                formatter,
                "this machine's clock reads {seconds} seconds before the bundle was written, so \
                 the age of the register's state it carries is not judged: an act logged since \
                 may not be in it, and no disk the bundle names is erased without its word \
                 typed out; set the clock in the firmware's setup"
            ),
        }
    }
}

atomos_error::error! {
    /// Why Setup takes no admission signed by a key.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Enrolling {
        /// A key the list does not hold.
        #[error(
            "{fingerprint} is no key on the project's administrator list as the bundle carries it: \
             an administrator's enrolment key signs an admission"
        )]
        Unlisted {
            /// The key's fingerprint.
            fingerprint: String,
        },
        /// A key the list holds, and not admitted.
        #[error("{fingerprint} is {standing} on the project's administrator list, and signs nothing")]
        Standing {
            /// The key's fingerprint.
            fingerprint: String,
            /// Where it stands.
            standing: Standing,
        },
        /// A key that holds a right beside `enrol`.
        #[error(
            "{fingerprint} holds {rights}, and Setup takes a key that holds `enrol` alone: it runs \
             on a machine nobody has proven yet, which may show a key anything to sign -- sign \
             with your enrolment key, listed with `enrol` and no other right"
        )]
        Beyond {
            /// The key's fingerprint.
            fingerprint: String,
            /// What it holds beyond `enrol`.
            rights: String,
        },
        /// A key whose `enrol` does not reach the machine.
        #[error("{fingerprint} holds `enrol` on other machines than {machine}, which it may not admit")]
        Elsewhere {
            /// The key's fingerprint.
            fingerprint: String,
            /// The machine.
            machine: String,
        },
    }
}

/// Whether `register`'s list lets `key` sign the admission of the machine
/// at `place`: admitted, holding `enrol` there, and no other right
/// anywhere, a right this version does not know among them (roadmap
/// M8.14).
///
/// # Errors
///
/// [`Enrolling`]: a key the list does not hold, one suspended or removed,
/// one with a right beside `enrol` (one this version does not know too),
/// and one whose `enrol` does not reach
/// the machine.
pub fn enrolling(register: &Register, key: &PublicKey, place: Place<'_>) -> Result<(), Enrolling> {
    let fingerprint = key.fingerprint();
    let Some(listed) = register.administrator(key) else {
        return Err(Enrolling::Unlisted { fingerprint });
    };
    if listed.standing != Standing::Admitted {
        return Err(Enrolling::Standing {
            fingerprint,
            standing: listed.standing,
        });
    }
    // A right this version does not know is beyond `enrol` too: held
    // nowhere here, it is held by a version that knows it, which may be
    // the one shown the key to sign (decision 0379 item 3).
    let rights = &listed.rights;
    let beyond: Vec<&str> = rights
        .known()
        .iter()
        .map(|grant| grant.right.word())
        .chain(rights.unknown().map(act::Unknown::right))
        .filter(|right| *right != Right::Enrol.word())
        .collect();
    if !beyond.is_empty() {
        return Err(Enrolling::Beyond {
            fingerprint,
            rights: beyond
                .iter()
                .map(|right| format!("`{right}`"))
                .collect::<Vec<_>>()
                .join(", "),
        });
    }
    if !rights.known().on(place).holds(Right::Enrol) {
        return Err(Enrolling::Elsewhere {
            fingerprint,
            machine: place.machine.to_owned(),
        });
    }
    Ok(())
}

/// The administrators the bundle of the machine at `place` is written for:
/// every key `register`'s list holds that may sign its admission
/// ([`enrolling`]) -- a key removed, suspended, holding a right beside
/// `enrol` or none where the machine is never among them, so that no
/// credential that could do more than admit is ever handed to Setup.
#[must_use]
pub fn recipients<'a>(register: &'a Register, place: Place<'_>) -> Vec<&'a Administrator> {
    register
        .administrators()
        .map(|(_, administrator)| administrator)
        .filter(|administrator| enrolling(register, &administrator.key, place).is_ok())
        .collect()
}
