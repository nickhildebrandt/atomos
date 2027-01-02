// SPDX-License-Identifier: GPL-3.0-or-later

//! Who calls a privileged method, as the bus says and the kernel proves
//! (rulebook R22.35, decisions 0216 and 0219).
//!
//! A message's sender is a name the bus gave a connection, and a name says
//! nothing of the program behind it: gnome-shell allows its screenshot to
//! the holders of well-known names (`DBusSenderChecker`), and any program
//! of the person may take such a name while its owner does not run. Here
//! the bus is asked who the sender is (`GetConnectionCredentials`,
//! [`Credentials`]), and it
//! answers with the user it ran as and a pidfd of its process
//! (`ProcessFD`, which `dbus-daemon` 1.16 and atomos's broker give): the
//! process that connected, whatever since took its number. That process is
//! judged by `atomos-peer` -- in one of the units allowed of the person's
//! own service manager, the person logged in, and still there once judged,
//! the user the bus names the compositor's own person's
//! ([`atomos_peer::PersonService`], the person's-user bound) -- and only
//! then is the method run.
//!
//! The judgment holds what decision 0216 says it holds: within one user,
//! the unit's group is a hurdle, not a boundary -- an unconfined process
//! of the person may move itself into the group of a unit allowed while
//! that unit runs: measured, from any unit of hers (her login is refused,
//! and reaches a unit by `systemd-run --user`; decision 0216, amended
//! 2026-12-30). The boundary between an app and the compositor is the
//! app's confinement, whose bus filter lets it call no method here.
//!
//! A bus that names no pidfd refuses the call: identity is never guessed
//! from a process number, which another process may hold by then.
//!
//! **The unit installed, not made.** A unit's name says nothing of who made
//! it: any process of the person may start a transient unit of the portal's
//! name (`systemd-run --user --unit=atomos-portal.service`) while the
//! portal does not run, or shadow its file with one in the home. So the
//! unit judged is asked of the person's own service manager, on the
//! session's bus (R22.35): not transient, its fragment under `/usr`, and
//! every drop-in under `/usr` -- the image's, which nothing of the person
//! writes. The questions and their answers are the one client's of systemd
//! (`atomos-systemd-client`).
//!
//! **The manager anchored, never named** (attack-r19-1, 2026-12-30). Any
//! program of the person's may take systemd's name on her bus and say the
//! portal's unit is installed; the session's `dbus-daemon` lets it. So
//! the manager is the connection the system's manager names: the holder
//! of systemd's name whose process, as the bus hands its pidfd, is the main
//! process PID 1 runs as the person's `user@<uid>.service`, compared by
//! pidfs's identity of a process and anchored anew at every judgement
//! ([`atomos_systemd_client::anchor`]). A holder that is no such process is
//! refused as an impostor, and every other way the anchoring ends refused
//! with a word of its own ([`Error::Unanchored`]). The unit is then asked of
//! the anchored manager by its unique name, and only that connection's
//! answer, or the bus's own error, is read. Once it answers, the sender's
//! process is judged again by the same pidfd: still there, and still in the
//! unit asked about -- not one that left a transient unit of the name while
//! the image's was started in its place.

use std::path::{Component, Path};

use atomos_dbus::connection::{self, Credentials};
use atomos_dbus::message::Message;
use atomos_peer::{Roots, UserUnit};
use atomos_systemd_client::anchor::{self, Anchoring, Next, UserInstance};
use atomos_systemd_client::manager::Instance;
use atomos_systemd_client::unit::{self, Unit, UnitPath};
use atomos_systemd_client::{Answer, Error as Refusal};

/// The portal's unit, of the person's own service manager, in the
/// session's infrastructure (rulebook R22.46): atomos's own portal front
/// end (roadmap M22.42), which alone asks the compositor for pictures of
/// the screen, each on a person's consent it asked for.
pub const PORTAL: UserUnit<'static> = UserUnit {
    slice: "session.slice",
    name: "atomos-portal.service",
};

/// The units that may call the compositor's privileged methods.
pub const ALLOWED: &[UserUnit<'static>] = &[PORTAL];

/// The image's own tree, which no process of the person writes: an
/// allowed unit's fragment and drop-ins are read from it alone.
pub const INSTALLED: &str = "/usr";

atomos_error::error! {
    /// Why a caller was not judged one that may call.
    #[derive(Debug)]
    pub enum Error {
        /// The bus refused to say who the sender is: as for a sender gone.
        #[error("the bus did not say who {sender} is: {name}: {text}")]
        Untold {
            /// The sender.
            sender: String,
            /// The error the bus answered.
            name: String,
            /// What it said.
            text: String,
        },
        /// The bus's answer is not of `GetConnectionCredentials`' shape.
        #[error("the bus's answer of who {sender} is is not of its method's shape")]
        Unexpected {
            /// The sender.
            sender: String,
        },
        /// The bus named the sender's user, but no pidfd of its process.
        #[error("the bus named no pidfd of {sender}'s process")]
        NoProcessFd {
            /// The sender.
            sender: String,
        },
        /// The sender's process is not one that may call: in no unit allowed,
        /// or of another user than the session's person.
        #[error("{sender} may not call")]
        Refused {
            /// The sender.
            sender: String,
            /// Why.
            #[source]
            source: atomos_peer::Refusal,
        },
        /// The person's manager was not anchored: nobody holds systemd's name
        /// on the session's bus, its holder is not the process the system's
        /// manager runs as hers, or a bus or a manager did not say.
        #[error("the person's manager of {sender}'s unit {unit} was not anchored")]
        Unanchored {
            /// The sender.
            sender: String,
            /// The unit it was judged in.
            unit: String,
            /// Why, held apart: the refusal is the largest of the errors.
            #[source]
            source: Box<anchor::Refusal>,
        },
        /// The manager, or the bus for it, refused to say what the unit is.
        #[error("the person's manager did not say what {sender}'s unit {unit} is")]
        Unsaid {
            /// The sender.
            sender: String,
            /// The unit.
            unit: String,
            /// The error answered.
            #[source]
            source: Refusal,
        },
        /// An answer of the bus or the manager not of its method's shape.
        #[error("the answer of what {sender}'s unit {unit} is is not of its method's shape")]
        Shapeless {
            /// The sender.
            sender: String,
            /// The unit.
            unit: String,
        },
        /// The unit was made at run time, not installed.
        #[error("{sender}'s unit {unit} is transient: made at run time, not installed")]
        Transient {
            /// The sender.
            sender: String,
            /// The unit.
            unit: String,
        },
        /// The sender's process left the unit it was judged in while the unit
        /// was asked about, for another allowed.
        #[error("{sender} left its unit {unit} while it was asked about")]
        Moved {
            /// The sender.
            sender: String,
            /// The unit it was judged in.
            unit: String,
        },
        /// The unit, or a part of it, is read from a file outside the image's
        /// own tree.
        #[error("{sender}'s unit {unit} is read from {path:?}, not from under {INSTALLED}")]
        Uninstalled {
            /// The sender.
            sender: String,
            /// The unit.
            unit: String,
            /// Its fragment or a drop-in.
            path: String,
        },
    }
}

impl Error {
    /// Why, as a word: what the compositor's entry of the refusal names in
    /// its field `REFUSAL` (`atomos_journal::message::compositor`); an
    /// anchoring refused, its own word ([`anchor::Refusal::word`]):
    /// `impostor` for a program that took systemd's name.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Untold { .. } => "untold",
            Self::Unexpected { .. } => "unexpected",
            Self::NoProcessFd { .. } => "no-process-fd",
            Self::Refused {
                source: atomos_peer::Refusal::Unserved { .. },
                ..
            } => "other-user",
            Self::Refused { .. } => "outside-the-units",
            Self::Unanchored { source, .. } => source.word(),
            Self::Unsaid { .. } => "unsaid",
            Self::Shapeless { .. } => "shapeless",
            Self::Transient { .. } => "transient",
            Self::Moved { .. } => "moved",
            Self::Uninstalled { .. } => "uninstalled",
        }
    }
}

/// A sender judged by its pidfd: the unit allowed it is in, by its index,
/// and the process as the bus named it, which it is judged by again once
/// the unit was asked about.
#[derive(Debug)]
pub struct Judged {
    /// The unit's index among those allowed.
    pub unit: usize,
    /// The sender's user and process, as the bus named them.
    pub credentials: Credentials,
}

/// Who may call: the person's user, where the files that say who a process
/// is are read, and the units allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callers {
    uid: u32,
    roots: Roots,
    allowed: &'static [UserUnit<'static>],
    /// The rule of a process of each unit allowed, in their order, stated
    /// once (`atomos-peer`'s one admission rule).
    rules: Vec<atomos_peer::Rule<'static>>,
}

impl Callers {
    /// The callers allowed of user `uid`'s units `allowed`, judged by the
    /// files under `roots`.
    #[must_use]
    pub fn new(uid: u32, roots: Roots, allowed: &'static [UserUnit<'static>]) -> Self {
        let rules = allowed
            .iter()
            .copied()
            .map(atomos_peer::Rule::PersonUnit)
            .collect();
        Self {
            uid,
            roots,
            allowed,
            rules,
        }
    }

    /// Who may call, in order: the rule of a process of each unit allowed.
    #[must_use]
    pub fn rules(&self) -> &[atomos_peer::Rule<'static>] {
        &self.rules
    }

    /// The machine's: the compositor's own user, the person whose session
    /// it is, its files, and [`ALLOWED`].
    #[must_use]
    pub fn machine() -> Self {
        Self::new(
            atomos_syscall::process::getuid().as_raw(),
            Roots::machine(),
            ALLOWED,
        )
    }

    /// Whether `sender`, as the bus's `answer` to its question of who
    /// `sender` is ([`Credentials::asked`]) says, may call: its unit, and
    /// its process's pidfd.
    ///
    /// # Errors
    ///
    /// [`Error`] for an answer that names nobody who may.
    pub fn judged(&self, sender: &str, answer: Message) -> Result<Judged, Error> {
        let credentials = Credentials::told(answer).map_err(|error| untold(sender, error))?;
        let unit = self.unit_of(sender, &credentials)?;
        Ok(Judged { unit, credentials })
    }

    /// Whether `sender`, `judged` before, is still there and in the same
    /// unit: judged again by its pidfd.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a process gone or in no unit allowed,
    /// [`Error::Moved`] for one in another.
    pub fn still(&self, sender: &str, judged: &Judged) -> Result<(), Error> {
        let unit = self.unit_of(sender, &judged.credentials)?;
        if unit == judged.unit {
            Ok(())
        } else {
            Err(Error::Moved {
                sender: sender.to_owned(),
                unit: self.name_of(judged.unit),
            })
        }
    }

    /// The index of the unit allowed the process `credentials` name, of
    /// `sender`, is in: the first of [`Callers::rules`] that admits it, the
    /// user the bus named it the person's.
    fn unit_of(&self, sender: &str, credentials: &Credentials) -> Result<usize, Error> {
        atomos_peer::PersonService::new(self.uid, &self.rules)
            .admitted_pidfd(&credentials.process, credentials.uid, &self.roots)
            .map_err(|source| Error::Refused {
                sender: sender.to_owned(),
                source,
            })
    }

    /// The name of the unit allowed at `index`.
    #[must_use]
    pub fn name_of(&self, index: usize) -> String {
        self.unit(index).map_or_default(|unit| unit.name.to_owned())
    }

    /// The unit allowed at `index`, as [`Callers::judged`] names it.
    #[must_use]
    pub fn unit(&self, index: usize) -> Option<&UserUnit<'static>> {
        self.allowed.get(index)
    }

    /// The anchoring of the person's manager begun for `sender` in `unit`:
    /// its first question.
    ///
    /// # Errors
    ///
    /// [`Error::Unanchored`]: never, for its fixed names.
    pub fn anchoring_begun(
        sender: &str,
        unit: &str,
    ) -> Result<(Anchoring, anchor::Question), Error> {
        Anchoring::begin().map_err(unanchored(sender, unit))
    }

    /// The anchoring of the person's manager on by `answer` to its
    /// question, for `sender` in `unit`: its next question, or the manager
    /// anchored.
    ///
    /// # Errors
    ///
    /// [`Error::Unanchored`] where the anchoring refuses, with its word.
    pub fn anchoring(
        sender: &str,
        unit: &str,
        anchoring: Anchoring,
        answer: Message,
    ) -> Result<Next, Error> {
        anchoring
            .answered(Ok(answer))
            .map_err(unanchored(sender, unit))
    }

    /// The question to the person's anchored `manager`, by its unique name,
    /// of what `unit` is -- every property of its unit interface --, and how
    /// its answer is read.
    ///
    /// # Errors
    ///
    /// [`Refusal::Message`]: never, for a unit's object and a unique name.
    pub fn unit_asked(
        manager: &UserInstance,
        unit: &str,
    ) -> Result<(Message, Answer<Unit>), Refusal> {
        Ok(unit::described(Instance::User(manager), &UnitPath::of(unit))?.into_parts())
    }

    /// Whether `unit`, as the manager's `answer` to [`Callers::unit_asked`]
    /// says, read by `reading`, is installed: not transient, its fragment
    /// and every drop-in under [`INSTALLED`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsaid`] for a refusal, [`Error::Shapeless`] for an answer
    /// of another shape, [`Error::Transient`] and [`Error::Uninstalled`]
    /// for a unit not installed.
    pub fn installed(
        sender: &str,
        unit: &str,
        reading: &Answer<Unit>,
        answer: &Message,
    ) -> Result<(), Error> {
        let described = reading.read(answer).map_err(|source| match source {
            Refusal::Unexpected { .. } => Error::Shapeless {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
            },
            source => Error::Unsaid {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
                source,
            },
        })?;
        if described.transient {
            return Err(Error::Transient {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
            });
        }
        match std::iter::once(&described.fragment)
            .chain(&described.drop_ins)
            .find(|path| !under_installed(path))
        {
            Some(path) => Err(Error::Uninstalled {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
                path: path.clone(),
            }),
            None => Ok(()),
        }
    }
}

/// Whether `path` is a file under [`INSTALLED`]: absolute, below it, and no
/// step of it a way back up.
fn under_installed(path: &str) -> bool {
    let path = Path::new(path);
    path.starts_with(INSTALLED)
        && path != Path::new(INSTALLED)
        && path
            .components()
            .all(|step| matches!(step, Component::RootDir | Component::Normal(_)))
}

/// The refusal of `sender`'s call in `unit` for the anchoring's refusal.
fn unanchored<'a>(sender: &'a str, unit: &'a str) -> impl FnOnce(anchor::Refusal) -> Error + 'a {
    move |source| Error::Unanchored {
        sender: sender.to_owned(),
        unit: unit.to_owned(),
        source: Box::new(source),
    }
}

/// Why the bus's answer of who `sender` is names nobody, as `error`, the
/// reading of it, says.
fn untold(sender: &str, error: connection::Error) -> Error {
    let sender = sender.to_owned();
    match error {
        connection::Error::Refused { name, text } => Error::Untold { sender, name, text },
        connection::Error::NoProcessFd => Error::NoProcessFd { sender },
        _ => Error::Unexpected { sender },
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;

    use atomos_dbus::connection::Credentials;
    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{NAME_HAS_NO_OWNER, NO_REPLY};
    use atomos_dbus::value::{Array, Value};
    use atomos_error::said;
    use atomos_peer::{Roots, UserUnit, group_of};
    use atomos_syscall::process::PidfdFlags;
    use atomos_syscall_process::process::Pid;
    use atomos_systemd_client::anchor::{self, Anchoring, Next};
    use atomos_testkit::peers::{own_uid, written};
    use atomos_testkit::user_manager::anchored;

    use super::{ALLOWED, Callers, Error, PORTAL, under_installed};

    /// A unit the tests allow.
    const ASKING: UserUnit<'static> = UserUnit {
        slice: "session.slice",
        name: "atomos-asking.service",
    };

    /// The sender the tests ask of.
    const SENDER: &str = ":1.7";

    /// The question of who [`SENDER`] is as the bus reads it: sent, with
    /// its serial.
    fn sent() -> Message {
        delivered(&Credentials::asked(SENDER).expect("asked"))
    }

    /// The bus's answer to [`sent`]: `fields` of `a{sv}`, and
    /// `fds` beside it.
    fn credentials(fields: Vec<(&str, Value)>, fds: Vec<OwnedFd>) -> Message {
        let call = sent();
        let entries = fields
            .into_iter()
            .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
            .collect();
        let credentials = Array::dictionary(Type::String, Type::Variant, entries).expect("a{sv}");
        Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec![credentials.into()]))
            .expect("an answer")
            .with_fds(fds)
    }

    /// `asked` as its asked reads it: sent, with its serial.
    fn delivered(asked: &Message) -> Message {
        Message::read(&asked.encode(NonZeroU32::MIN).expect("encoded")).expect("read")
    }

    /// The manager's answer of what [`PORTAL`] is: `fields` of `a{sv}`.
    fn unit(fields: Vec<(&str, Value)>) -> Message {
        let call = delivered(
            &Callers::unit_asked(&anchored(":1.2"), PORTAL.name)
                .expect("asked")
                .0,
        );
        let entries = fields
            .into_iter()
            .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
            .collect();
        let properties = Array::dictionary(Type::String, Type::Variant, entries).expect("a{sv}");
        Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec![properties.into()]))
            .expect("an answer")
    }

    /// The fields of an installed unit: its fragment `fragment`, its
    /// drop-ins `drop_ins`, transient or not.
    fn installed(transient: bool, fragment: &str, drop_ins: &[&str]) -> Vec<(&'static str, Value)> {
        let drop_ins = Array::new(
            Type::String,
            drop_ins.iter().map(|path| Value::from(*path)).collect(),
        )
        .expect("as");
        vec![
            ("Id", Value::from(PORTAL.name)),
            ("LoadState", Value::from("loaded")),
            ("ActiveState", Value::from("active")),
            ("SubState", Value::from("running")),
            ("Transient", Value::Boolean(transient)),
            ("FragmentPath", Value::from(fragment)),
            ("DropInPaths", drop_ins.into()),
        ]
    }

    /// What [`Callers::installed`] says of `answer`, for [`SENDER`] in
    /// [`PORTAL`].
    fn judged_unit(answer: &Message) -> Result<(), String> {
        let (_, reading) = Callers::unit_asked(&anchored(":1.2"), PORTAL.name).expect("asked");
        Callers::installed(SENDER, PORTAL.name, &reading, answer).map_err(|error| said(&error))
    }

    /// A pidfd of this process.
    fn own_pidfd() -> OwnedFd {
        let pid =
            Pid::from_raw(i32::try_from(std::process::id()).expect("a number")).expect("not zero");
        atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd")
    }

    /// Callers allowed [`ASKING`], whose files say this process runs in it,
    /// and the directory they are in.
    fn callers() -> (Callers, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("a directory");
        let uid = own_uid();
        let written = written(
            directory.path(),
            (uid, std::process::id()),
            &[&group_of(uid, &ASKING)],
            Some("active"),
        );
        let roots = Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        };
        (Callers::new(uid, roots, &[ASKING]), directory)
    }

    #[test]
    fn a_sender_in_a_unit_allowed_named_by_its_pidfd_may_call() {
        let (callers, _directory) = callers();
        let answer = credentials(
            vec![
                ("UnixUserID", Value::Uint32(own_uid())),
                ("ProcessID", Value::Uint32(std::process::id())),
                ("ProcessFD", Value::UnixFd(0)),
            ],
            vec![own_pidfd()],
        );
        assert_eq!(
            callers
                .judged(SENDER, answer)
                .map(|judged| judged.unit)
                .map_err(|error| said(&error)),
            Ok(0)
        );
    }

    #[test]
    fn a_sender_judged_is_judged_again_by_its_pidfd_and_refused_where_it_moved() {
        const BOTH: &[UserUnit<'static>] = &[ASKING, PORTAL];
        // Two units allowed; the process judged in the first. Each place
        // in a directory of its own, so that the process is in that unit
        // alone.
        let uid = own_uid();
        let directories: Vec<tempfile::TempDir> = (0..3)
            .map(|_| tempfile::tempdir().expect("a directory"))
            .collect();
        let place = |at: usize, unit: &UserUnit<'_>| {
            let written = written(
                directories[at].path(),
                (uid, std::process::id()),
                &[&group_of(uid, unit)],
                Some("active"),
            );
            Roots {
                groups: written.groups,
                users: written.users,
                sessions: written.sessions,
            }
        };
        let callers = Callers::new(uid, place(0, &ASKING), BOTH);
        let judged = super::Judged {
            unit: 0,
            credentials: Credentials {
                uid,
                process: own_pidfd(),
            },
        };
        assert_eq!(
            callers.still(SENDER, &judged).map_err(|error| said(&error)),
            Ok(())
        );
        // Moved to the other allowed unit while its own was asked about.
        let moved = Callers::new(uid, place(1, &PORTAL), BOTH);
        assert_eq!(
            moved.still(SENDER, &judged).map_err(|error| said(&error)),
            Err(format!(
                "{SENDER} left its unit atomos-asking.service while it was asked about"
            ))
        );
        // Out of every unit allowed.
        let gone = Callers::new(uid, place(2, &ASKING), &[PORTAL]);
        assert!(matches!(
            gone.still(SENDER, &judged),
            Err(Error::Refused { .. })
        ));
    }

    #[test]
    fn a_sender_the_bus_names_by_its_number_alone_is_refused() {
        // The control is the test above: the same answer with its pidfd.
        let (callers, _directory) = callers();
        let answer = credentials(
            vec![
                ("UnixUserID", Value::Uint32(own_uid())),
                ("ProcessID", Value::Uint32(std::process::id())),
            ],
            Vec::new(),
        );
        assert_eq!(
            callers
                .judged(SENDER, answer)
                .map(|judged| judged.unit)
                .map_err(|error| said(&error)),
            Err(format!("the bus named no pidfd of {SENDER}'s process"))
        );
        // An index past the descriptors that came names none either: an
        // answer not of its method's shape.
        let answer = credentials(
            vec![
                ("UnixUserID", Value::Uint32(own_uid())),
                ("ProcessFD", Value::UnixFd(1)),
            ],
            vec![own_pidfd()],
        );
        assert!(matches!(
            callers.judged(SENDER, answer),
            Err(Error::Unexpected { .. })
        ));
    }

    /// Verifies: REQ-PERM-290. Technique: partition -- a sender of another user
    /// in a unit allowed of that user's own manager, that user logged in;
    /// one of the person's outside the units. Oracle: specification -- the
    /// person's-user bound (coretech-r46 B1): the compositor serves its
    /// person alone, by the user the bus names the sender's, never its own,
    /// whichever rule admits that user's process; the refusal says the
    /// rule and the kind of user, as the word `other-user`.
    #[test]
    fn a_sender_of_another_user_or_outside_the_units_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let other = own_uid().wrapping_add(1);
        // The process in the unit allowed of the other user's manager, that
        // user logged in: their rule admits it.
        let written = written(
            directory.path(),
            (other, std::process::id()),
            &[&group_of(other, &ASKING)],
            Some("active"),
        );
        let roots = Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        };
        let answer = |uid: u32| {
            credentials(
                vec![
                    ("UnixUserID", Value::Uint32(uid)),
                    ("ProcessFD", Value::UnixFd(0)),
                ],
                vec![own_pidfd()],
            )
        };
        let stranger = Callers::new(own_uid(), roots.clone(), &[ASKING])
            .judged(SENDER, answer(other))
            .expect_err("another user's");
        assert_eq!(stranger.word(), "other-user");
        let kind = atomos_peer::Stranger::of(other);
        assert_eq!(
            said(&stranger),
            format!(
                "{SENDER} may not call: the caller rule 0 admits runs as {kind}, not as the person \
                 the service serves"
            )
        );
        // The control: the other user's own compositor admits it.
        assert_eq!(
            Callers::new(other, roots, &[ASKING])
                .judged(SENDER, answer(other))
                .map(|judged| judged.unit)
                .map_err(|error| said(&error)),
            Ok(0)
        );
        let (callers, _directory) = callers();
        // The machine's own units: this test runs in none of them.
        let outside = Callers::new(own_uid(), callers.roots.clone(), ALLOWED);
        let answer = credentials(
            vec![
                ("UnixUserID", Value::Uint32(own_uid())),
                ("ProcessFD", Value::UnixFd(0)),
            ],
            vec![own_pidfd()],
        );
        let refused = outside.judged(SENDER, answer).expect_err("refused");
        assert!(
            said(&refused).starts_with(&format!(
                "{SENDER} may not call: process {} of user {} is admitted by none of the rules",
                std::process::id(),
                own_uid()
            )),
            "{}",
            said(&refused)
        );
    }

    #[test]
    fn an_answer_of_another_shape_or_an_error_is_refused() {
        let (callers, _directory) = callers();
        let call = sent();
        let refused = Message::error(
            &call,
            NAME_HAS_NO_OWNER,
            "Could not get credentials of unknown name",
        )
        .expect("an error");
        assert_eq!(
            callers
                .judged(SENDER, refused)
                .map(|judged| judged.unit)
                .map_err(|error| said(&error)),
            Err(format!(
                "the bus did not say who {SENDER} is: org.freedesktop.DBus.Error.NameHasNoOwner: Could not get credentials of unknown name"
            ))
        );
        let shapeless = [
            Message::method_return(&call).expect("an answer"),
            Message::method_return(&call)
                .expect("an answer")
                .with_body(vec![Value::Uint32(1)])
                .expect("a body"),
            credentials(vec![("UnixUserID", Value::from("root"))], Vec::new()),
        ];
        for answer in shapeless {
            assert_eq!(
                callers
                    .judged(SENDER, answer)
                    .map(|judged| judged.unit)
                    .map_err(|error| said(&error)),
                Err(format!(
                    "the bus's answer of who {SENDER} is is not of its method's shape"
                ))
            );
        }
    }

    #[test]
    fn the_machine_s_callers_are_the_portal_s_unit_of_the_compositor_s_user() {
        const BOTH: &[UserUnit<'static>] = &[ASKING, PORTAL];
        let machine = Callers::machine();
        assert_eq!(machine.uid, own_uid());
        assert_eq!(machine.roots, Roots::machine());
        assert_eq!(machine.allowed, &[PORTAL][..]);
        // Its rules stated once, a process of each unit allowed in order.
        assert_eq!(machine.rules(), [atomos_peer::Rule::PersonUnit(PORTAL)]);
        let both = Callers::new(own_uid(), Roots::machine(), BOTH);
        assert_eq!(
            both.rules(),
            BOTH.iter()
                .copied()
                .map(atomos_peer::Rule::PersonUnit)
                .collect::<Vec<_>>()
        );
        assert_eq!(machine.unit(0), Some(&PORTAL));
        assert_eq!(machine.unit(1), None);
        assert_eq!(machine.name_of(0), "atomos-portal.service");
        assert_eq!(machine.name_of(1), "");
    }

    #[test]
    fn the_unit_is_asked_of_the_manager_by_its_unique_name() {
        let (asked, reading) = Callers::unit_asked(&anchored(":1.2"), PORTAL.name).expect("asked");
        assert_eq!(
            asked.destination().map(ToString::to_string).as_deref(),
            Some(":1.2")
        );
        assert_eq!(
            asked.path().map(ToString::to_string).as_deref(),
            Some("/org/freedesktop/systemd1/unit/atomos_2dportal_2eservice")
        );
        assert_eq!(
            asked.interface().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.DBus.Properties")
        );
        assert_eq!(
            asked.body().expect("a body"),
            &[Value::from("org.freedesktop.systemd1.Unit")][..]
        );
        assert_eq!(reading.method(), "GetAll");
    }

    #[test]
    fn only_a_file_below_usr_is_installed() {
        for path in [
            "/usr/lib/systemd/user/atomos-portal.service",
            "/usr/lib/systemd/user/service.d/10-timeout-abort.conf",
        ] {
            assert!(under_installed(path), "{path}");
        }
        for path in [
            "/usr",
            "/usr/",
            "/usr/../home/person/.config/systemd/user/atomos-portal.service",
            "/usrlocal/lib/x.service",
            "/etc/systemd/user/atomos-portal.service",
            "/home/person/.config/systemd/user/atomos-portal.service",
            "/run/user/1000/systemd/transient/atomos-portal.service",
            "usr/lib/x.service",
            "",
        ] {
            assert!(!under_installed(path), "{path}");
        }
    }

    /// Requirement: the unit is asked only of the manager anchored, and a
    /// refused anchoring refuses the call with the anchoring's own word
    /// (attack-r19-1; decision 0219 point 3). Technique: the anchoring's
    /// first answer in its two classes -- a holder named, nobody holding
    /// the name. Oracle: the anchoring's steps and its words.
    #[test]
    fn the_manager_is_anchored_before_it_is_asked_and_a_refusal_says_its_word() {
        let (anchoring, question) = Anchoring::begin().expect("begun");
        let call = delivered(question.message());
        let named = Message::method_return(&call)
            .and_then(|answer| answer.with_sender("org.freedesktop.DBus"))
            .and_then(|answer| answer.with_body(vec![Value::from(":1.2")]))
            .expect("an answer");
        let next = Callers::anchoring(SENDER, PORTAL.name, anchoring, named).expect("on");
        // Not anchored by one answer: asked next who the holder is, on the
        // session's bus.
        let asked_who = matches!(
            &next,
            Next::Ask(going, asked)
                if going.bus() == anchor::Bus::Session
                    && delivered(asked.message())
                        .member()
                        .is_some_and(|member| *member == "GetConnectionCredentials")
        );
        assert!(asked_who);
        let (anchoring, question) = Anchoring::begin().expect("begun");
        let nobody = Message::error(
            &delivered(question.message()),
            NAME_HAS_NO_OWNER,
            "no owner",
        )
        .and_then(|error| error.with_sender("org.freedesktop.DBus"))
        .expect("an error");
        let refused = Callers::anchoring(SENDER, PORTAL.name, anchoring, nobody)
            .map(drop)
            .expect_err("refused");
        assert_eq!(refused.word(), "manager-unheld");
        assert_eq!(
            said(&refused),
            format!(
                "the person's manager of {SENDER}'s unit atomos-portal.service was not \
                 anchored: the session's bus named no holder of systemd's name: the call was \
                 refused as org.freedesktop.DBus.Error.NameHasNoOwner: no owner"
            )
        );
    }

    #[test]
    fn a_unit_installed_under_usr_passes_and_a_made_or_shadowed_one_is_refused() {
        let fragment = "/usr/lib/systemd/user/atomos-portal.service";
        let abort = "/usr/lib/systemd/user/service.d/10-timeout-abort.conf";
        assert_eq!(
            judged_unit(&unit(installed(false, fragment, &[abort]))),
            Ok(())
        );
        assert_eq!(judged_unit(&unit(installed(false, fragment, &[]))), Ok(()));
        // `systemd-run --user --unit=atomos-portal.service`.
        let transient = "/run/user/1000/systemd/transient/atomos-portal.service";
        assert_eq!(
            judged_unit(&unit(installed(true, transient, &[]))),
            Err(format!(
                "{SENDER}'s unit atomos-portal.service is transient: made at run time, not installed"
            ))
        );
        // A file of the person's shadowing the image's, a drop-in of the
        // person's or of the runtime directory, a unit with no file.
        let home = "/home/person/.config/systemd/user/atomos-portal.service";
        let runtime = "/run/user/1000/systemd/user.control/atomos-portal.service.d/50-x.conf";
        for (fragment, drop_ins, refused) in [
            (home, vec![], home),
            (fragment, vec![abort, runtime], runtime),
            ("", vec![], ""),
        ] {
            assert_eq!(
                judged_unit(&unit(installed(false, fragment, &drop_ins))),
                Err(format!(
                    "{SENDER}'s unit atomos-portal.service is read from {refused:?}, not from under /usr"
                ))
            );
        }
    }

    #[test]
    fn a_manager_s_refusal_or_an_answer_of_another_shape_is_refused() {
        let call = delivered(
            &Callers::unit_asked(&anchored(":1.2"), PORTAL.name)
                .expect("asked")
                .0,
        );
        let refused = Message::error(&call, NO_REPLY, "the manager went").expect("an error");
        assert_eq!(
            judged_unit(&refused),
            Err(format!(
                "the person's manager did not say what {SENDER}'s unit atomos-portal.service is: the call was refused as org.freedesktop.DBus.Error.NoReply: the manager went"
            ))
        );
        let fragment = "/usr/lib/systemd/user/atomos-portal.service";
        let mut no_drop_ins = installed(false, fragment, &[]);
        no_drop_ins.pop();
        let numbered = Array::new(Type::Uint32, vec![Value::Uint32(1)]).expect("au");
        let mut drop_ins_numbered = installed(false, fragment, &[]);
        drop_ins_numbered.pop();
        drop_ins_numbered.push(("DropInPaths", numbered.into()));
        let shapeless = [
            Message::method_return(&call).expect("an answer"),
            Message::method_return(&call)
                .and_then(|answer| answer.with_body(vec![Value::Uint32(1)]))
                .expect("an answer"),
            unit(vec![("Transient", Value::from("no"))]),
            unit(vec![("Transient", Value::Boolean(false))]),
            unit(no_drop_ins),
            unit(drop_ins_numbered),
        ];
        for answer in &shapeless {
            assert_eq!(
                judged_unit(answer),
                Err(format!(
                    "the answer of what {SENDER}'s unit atomos-portal.service is is not of its method's shape"
                )),
                "{answer:?}"
            );
        }
    }

    /// Requirement: a refusal says why as a word of its own, read apart
    /// from its words (decision 0256 §2). Technique: one case of each
    /// reason, each word once. Oracle: the words written out.
    #[test]
    fn each_refusal_names_why_as_a_word_of_its_own() {
        let sender = || SENDER.to_owned();
        let unit = || PORTAL.name.to_owned();
        let refused = || {
            atomos_systemd_client::Error::from(atomos_dbus::connection::Error::Refused {
                name: String::new(),
                text: String::new(),
            })
        };
        let refusals = [
            Error::Untold {
                sender: sender(),
                name: String::new(),
                text: String::new(),
            },
            Error::Unexpected { sender: sender() },
            Error::NoProcessFd { sender: sender() },
            Error::Refused {
                sender: sender(),
                source: atomos_peer::Refusal::Unserved {
                    rule: 0,
                    user: atomos_peer::Stranger::Root,
                },
            },
            Error::Refused {
                sender: sender(),
                source: atomos_peer::Refusal::Unnamable { unit: unit() },
            },
            Error::Unanchored {
                sender: sender(),
                unit: unit(),
                source: Box::new(anchor::Refusal::Impostor {
                    holder: ":1.32".to_owned(),
                    uid: 1000,
                    main: 900,
                }),
            },
            Error::Unsaid {
                sender: sender(),
                unit: unit(),
                source: refused(),
            },
            Error::Shapeless {
                sender: sender(),
                unit: unit(),
            },
            Error::Transient {
                sender: sender(),
                unit: unit(),
            },
            Error::Moved {
                sender: sender(),
                unit: unit(),
            },
            Error::Uninstalled {
                sender: sender(),
                unit: unit(),
                path: String::new(),
            },
        ];
        let words: Vec<&str> = refusals.iter().map(Error::word).collect();
        assert_eq!(
            words,
            [
                "untold",
                "unexpected",
                "no-process-fd",
                "other-user",
                "outside-the-units",
                "impostor",
                "unsaid",
                "shapeless",
                "transient",
                "moved",
                "uninstalled"
            ]
        );
    }
}
