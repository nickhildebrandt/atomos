// SPDX-License-Identifier: GPL-3.0-or-later

//! Who calls a privileged method, as the bus says and the kernel proves
//! (rulebook R22.35, decisions 0216 and 0219).
//!
//! A message's sender is a name the bus gave a connection, and a name says
//! nothing of the program behind it: gnome-shell allows its screenshot to
//! the holders of well-known names (`DBusSenderChecker`), and any program
//! of the person may take such a name while its owner does not run. Here
//! the bus is asked who the sender is (`GetConnectionCredentials`), and it
//! answers with the user it ran as and a pidfd of its process
//! (`ProcessFD`, which `dbus-daemon` 1.16 and atomos's broker give): the
//! process that connected, whatever since took its number. That process is
//! judged by `atomos-peer` -- in one of the units allowed of the person's
//! own service manager, the person logged in, and still there once judged
//! -- and only then is the method run.
//!
//! The judgment holds what decision 0216 says it holds: within one user,
//! the unit's group is a hurdle, not a boundary -- an unconfined process
//! of the person may move itself into the group of a unit allowed while
//! that unit runs. The boundary between an app and the compositor is the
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
//! writes. The manager is asked by its unique name, which the bus names
//! the owner of `org.freedesktop.systemd1` at the moment, and only that
//! connection's answer, or the bus's own error, is read. Once it answers,
//! the sender's process is judged again by the same pidfd: still there, and
//! still in the unit asked about -- not one that left a transient unit of
//! the name while the image's was started in its place.

use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use atomos_dbus::connection::{BUS, BUS_PATH};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::names::BusName;
use atomos_dbus::value::{Array, Value};
use atomos_peer::{Roots, UserUnit};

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

/// The name the person's service manager holds on the session's bus.
pub const MANAGER: &str = "org.freedesktop.systemd1";

/// Where the manager's units are, each at its name escaped.
const UNITS: &str = "/org/freedesktop/systemd1/unit";

/// The manager's interface of every unit.
const UNIT: &str = "org.freedesktop.systemd1.Unit";

/// The standard interface of an object's properties.
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The image's own tree, which no process of the person writes: an
/// allowed unit's fragment and drop-ins are read from it alone.
pub const INSTALLED: &str = "/usr";

/// Why a caller was not judged one that may call.
#[derive(Debug, thiserror::Error)]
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
    /// The sender runs as another user than the compositor's person.
    #[error("{sender} runs as user {uid}, not as the session's person")]
    OtherUser {
        /// The sender.
        sender: String,
        /// Its user.
        uid: u32,
    },
    /// The sender's process is not one that may call.
    #[error("{sender} may not call")]
    Refused {
        /// The sender.
        sender: String,
        /// Why.
        #[source]
        source: atomos_peer::Refusal,
    },
    /// The bus named no owner of [`MANAGER`], or refused to.
    #[error("the bus named no manager of {sender}'s unit {unit}: {name}: {text}")]
    NoManager {
        /// The sender.
        sender: String,
        /// The unit it was judged in.
        unit: String,
        /// The error the bus answered.
        name: String,
        /// What it said.
        text: String,
    },
    /// The manager, or the bus for it, refused to say what the unit is.
    #[error("the person's manager did not say what {sender}'s unit {unit} is: {name}: {text}")]
    Unsaid {
        /// The sender.
        sender: String,
        /// The unit.
        unit: String,
        /// The error answered.
        name: String,
        /// What it said.
        text: String,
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

impl Error {
    /// Why, as a word: what the compositor's entry of the refusal names in
    /// its field `REFUSAL` (`atomos_journal::message::compositor`).
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Untold { .. } => "untold",
            Self::Unexpected { .. } => "unexpected",
            Self::NoProcessFd { .. } => "no-process-fd",
            Self::OtherUser { .. } => "other-user",
            Self::Refused { .. } => "outside-the-units",
            Self::NoManager { .. } => "no-manager",
            Self::Unsaid { .. } => "unsaid",
            Self::Shapeless { .. } => "shapeless",
            Self::Transient { .. } => "transient",
            Self::Moved { .. } => "moved",
            Self::Uninstalled { .. } => "uninstalled",
        }
    }
}

/// A sender judged by its pidfd: the unit allowed it is in, by its index,
/// and the pidfd, which it is judged by again once the unit was asked
/// about.
#[derive(Debug)]
pub struct Judged {
    /// The unit's index among those allowed.
    pub unit: usize,
    /// The sender's process.
    pub pidfd: OwnedFd,
}

/// Who may call: the person's user, where the files that say who a process
/// is are read, and the units allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callers {
    uid: u32,
    roots: Roots,
    allowed: &'static [UserUnit<'static>],
}

impl Callers {
    /// The callers allowed of user `uid`'s units `allowed`, judged by the
    /// files under `roots`.
    #[must_use]
    pub const fn new(uid: u32, roots: Roots, allowed: &'static [UserUnit<'static>]) -> Self {
        Self {
            uid,
            roots,
            allowed,
        }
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

    /// The question to the bus of who `sender` is.
    ///
    /// # Errors
    ///
    /// [`message::Error`] for a sender that is no bus name.
    pub fn asked(sender: &str) -> Result<Message, message::Error> {
        Message::method_call(BUS_PATH, "GetConnectionCredentials")?
            .with_interface(BUS)?
            .with_destination(BUS)?
            .with_body(vec![sender.into()])
    }

    /// Whether `sender`, as the bus's `answer` to [`Callers::asked`] says,
    /// may call: its unit, and its process's pidfd.
    ///
    /// # Errors
    ///
    /// [`Error`] for an answer that names nobody who may.
    pub fn judged(&self, sender: &str, mut answer: Message) -> Result<Judged, Error> {
        let fds = answer.take_fds();
        if answer.kind() == Kind::Error {
            return Err(Error::Untold {
                sender: sender.to_owned(),
                name: answer.error_name().map_or_default(ToString::to_string),
                text: answer.error_text().unwrap_or_default().to_owned(),
            });
        }
        let unexpected = || Error::Unexpected {
            sender: sender.to_owned(),
        };
        let credentials = match answer.body() {
            Ok([credentials]) => credentials.array().ok_or_else(unexpected)?,
            _ => return Err(unexpected()),
        };
        let field = |key: &str| credentials.entry(key).and_then(|value| value.variant());
        let uid = field("UnixUserID")
            .and_then(atomos_dbus::value::Value::uint32)
            .ok_or_else(unexpected)?;
        if uid != self.uid {
            return Err(Error::OtherUser {
                sender: sender.to_owned(),
                uid,
            });
        }
        let pidfd = field("ProcessFD")
            .and_then(atomos_dbus::value::Value::unix_fd)
            .and_then(|index| taken(fds, index))
            .ok_or_else(|| Error::NoProcessFd {
                sender: sender.to_owned(),
            })?;
        let unit = self.unit_of(sender, &pidfd)?;
        Ok(Judged { unit, pidfd })
    }

    /// Whether `sender`, `judged` before, is still there and in the same
    /// unit: judged again by its pidfd.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a process gone or in no unit allowed,
    /// [`Error::Moved`] for one in another.
    pub fn still(&self, sender: &str, judged: &Judged) -> Result<(), Error> {
        let unit = self.unit_of(sender, &judged.pidfd)?;
        if unit == judged.unit {
            Ok(())
        } else {
            Err(Error::Moved {
                sender: sender.to_owned(),
                unit: self.name_of(judged.unit),
            })
        }
    }

    /// The index of the unit allowed `pidfd`, of `sender`, is in.
    fn unit_of(&self, sender: &str, pidfd: &OwnedFd) -> Result<usize, Error> {
        atomos_peer::judged_pidfd(pidfd, self.uid, &self.roots, self.allowed).map_err(|source| {
            Error::Refused {
                sender: sender.to_owned(),
                source,
            }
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

    /// The question to the bus of who holds [`MANAGER`] now.
    ///
    /// # Errors
    ///
    /// [`message::Error`] where the message cannot be made.
    pub fn manager_asked() -> Result<Message, message::Error> {
        Message::method_call(BUS_PATH, "GetNameOwner")?
            .with_interface(BUS)?
            .with_destination(BUS)?
            .with_body(vec![MANAGER.into()])
    }

    /// The manager's unique name, as the bus's `answer` to
    /// [`Callers::manager_asked`] says, asked for `sender` in `unit`.
    ///
    /// # Errors
    ///
    /// [`Error::NoManager`] where the bus refused, [`Error::Shapeless`] for
    /// an answer of another shape.
    pub fn manager(sender: &str, unit: &str, answer: &Message) -> Result<String, Error> {
        if answer.kind() == Kind::Error {
            return Err(Error::NoManager {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
                name: answer.error_name().map_or_default(ToString::to_string),
                text: answer.error_text().unwrap_or_default().to_owned(),
            });
        }
        // A unique name, which the bus gives one connection for its life:
        // never a well-known one, which another may take by the next
        // question.
        match answer.body() {
            Ok([owner]) => owner
                .string()
                .filter(|owner| owner.starts_with(':') && BusName::read(owner).is_ok())
                .map(ToOwned::to_owned),
            _ => None,
        }
        .ok_or_else(|| Error::Shapeless {
            sender: sender.to_owned(),
            unit: unit.to_owned(),
        })
    }

    /// The question to the manager, by its unique name `manager`, of what
    /// `unit` is: every property of its unit interface.
    ///
    /// # Errors
    ///
    /// [`message::Error`] for a manager that is no bus name.
    pub fn unit_asked(manager: &str, unit: &str) -> Result<Message, message::Error> {
        Message::method_call(&unit_path(unit), "GetAll")?
            .with_interface(PROPERTIES)?
            .with_destination(manager)?
            .with_body(vec![UNIT.into()])
    }

    /// Whether `unit`, as the manager's `answer` to [`Callers::unit_asked`]
    /// says, is installed: not transient, its fragment and every drop-in
    /// under [`INSTALLED`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsaid`] for a refusal, [`Error::Shapeless`] for an answer
    /// of another shape, [`Error::Transient`] and [`Error::Uninstalled`]
    /// for a unit not installed.
    pub fn installed(sender: &str, unit: &str, answer: &Message) -> Result<(), Error> {
        let error = |make: fn(String, String) -> Error| make(sender.to_owned(), unit.to_owned());
        if answer.kind() == Kind::Error {
            return Err(Error::Unsaid {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
                name: answer.error_name().map_or_default(ToString::to_string),
                text: answer.error_text().unwrap_or_default().to_owned(),
            });
        }
        let shapeless = || error(|sender, unit| Error::Shapeless { sender, unit });
        let properties = match answer.body() {
            Ok([properties]) => properties.array().ok_or_else(shapeless)?,
            _ => return Err(shapeless()),
        };
        let field = |key: &str| properties.entry(key).and_then(Value::variant);
        let transient = field("Transient")
            .and_then(Value::boolean)
            .ok_or_else(shapeless)?;
        if transient {
            return Err(error(|sender, unit| Error::Transient { sender, unit }));
        }
        let fragment = field("FragmentPath")
            .and_then(Value::string)
            .ok_or_else(shapeless)?;
        let drop_ins = field("DropInPaths")
            .and_then(Value::array)
            .map(Array::items)
            .ok_or_else(shapeless)?
            .iter()
            .map(|path| path.string().ok_or_else(shapeless))
            .collect::<Result<Vec<_>, _>>()?;
        match std::iter::once(fragment)
            .chain(drop_ins)
            .find(|path| !under_installed(path))
        {
            Some(path) => Err(Error::Uninstalled {
                sender: sender.to_owned(),
                unit: unit.to_owned(),
                path: path.to_owned(),
            }),
            None => Ok(()),
        }
    }
}

/// The path of `unit`'s object at its manager: its name escaped as
/// systemd's `sd_bus_path_encode` escapes it -- every byte but a letter,
/// or a digit past the first, as `_` and two hexadecimal digits.
#[must_use]
pub fn unit_path(unit: &str) -> String {
    let mut path = format!("{UNITS}/");
    if unit.is_empty() {
        path.push('_');
    }
    for (at, byte) in unit.bytes().enumerate() {
        if byte.is_ascii_alphabetic() || (at > 0 && byte.is_ascii_digit()) {
            path.push(char::from(byte));
        } else {
            path.push('_');
            path.push_str(&hex::encode([byte]));
        }
    }
    path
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

/// The descriptor at `index` of `fds`, the others closed.
fn taken(fds: Vec<OwnedFd>, index: u32) -> Option<OwnedFd> {
    let index = usize::try_from(index).ok()?;
    fds.into_iter().nth(index)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_error::said;
    use atomos_peer::{Roots, UserUnit, group_of};
    use atomos_syscall::process::PidfdFlags;
    use atomos_syscall_process::process::Pid;
    use atomos_testkit::peers::{own_uid, written};

    use super::{ALLOWED, Callers, Error, MANAGER, PORTAL, under_installed, unit_path};

    /// A unit the tests allow.
    const ASKING: UserUnit<'static> = UserUnit {
        slice: "session.slice",
        name: "atomos-asking.service",
    };

    /// The sender the tests ask of.
    const SENDER: &str = ":1.7";

    /// [`Callers::asked`] as the bus reads it: sent, with its serial.
    fn sent() -> Message {
        delivered(&Callers::asked(SENDER).expect("asked"))
    }

    /// The bus's answer to [`Callers::asked`]: `fields` of `a{sv}`, and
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
        let call = delivered(&Callers::unit_asked(":1.2", PORTAL.name).expect("asked"));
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
            ("Transient", Value::Boolean(transient)),
            ("FragmentPath", Value::from(fragment)),
            ("DropInPaths", drop_ins.into()),
        ]
    }

    /// What [`Callers::installed`] says of `answer`, for [`SENDER`] in
    /// [`PORTAL`].
    fn judged_unit(answer: &Message) -> Result<(), String> {
        Callers::installed(SENDER, PORTAL.name, answer).map_err(|error| said(&error))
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
    fn the_question_asks_the_bus_for_the_sender_s_credentials() {
        let asked = Callers::asked(SENDER).expect("asked");
        assert_eq!(
            asked.member().map(ToString::to_string).as_deref(),
            Some("GetConnectionCredentials")
        );
        assert_eq!(
            asked.destination().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.DBus")
        );
        assert_eq!(asked.body().expect("a body"), &[Value::from(SENDER)][..]);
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
            pidfd: own_pidfd(),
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
        // An index past the descriptors that came names none either.
        let answer = credentials(
            vec![
                ("UnixUserID", Value::Uint32(own_uid())),
                ("ProcessFD", Value::UnixFd(1)),
            ],
            vec![own_pidfd()],
        );
        assert!(matches!(
            callers.judged(SENDER, answer),
            Err(Error::NoProcessFd { .. })
        ));
    }

    #[test]
    fn a_sender_of_another_user_or_outside_the_units_is_refused() {
        let (callers, _directory) = callers();
        let other = own_uid().wrapping_add(1);
        let answer = credentials(
            vec![
                ("UnixUserID", Value::Uint32(other)),
                ("ProcessFD", Value::UnixFd(0)),
            ],
            vec![own_pidfd()],
        );
        assert_eq!(
            callers
                .judged(SENDER, answer)
                .map(|judged| judged.unit)
                .map_err(|error| said(&error)),
            Err(format!(
                "{SENDER} runs as user {other}, not as the session's person"
            ))
        );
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
                "{SENDER} may not call: process {} of user {} is in none of the units that may ask",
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
            "org.freedesktop.DBus.Error.NameHasNoOwner",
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
        let machine = Callers::machine();
        assert_eq!(machine.uid, own_uid());
        assert_eq!(machine.roots, Roots::machine());
        assert_eq!(machine.allowed, &[PORTAL][..]);
        assert_eq!(machine.unit(0), Some(&PORTAL));
        assert_eq!(machine.unit(1), None);
        assert_eq!(machine.name_of(0), "atomos-portal.service");
        assert_eq!(machine.name_of(1), "");
    }

    #[test]
    fn a_unit_s_object_is_at_its_name_escaped_as_systemd_escapes_it() {
        assert_eq!(
            unit_path("atomos-portal.service"),
            "/org/freedesktop/systemd1/unit/atomos_2dportal_2eservice"
        );
        // A first digit, an underscore and a byte past ASCII are escaped; a
        // later digit is not.
        assert_eq!(
            unit_path("1a_b2\u{e9}.service"),
            "/org/freedesktop/systemd1/unit/_31a_5fb2_c3_a9_2eservice"
        );
        assert_eq!(unit_path(""), "/org/freedesktop/systemd1/unit/_");
        let asked = Callers::unit_asked(":1.2", PORTAL.name).expect("asked");
        assert_eq!(
            asked.destination().map(ToString::to_string).as_deref(),
            Some(":1.2")
        );
        assert_eq!(
            asked.interface().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.DBus.Properties")
        );
        assert_eq!(
            asked.body().expect("a body"),
            &[Value::from("org.freedesktop.systemd1.Unit")][..]
        );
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

    #[test]
    fn the_manager_is_asked_of_the_bus_and_named_by_its_answer() {
        let asked = Callers::manager_asked().expect("asked");
        assert_eq!(
            asked.member().map(ToString::to_string).as_deref(),
            Some("GetNameOwner")
        );
        assert_eq!(asked.body().expect("a body"), &[Value::from(MANAGER)][..]);
        let call = delivered(&asked);
        let named = Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec![Value::from(":1.2")]))
            .expect("an answer");
        assert_eq!(
            Callers::manager(SENDER, PORTAL.name, &named).map_err(|error| said(&error)),
            Ok(":1.2".to_owned())
        );
        let nobody = Message::error(
            &call,
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "no owner",
        )
        .expect("an error");
        assert_eq!(
            Callers::manager(SENDER, PORTAL.name, &nobody).map_err(|error| said(&error)),
            Err(format!(
                "the bus named no manager of {SENDER}'s unit atomos-portal.service: org.freedesktop.DBus.Error.NameHasNoOwner: no owner"
            ))
        );
        // A number, a well-known name, no name at all, no answer at all and
        // two names: none is the unique name of one connection.
        for body in [
            vec![Value::Uint32(2)],
            vec![Value::from("org.freedesktop.systemd1")],
            vec![Value::from(":")],
            Vec::new(),
            vec![Value::from(":1.2"), Value::from(":1.3")],
        ] {
            let shapeless = Message::method_return(&call)
                .and_then(|answer| answer.with_body(body))
                .expect("an answer");
            assert_eq!(
                Callers::manager(SENDER, PORTAL.name, &shapeless).map_err(|error| said(&error)),
                Err(format!(
                    "the answer of what {SENDER}'s unit atomos-portal.service is is not of its method's shape"
                ))
            );
        }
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
        let call = delivered(&Callers::unit_asked(":1.2", PORTAL.name).expect("asked"));
        let refused = Message::error(
            &call,
            "org.freedesktop.DBus.Error.NoReply",
            "the manager went",
        )
        .expect("an error");
        assert_eq!(
            judged_unit(&refused),
            Err(format!(
                "the person's manager did not say what {SENDER}'s unit atomos-portal.service is: org.freedesktop.DBus.Error.NoReply: the manager went"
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
        let refusals = [
            Error::Untold {
                sender: sender(),
                name: String::new(),
                text: String::new(),
            },
            Error::Unexpected { sender: sender() },
            Error::NoProcessFd { sender: sender() },
            Error::OtherUser {
                sender: sender(),
                uid: 0,
            },
            Error::Refused {
                sender: sender(),
                source: atomos_peer::Refusal::Unnamable { unit: unit() },
            },
            Error::NoManager {
                sender: sender(),
                unit: unit(),
                name: String::new(),
                text: String::new(),
            },
            Error::Unsaid {
                sender: sender(),
                unit: unit(),
                name: String::new(),
                text: String::new(),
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
                "no-manager",
                "unsaid",
                "shapeless",
                "transient",
                "moved",
                "uninstalled"
            ]
        );
    }
}
