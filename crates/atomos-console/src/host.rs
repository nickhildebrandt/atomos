// SPDX-License-Identifier: GPL-3.0-or-later

//! The app's side of the host's service (`atomos-console-host`): the
//! Console is confined like every app of the desktop, and a shell started
//! inside its sandbox would be confined with it. The person's shell is the
//! service's to start, outside, as the person's own user service; the app
//! asks for one on the session bus and is handed the pseudo-terminal's
//! controlling side, which VTE reads and writes (decision DQ-23).
//!
//! A name on the bus is no identity: the service ends when idle, and any
//! program of the person's could take its name then and be handed every
//! key typed into a terminal, a password among them. Before each `Open`
//! the app asks who owns the name, has the bus say who the owner is --
//! the person's own user, and its process as a descriptor -- by the kit's
//! one way to ask ([`atomos_desktop_kit::credentials`]), has the
//! person's service manager name the unit that process runs in
//! (`GetUnitByPIDFD`) and describe it, and holds it to the service's own
//! unit as the image installed it ([`atomos_console_model::unit::host`],
//! R22.35). The call, and every later one about its shell, goes to that
//! owner's unique name, which no other connection can ever take; an end of
//! its shell is believed from that name alone, or from the name's owner
//! once it is checked again -- the service ends when idle, and one started
//! again has a name of its own.
//!
//! The person's service manager that places the owner is hers as PID 1
//! names it, anchored before every check ([`owner`], attack-r19-1,
//! 2026-12-30): the session bus lets any program of the person's take
//! systemd's name, and one that did could place an impostor in the
//! service's unit. The holder of systemd's name is asked only where its
//! process -- the pidfd the bus hands -- is the main process the system's
//! manager, asked on the system bus, runs as `user@<uid>.service`
//! ([`atomos_systemd_client::anchor`]); and asked by its unique name. A
//! holder PID 1 does not name is refused with the anchoring's word
//! ([`Error::word`]).
//!
//! GDBus takes the first message of a call's serial for its answer,
//! whoever sent it, and the session bus lets another connection send one
//! (its default policy passes unrequested replies). So every answer the
//! app reads on the session bus -- the bus's, the manager's, the
//! service's -- is believed only from the connection asked, the bus by
//! its own name and every other by its unique name (`answered_by`); one
//! another connection sent is refused, never believed ([`Error::Forged`],
//! the word `forged`): GDBus has no way to pass it over and wait for the
//! asked's.
//!
//! The calls are GDBus's, as in every GLib process (decision 0150), and
//! asynchronous: a window is never held while systemd starts a unit. The
//! questions to the manager, and the reading of its answers, are the one
//! client's of systemd (`atomos-systemd-client`): GDBus carries each as the
//! D-Bus message both write and read, its bytes on the wire
//! (`asked_of_the_manager`).

use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_console_model::interface;
use atomos_console_model::status::Status;
use atomos_console_model::unit;
use atomos_dbus::message::Message;
use atomos_desktop_kit::credentials;
use atomos_journal::Priority;
use atomos_journal::message::console::CONSOLE_DIRECTORY_NOT_UTF8;
use atomos_systemd_client::Call;
use atomos_systemd_client::anchor::{self, Anchoring, Next, UserInstance};
use atomos_systemd_client::manager::{self, Instance};
use gio::prelude::*;

/// The version of VTE a shell is told it runs in, `VTE_VERSION`: the
/// least the program is built for (vte4's `v0_80`), which the VTE that
/// runs it is at least. VTE's shell integration reads it as a threshold
/// only, and reports the working directory where it is 3405 or more.
pub const TERMINAL_VERSION: u32 = 8000;

/// How long a call waits for the service, in milliseconds: the service
/// waits ten seconds for systemd to start the shell's unit.
const PATIENCE: i32 = 15_000;

/// The bus's own name, path and interface.
const BUS: &str = "org.freedesktop.DBus";

/// The bus's own object.
const BUS_PATH: &str = "/org/freedesktop/DBus";

atomos_error::error! {
    /// Why a shell was not opened, or its unit not inspected.
    #[derive(Debug)]
    pub enum Error {
        /// The bus, or the service, refused or failed.
        #[error("the host's service did not answer")]
        Call(#[from] glib::Error),
        /// Its answer was not of the interface's form.
        #[error("the host's service answered {0}, not of its interface's form")]
        Answer(String),
        /// The bus, or the service manager, answered about the name's owner in
        /// a form not theirs.
        #[error("the owner of the host's service's name could not be told: {0}")]
        Owner(String),
        /// The bus did not say who the name's owner is.
        #[error("the bus did not say who owns the host's service's name")]
        Untold(#[source] credentials::Error),
        /// The name's owner runs as another user than the Console's: no
        /// service of the person's own.
        #[error("the owner of the host's service's name runs as user {0}, not as the Console's")]
        Stranger(u32),
        /// The name's owner is not the image's service.
        #[error("the owner of the host's service's name is not the image's service")]
        Impostor(#[source] unit::Refusal),
        /// The owner's process ended while it was checked: whatever holds its
        /// connection now was never placed in a unit.
        #[error("the owner of the host's service's name ended while it was checked")]
        OwnerEnded,
        /// The person's service manager refused to place or describe the
        /// owner's unit, or answered in a form not its method's.
        #[error("the person's service manager did not say what the owner's unit is")]
        Manager(#[from] atomos_systemd_client::Error),
        /// A message to the manager could not be made, or its answer read.
        #[error("a message to or from the person's service manager broke the protocol")]
        Message(#[from] atomos_dbus::message::Error),
        /// The owner's pidfd could not be copied for the manager.
        #[error("the owner's pidfd could not be copied")]
        Copied(#[source] std::io::Error),
        /// The system bus, where PID 1 names the person's manager, could not
        /// be reached.
        #[error("the system bus could not be reached")]
        System(#[source] glib::Error),
        /// The person's service manager was not anchored: nobody holds
        /// systemd's name, or a program PID 1 does not name as hers.
        #[error("the person's service manager was not anchored")]
        Unanchored(#[from] anchor::Refusal),
        /// Another connection than the one asked sent what GDBus took for the
        /// answer.
        #[error("{answerer} answered what was asked of {asked}")]
        Forged {
            /// The connection that answered, by its unique name; empty where
            /// the answer named none.
            answerer: String,
            /// The connection asked, by its unique name or the bus's.
            asked: String,
        },
    }
}

impl Error {
    /// The word of a manager that was not anchored, the anchoring's own
    /// ([`anchor::Refusal::word`]), or `forged` for an answer another
    /// connection than the one asked sent; none for any other error.
    #[must_use]
    pub const fn word(&self) -> Option<&'static str> {
        match self {
            Self::Unanchored(refusal) => Some(refusal.word()),
            Self::Forged { .. } | Self::Untold(credentials::Error::Forged { .. }) => Some("forged"),
            _ => None,
        }
    }
}

/// What a terminal asks the service for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request<'a> {
    /// The directory the shell starts in; the home where none.
    pub directory: Option<&'a Path>,
    /// The command to run in place of the shell.
    pub command: Option<&'a [String]>,
    /// Whether Ctrl+S and Ctrl+Q stop and resume the output.
    pub flow_control: bool,
}

impl Request<'_> {
    /// The options of `Open`, `a{sv}`. A directory whose name is no
    /// UTF-8 cannot be said on the bus, nor to systemd, whose working
    /// directory is a string: the shell starts in the home, and the journal
    /// says why.
    #[must_use]
    pub fn options(&self) -> glib::Variant {
        let options = glib::VariantDict::new(None);
        if let Some(directory) = self.directory {
            match directory.to_str() {
                Some(directory) => options.insert(interface::DIRECTORY, directory),
                // Never which: a folder's name is the person's
                // (D-20261225-0413).
                None => atomos_journal::say(
                    Priority::Notice,
                    &CONSOLE_DIRECTORY_NOT_UTF8,
                    "the shell starts in the home: the directory asked is named in no UTF-8, \
                     which the service manager cannot be told",
                ),
            }
        }
        if let Some(command) = self.command {
            options.insert(interface::COMMAND, command.to_vec());
        }
        options.insert(interface::TERMINAL_VERSION, TERMINAL_VERSION);
        options.insert(interface::FLOW_CONTROL, self.flow_control);
        options.end()
    }
}

/// A shell started: its terminal's controlling side and its unit.
#[derive(Debug)]
pub struct Opened {
    /// The pseudo-terminal's controlling side.
    pub terminal: OwnedFd,
    /// The name of the shell's unit, which [`inspect`] asks about.
    pub unit: String,
}

/// The unique name of the service's owner, once the person's service
/// manager, anchored by the system's manager on the system bus at
/// `system`, has placed its process in the service's own unit, as the
/// image installed it; the service is started where none owns its name.
/// The Console hands it the system bus at its fixed place,
/// [`atomos_dbus::address::SYSTEM_BUS`] -- never where a variable of the
/// environment says, which a process of the person's may set -- and a test
/// a bus of its own.
///
/// # Errors
///
/// [`Error`] where the bus or the manager refuses, answers in a form not
/// theirs, the manager is not anchored, or the owner runs anywhere but in
/// the image's service.
pub async fn owner(connection: &gio::DBusConnection, system: &str) -> Result<String, Error> {
    // Started where it does not run: a call to the name starts the
    // service the bus knows by it, and `Ping` is every peer's.
    connection
        .call_future(
            Some(interface::NAME.word()),
            interface::PATH,
            interface::PEER.word(),
            interface::PING,
            None,
            None,
            gio::DBusCallFlags::NONE,
            PATIENCE,
        )
        .await?;
    let asked = gio::DBusMessage::new_method_call(Some(BUS), BUS_PATH, Some(BUS), "GetNameOwner");
    asked.set_body(&(interface::NAME.word(),).to_variant());
    let reply = exchanged(connection, &asked).await?;
    credentials::refused(&reply)?;
    let (owner,) = read::<(String,)>(&body_of(&reply))?;
    let told = credentials::of(connection, &owner, PATIENCE)
        .await
        .map_err(Error::Untold)?;
    same_user(told.uid, atomos_syscall::process::getuid().as_raw())?;
    let process = told.process;
    let handed = process.try_clone().map_err(Error::Copied)?;
    let manager = anchored(connection, system).await?;
    let to = Instance::User(&manager);
    let placed = asked_of_the_manager(connection, manager::unit_of_process(to, handed)?).await?;
    let described = asked_of_the_manager(
        connection,
        atomos_systemd_client::unit::described(to, &placed.path)?,
    )
    .await?;
    unit::host(&described).map_err(Error::Impostor)?;
    still_there(&process)?;
    Ok(owner)
}

/// `reply`, the bus's or the manager's answer about the name's owner, as
/// `T`, its method's form; the reply itself where it is of another.
fn read<T: glib::variant::FromVariant>(reply: &glib::Variant) -> Result<T, Error> {
    reply
        .get::<T>()
        .ok_or_else(|| Error::Owner(reply.print(true).to_string()))
}

/// Whether `user`, the name's owner's, is `own`, the Console's.
fn same_user(user: u32, own: u32) -> Result<(), Error> {
    (user == own).then_some(()).ok_or(Error::Stranger(user))
}

/// Whether the owner's process, `process`, is still there after the check
/// (R22.35).
fn still_there(process: &OwnedFd) -> Result<(), Error> {
    if atomos_syscall::process::pidfd_ended(process) == Ok(false) {
        Ok(())
    } else {
        Err(Error::OwnerEnded)
    }
}

/// The person's service manager on `session`, anchored by the system's
/// manager on the system bus at `system`, a connection of its own: each of
/// the anchoring's questions sent on its bus, and its answer -- the bus's
/// own, on the session bus -- read.
///
/// # Errors
///
/// [`Error::Unanchored`] with the anchoring's refusal, [`Error::Forged`]
/// where an answer on the session bus is another connection's, and
/// [`Error`] where a bus failed.
async fn anchored(session: &gio::DBusConnection, system: &str) -> Result<UserInstance, Error> {
    let system = gio::DBusConnection::for_address_future(
        system,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
    )
    .await
    .map_err(Error::System)?;
    let (mut anchoring, mut question) = Anchoring::begin()?;
    loop {
        let on = match question.bus() {
            anchor::Bus::Session => session,
            anchor::Bus::System => &system,
        };
        let answer = sent(on, question.message()).await?;
        match anchoring.answered(Ok(answer))? {
            Next::Ask(going, asking) => (anchoring, question) = (going, asking),
            Next::Anchored(manager) => return Ok(manager),
        }
    }
}

/// `call` of the person's service manager made over `connection`, read by
/// the client as the call's answer -- a refusal among them, which GDBus
/// hands over as a reply too.
async fn asked_of_the_manager<A>(
    connection: &gio::DBusConnection,
    call: Call<A>,
) -> Result<A, Error> {
    let (message, reading) = call.into_parts();
    let answer = sent(connection, &message).await?;
    Ok(reading.read(&answer)?)
}

/// `message` sent over `connection`: written as the wire carries it, and
/// sent by GDBus with the descriptors it carries; the reply -- an error
/// among them -- read back from its bytes, with the descriptors it
/// carries, where the connection asked sent it ([`exchanged`]).
async fn sent(connection: &gio::DBusConnection, message: &Message) -> Result<Message, Error> {
    // GDBus gives the message a serial of its own as it sends it.
    let blob = message.encode(NonZeroU32::MIN)?;
    let sent = gio::DBusMessage::from_blob(&blob, gio::DBusCapabilityFlags::UNIX_FD_PASSING)?;
    let carried = gio::UnixFDList::new();
    for fd in message.fds() {
        carried.append(fd)?;
    }
    sent.set_unix_fd_list(Some(&carried));
    let reply = exchanged(connection, &sent).await?;
    let fds = descriptors_of(&reply)?;
    Ok(Message::read(&reply.to_blob(gio::DBusCapabilityFlags::UNIX_FD_PASSING)?)?.with_fds(fds))
}

/// The descriptors `reply` carries, in order: none where it carries no
/// list of them.
fn descriptors_of(reply: &gio::DBusMessage) -> Result<Vec<OwnedFd>, glib::Error> {
    let Some(fds) = reply.unix_fd_list() else {
        return Ok(Vec::new());
    };
    (0..fds.length()).map(|index| fds.get(index)).collect()
}

/// `call` sent over `connection`, and its answer -- an error among them --
/// where the connection asked sent it ([`answered_by`]).
///
/// # Errors
///
/// [`Error::Call`] where the bus failed or no answer came in time, and
/// [`Error::Forged`] where another connection sent it.
async fn exchanged(
    connection: &gio::DBusConnection,
    call: &gio::DBusMessage,
) -> Result<gio::DBusMessage, Error> {
    let reply = connection
        .send_message_with_reply_future(call, gio::DBusSendMessageFlags::NONE, PATIENCE)
        .await?;
    answered_by(call.destination().as_deref(), reply.sender().as_deref())?;
    Ok(reply)
}

/// Whether `answerer` may have answered what was asked of `asked`: the bus
/// by its own name, itself alone; a connection by its unique name, itself
/// or the bus where it cannot be delivered (a name gone, the service
/// started again under another). A call to a well-known name -- the
/// system's manager's on the system bus, whose policy lets no other
/// connection answer what it was not asked, or `Ping` to start the service
/// -- is not judged by its answerer.
fn answered_by(asked: Option<&str>, answerer: Option<&str>) -> Result<(), Error> {
    match asked {
        Some(asked)
            if (asked == BUS || asked.starts_with(':'))
                && answerer != Some(asked)
                && answerer != Some(BUS) =>
        {
            Err(Error::Forged {
                answerer: answerer.unwrap_or_default().to_owned(),
                asked: asked.to_owned(),
            })
        }
        _ => Ok(()),
    }
}

/// The body of `reply`, the empty tuple where it carries none.
fn body_of(reply: &gio::DBusMessage) -> glib::Variant {
    reply.body().unwrap_or_else(|| ().to_variant())
}

/// Has the service `owner`, as [`owner`] checked it, start a shell as
/// `request` asks.
///
/// # Errors
///
/// [`Error`] where the bus or the service refuses, or the answer is not of
/// the interface's form.
pub async fn open(
    connection: &gio::DBusConnection,
    owner: &str,
    request: &Request<'_>,
) -> Result<Opened, Error> {
    let call = gio::DBusMessage::new_method_call(
        Some(owner),
        interface::PATH,
        Some(interface::INTERFACE.word()),
        interface::OPEN,
    );
    call.set_body(&glib::Variant::tuple_from_iter([request.options()]));
    let answer = exchanged(connection, &call).await?;
    credentials::refused(&answer)?;
    // The answer's form is read here, where a wrong one is said.
    let reply = body_of(&answer);
    let (handle, unit) = reply
        .get::<(glib::variant::Handle, String)>()
        .ok_or_else(|| Error::Answer(reply.print(true).to_string()))?;
    // An answer that brought no descriptor holds none at its handle.
    let terminal = answer
        .unix_fd_list()
        .unwrap_or_else(gio::UnixFDList::new)
        .get(handle.0)?;
    Ok(Opened { terminal, unit })
}

/// What runs in the shell's `unit`, which the service `owner` started: the
/// status it gives the terminal and the titles of the commands running
/// beside the shell.
///
/// # Errors
///
/// [`Error`] where the bus or the service refuses, or the answer is not of
/// the interface's form.
pub async fn inspect(
    connection: &gio::DBusConnection,
    owner: &str,
    unit: &str,
) -> Result<(Status, Vec<String>), Error> {
    let call = gio::DBusMessage::new_method_call(
        Some(owner),
        interface::PATH,
        Some(interface::INTERFACE.word()),
        interface::INSPECT,
    );
    call.set_body(&(unit,).to_variant());
    let answer = exchanged(connection, &call).await?;
    credentials::refused(&answer)?;
    let reply = body_of(&answer);
    let (bits, running) = reply
        .get::<(u32, Vec<String>)>()
        .ok_or_else(|| Error::Answer(reply.print(true).to_string()))?;
    Ok((Status::from_bits(bits), running))
}

/// Has `ended` told each `Exited` ([`interface::EXITED_SIGNAL`]): its
/// sender, the unit and its end. Heard from every sender -- a service
/// started again has another unique name -- whom the listener holds to
/// the owner [`owner`] checks; and listened for before [`open`] is called:
/// a shell may end before its answer is read. Ends as the subscription is
/// dropped.
pub fn listen_for_ends(
    connection: &gio::DBusConnection,
    ended: impl Fn(&str, &str, i32, i32) + 'static,
) -> gio::SignalSubscription {
    connection.subscribe_to_signal(
        None,
        Some(interface::INTERFACE.word()),
        Some(interface::EXITED_SIGNAL),
        Some(interface::PATH),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            if let Some((unit, code, status)) = signal.parameters.get::<(String, i32, i32)>() {
                ended(signal.sender_name, &unit, code, status);
            }
        },
    )
}

/// Whether `error` says the service's unique name is gone: it ended, and
/// another may own its name now.
#[must_use]
pub fn gone(error: &Error) -> bool {
    matches!(error, Error::Call(error) if error.matches(gio::DBusError::ServiceUnknown)
        || error.matches(gio::DBusError::NameHasNoOwner))
}

#[cfg(test)]
mod tests {
    use atomos_systemd_client::anchor::Refusal;
    use glib::prelude::*;

    use super::{Error, answered_by, read, same_user, still_there};

    #[test]
    fn a_reply_of_another_form_is_said_as_it_came() {
        let reply = (7_u32,).to_variant();
        let refused = read::<(String,)>(&reply).expect_err("of another form");
        assert!(
            matches!(&refused, Error::Owner(said) if said == "(uint32 7,)"),
            "{refused:?}"
        );
        assert_eq!(
            read::<(String,)>(&(":1.4",).to_variant()).expect("read").0,
            ":1.4"
        );
    }

    /// Verifies: REQ-PERM-98, R22.35. Technique: decision table -- asked of
    /// the bus, of a unique name, of a well-known name; answered by the one
    /// asked, by the bus, by another connection, by none. Oracle:
    /// specification -- the D-Bus Specification: the bus answers as
    /// `org.freedesktop.DBus`, for itself and for a connection it cannot
    /// deliver to, a connection under its unique name; a session bus passes another's
    /// message of the same serial, which GDBus takes for the answer.
    #[test]
    fn only_the_connection_asked_answers() {
        let bus = Some("org.freedesktop.DBus");
        assert!(answered_by(bus, bus).is_ok());
        assert!(answered_by(Some(":1.7"), Some(":1.7")).is_ok());
        // The bus, for a connection gone: its `ServiceUnknown`.
        assert!(answered_by(Some(":1.7"), bus).is_ok());
        // The system's manager by its well-known name, whose system bus
        // passes no message it was not asked for; and Ping to start the
        // service, whose answer says nothing.
        assert!(answered_by(Some("org.freedesktop.systemd1"), Some(":1.2")).is_ok());
        assert!(answered_by(None, None).is_ok());
        for (asked, answerer) in [
            (bus, Some(":1.9")),
            (Some(":1.7"), Some(":1.9")),
            (Some(":1.7"), None),
        ] {
            let refused = answered_by(asked, answerer).expect_err("forged");
            assert_eq!(refused.word(), Some("forged"), "{refused:?}");
        }
        assert_eq!(
            answered_by(Some(":1.7"), Some(":1.9"))
                .expect_err("forged")
                .to_string(),
            ":1.9 answered what was asked of :1.7"
        );
    }

    /// Verifies: REQ-PERM-98. Technique: partition of the errors. Oracle:
    /// the brief of attack-r19-1: each refusal says a word of its own in
    /// the caller's field, the anchoring's own where it refused.
    #[test]
    fn a_refusal_of_the_anchoring_or_a_forged_answer_says_its_word_and_no_other_does() {
        let impostor = Error::Unanchored(Refusal::Stopped { uid: 1000 });
        assert_eq!(impostor.word(), Some("manager-stopped"));
        let untold = Error::Untold(atomos_desktop_kit::credentials::Error::Forged {
            sender: ":1.7".to_owned(),
            answerer: ":1.9".to_owned(),
        });
        assert_eq!(untold.word(), Some("forged"));
        let other = Error::Untold(atomos_desktop_kit::credentials::Error::NoProcessFd {
            sender: ":1.7".to_owned(),
        });
        assert_eq!(other.word(), None);
        assert_eq!(Error::OwnerEnded.word(), None);
        // The system bus out of reach: no refusal of the anchoring's, and
        // said with GLib's cause under it.
        let unreached = Error::System(glib::Error::new(
            gio::IOErrorEnum::NotFound,
            "no system bus here",
        ));
        assert_eq!(unreached.word(), None);
        assert_eq!(
            atomos_error::said(&unreached),
            "the system bus could not be reached: no system bus here"
        );
    }

    /// Verifies: R22.35. Technique: partition -- the owner's user the
    /// Console's, or another. Oracle: specification -- R22.35: a service
    /// the Console trusts with a terminal is the person's own, its user the
    /// Console's.
    #[test]
    fn an_owner_of_another_user_is_a_stranger() {
        assert!(same_user(1000, 1000).is_ok());
        let refused = same_user(0, 1000).expect_err("another user");
        assert!(matches!(refused, Error::Stranger(0)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the owner of the host's service's name runs as user 0, not as the Console's"
        );
    }

    #[test]
    fn an_owner_is_there_until_its_process_ends() {
        let mut child = atomos_testkit::run::command("sleep")
            .arg("30")
            .spawn()
            .expect("a process");
        let pid = atomos_syscall_process::process::Pid::from_raw(
            i32::try_from(child.id()).expect("a process ID"),
        )
        .expect("a process ID");
        let process =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .expect("a pidfd");
        assert!(still_there(&process).is_ok());
        child.kill().expect("ended");
        child.wait().expect("reaped");
        assert!(matches!(still_there(&process), Err(Error::OwnerEnded)));
    }
}
