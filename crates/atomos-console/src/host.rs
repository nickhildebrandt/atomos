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
use atomos_systemd_client::manager;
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
/// manager has placed its process in the service's own unit, as the image
/// installed it; the service is started where none owns its name.
///
/// # Errors
///
/// [`Error`] where the bus or the manager refuses, answers in a form not
/// theirs, or the owner runs anywhere but in the image's service.
pub async fn owner(connection: &gio::DBusConnection) -> Result<String, Error> {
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
    let reply = connection
        .call_future(
            Some(BUS),
            BUS_PATH,
            BUS,
            "GetNameOwner",
            Some(&(interface::NAME.word(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            PATIENCE,
        )
        .await?;
    let (owner,) = read::<(String,)>(&reply)?;
    let told = credentials::of(connection, &owner, PATIENCE)
        .await
        .map_err(Error::Untold)?;
    same_user(told.uid, atomos_syscall::process::getuid().as_raw())?;
    let process = told.process;
    let handed = process.try_clone().map_err(Error::Copied)?;
    let placed = asked_of_the_manager(connection, manager::unit_of_process(handed)?).await?;
    let described = asked_of_the_manager(
        connection,
        atomos_systemd_client::unit::described(&placed.path)?,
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

/// `call` of the person's service manager made over `connection`: its
/// message written as the wire carries it, and sent by GDBus with the
/// descriptors it carries; the reply read back from its bytes and read by
/// the client as the call's answer -- a refusal among them, which GDBus
/// hands over as a reply too.
async fn asked_of_the_manager<A>(
    connection: &gio::DBusConnection,
    call: Call<A>,
) -> Result<A, Error> {
    let (message, reading) = call.into_parts();
    // GDBus gives the message a serial of its own as it sends it.
    let blob = message.encode(NonZeroU32::MIN)?;
    let sent = gio::DBusMessage::from_blob(&blob, gio::DBusCapabilityFlags::UNIX_FD_PASSING)?;
    let carried = gio::UnixFDList::new();
    for fd in message.fds() {
        carried.append(fd)?;
    }
    sent.set_unix_fd_list(Some(&carried));
    let reply = connection
        .send_message_with_reply_future(&sent, gio::DBusSendMessageFlags::NONE, PATIENCE)
        .await?;
    let answer = Message::read(&reply.to_blob(gio::DBusCapabilityFlags::UNIX_FD_PASSING)?)?;
    Ok(reading.read(&answer)?)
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
    let (reply, descriptors) = connection
        .call_with_unix_fd_list_future(
            Some(owner),
            interface::PATH,
            interface::INTERFACE.word(),
            interface::OPEN,
            Some(&glib::Variant::tuple_from_iter([request.options()])),
            // The answer's form is read below, where a wrong one is said.
            None,
            gio::DBusCallFlags::NONE,
            PATIENCE,
            None::<&gio::UnixFDList>,
        )
        .await?;
    let (handle, unit) = reply
        .get::<(glib::variant::Handle, String)>()
        .ok_or_else(|| Error::Answer(reply.print(true).to_string()))?;
    // An answer that brought no descriptor holds none at its handle.
    let terminal = descriptors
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
    let reply = connection
        .call_future(
            Some(owner),
            interface::PATH,
            interface::INTERFACE.word(),
            interface::INSPECT,
            Some(&(unit,).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            PATIENCE,
        )
        .await?;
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
    use glib::prelude::*;

    use super::{Error, read, same_user, still_there};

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
