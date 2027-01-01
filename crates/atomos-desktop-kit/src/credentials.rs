// SPDX-License-Identifier: Apache-2.0

//! Who sent a message on the bus, as the bus says it, in a GLib process:
//! `GetConnectionCredentials` asked through GDBus (decision 0150), its
//! answer read into [`Credentials`] -- the user the connection's process
//! runs as and a pidfd of that process (`ProcessFD`), which the bus took as
//! the connection was made. The same question and the same answer as
//! [`atomos_dbus::connection::Connection::credentials`] in the programs
//! that link no GLib: one way to ask who a sender is, whichever client
//! library asks.
//!
//! What a caller is judged by is the pidfd (decision 0216, `atomos-peer`):
//! it names the process that connected whatever since took its number,
//! and says when that process ended. A bus that hands no pidfd is refused,
//! never trusted by a process number.
//!
//! Only the bus's own answer is believed (attack-r19-1, 2026-12-30): GDBus
//! takes the first message of a call's serial for its answer, whoever sent
//! it, and a session bus lets another connection send one -- a program of
//! the person's could name its own process in another's place. An answer
//! another connection sent is refused ([`Error::Forged`]); GDBus has no
//! way to pass it over and wait for the bus's.

use atomos_dbus::connection::Credentials;
use gio::prelude::*;

/// The bus's own name, the destination of its methods.
const BUS: &str = atomos_dbus::specified::BUS.word();

/// The bus's own object.
const BUS_PATH: &str = atomos_dbus::specified::BUS_PATH;

/// The bus's method that says who a connection is.
const METHOD: &str = "GetConnectionCredentials";

atomos_error::error! {
    /// Why the bus did not say who a sender is.
    #[derive(Debug)]
    pub enum Error {
        /// The bus could not be asked, or refused: as for a sender gone
        /// (`org.freedesktop.DBus.Error.NameHasNoOwner`).
        #[error("the bus did not say who {sender} is")]
        Unanswered {
            /// The sender's name.
            sender: String,
            /// Why.
            #[source]
            source: glib::Error,
        },
        /// The answer named no user, or a pidfd's index that names no
        /// descriptor the answer carried.
        #[error("the bus's answer of who {sender} is is not of its method's shape: {answer}")]
        Unexpected {
            /// The sender's name.
            sender: String,
            /// The answer, printed.
            answer: String,
        },
        /// The answer named the user and no pidfd of the process: a bus older
        /// than `dbus-daemon` 1.15.6.
        #[error("the bus handed no pidfd of {sender}'s process")]
        NoProcessFd {
            /// The sender's name.
            sender: String,
        },
        /// Another connection than the bus sent what came as its answer.
        #[error("{answerer}, not the bus, answered who {sender} is")]
        Forged {
            /// The sender's name.
            sender: String,
            /// The connection that answered, by its unique name; empty where
            /// the answer named none.
            answerer: String,
        },
    }
}

/// Who the connection `sender` is, as the bus `connection` is on says,
/// asked within `within` milliseconds, as GDBus takes a call's wait (-1
/// for its own default, 25 s) -- the caller's patience, as
/// [`atomos_dbus::connection::Connection::credentials`] takes it.
///
/// # Errors
///
/// [`Error`] where the bus does not say within it, or says it in another
/// form than its method's.
pub async fn of(
    connection: &gio::DBusConnection,
    sender: &str,
    within: i32,
) -> Result<Credentials, Error> {
    let unanswered = |source| Error::Unanswered {
        sender: sender.to_owned(),
        source,
    };
    let call = gio::DBusMessage::new_method_call(Some(BUS), BUS_PATH, Some(BUS), METHOD);
    call.set_body(&(sender,).to_variant());
    let reply = connection
        .send_message_with_reply_future(&call, gio::DBusSendMessageFlags::NONE, within)
        .await
        .map_err(unanswered)?;
    by_the_bus(sender, reply.sender().as_deref())?;
    refused(&reply).map_err(unanswered)?;
    let answer = reply.body().unwrap_or_else(|| ().to_variant());
    told(sender, &answer, reply.unix_fd_list().as_ref())
}

/// The error `reply` is, where it is one: an answer of GDBus's
/// `send_message_with_reply`, which hands an error over as a reply too.
/// Made GLib's error as GDBus makes it -- by hand: the binding's
/// `to_gerror` asserts the opposite of what `g_dbus_message_to_gerror`
/// returns.
///
/// # Errors
///
/// The error `reply` says: its name, and the text its body begins with.
pub fn refused(reply: &gio::DBusMessage) -> Result<(), glib::Error> {
    let Some(name) = reply.error_name() else {
        return Ok(());
    };
    let text = reply
        .body()
        .and_then(|body| body.try_child_value(0))
        .and_then(|text| text.get::<String>())
        .unwrap_or_default();
    Err(gio::DBusError::new_for_dbus_error(&name, &text))
}

/// Whether `answerer`, the sender of what came as the bus's answer about
/// `sender`, is the bus.
fn by_the_bus(sender: &str, answerer: Option<&str>) -> Result<(), Error> {
    if answerer == Some(BUS) {
        return Ok(());
    }
    Err(Error::Forged {
        sender: sender.to_owned(),
        answerer: answerer.unwrap_or_default().to_owned(),
    })
}

/// Who the bus's `answer` about `sender`, with the descriptors `fds` it
/// carried, says the connection is: [`Error::NoProcessFd`] where it names
/// no pidfd, [`Error::Unexpected`] where it names no user, is of another
/// type, or names a pidfd's index that `fds` does not hold.
fn told(
    sender: &str,
    answer: &glib::Variant,
    fds: Option<&gio::UnixFDList>,
) -> Result<Credentials, Error> {
    let unexpected = || Error::Unexpected {
        sender: sender.to_owned(),
        answer: answer.print(true).to_string(),
    };
    let (credentials,) = answer
        .get::<(glib::VariantDict,)>()
        .ok_or_else(unexpected)?;
    let uid = credentials
        .lookup::<u32>("UnixUserID")
        .ok()
        .flatten()
        .ok_or_else(unexpected)?;
    let index = credentials
        .lookup::<glib::variant::Handle>("ProcessFD")
        .ok()
        .flatten()
        .ok_or_else(|| Error::NoProcessFd {
            sender: sender.to_owned(),
        })?;
    // Asked for an index it does not hold, GLib's list answers no
    // descriptor and no error, which gio-rs would take for one: the index
    // is held to the list first.
    let process = fds
        .filter(|fds| (0..fds.length()).contains(&index.0))
        .and_then(|fds| fds.get(index.0).ok())
        .ok_or_else(unexpected)?;
    Ok(Credentials { uid, process })
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt as _;

    use atomos_testkit::bus::Bus;
    use gio::prelude::*;

    use super::{Error, by_the_bus, of, refused, told};

    /// The process a descriptor's information names (`Pid:`).
    fn named_by(descriptor: &OwnedFd) -> Option<String> {
        let information = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(descriptor)
        ))
        .ok()?;
        information
            .lines()
            .find_map(|line| line.strip_prefix("Pid:\t"))
            .map(ToOwned::to_owned)
    }

    /// An answer of `entries`.
    fn answer(entries: &[(&str, glib::Variant)]) -> glib::Variant {
        let dictionary = glib::VariantDict::new(None);
        for (key, value) in entries {
            dictionary.insert_value(key, value);
        }
        glib::Variant::tuple_from_iter([dictionary.end()])
    }

    /// Descriptors as an answer carries them: `/dev/null`, then the root
    /// directory.
    fn carried() -> gio::UnixFDList {
        let fds = gio::UnixFDList::new();
        for path in ["/dev/null", "/"] {
            let file = std::fs::File::open(path).expect("opened");
            fds.append(&file).expect("appended");
        }
        fds
    }

    /// Verifies: R22.35. Technique: example. Oracle: specification -- the
    /// D-Bus Specification's `GetConnectionCredentials`: `UnixUserID` a
    /// `u`, `ProcessFD` the index of a descriptor the answer carries.
    #[test]
    fn the_answer_names_the_user_and_the_process_by_the_descriptor_at_its_index() {
        let told = told(
            ":1.7",
            &answer(&[
                ("UnixUserID", 1000_u32.to_variant()),
                ("ProcessFD", glib::variant::Handle(1).to_variant()),
                ("ProcessID", 7_u32.to_variant()),
            ]),
            Some(&carried()),
        )
        .expect("told");
        assert_eq!(told.uid, 1000);
        let at_its_index = std::fs::File::from(told.process)
            .metadata()
            .expect("its status");
        assert!(at_its_index.is_dir());
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0216: a caller is judged by its pidfd, and a bus that
    /// hands none is refused, never trusted by a number.
    #[test]
    fn an_answer_without_a_pidfd_or_a_user_or_of_another_shape_names_nobody() {
        let user = || ("UnixUserID", 1000_u32.to_variant());
        let no_pidfd = told(
            ":1.7",
            &answer(&[user(), ("ProcessID", 7_u32.to_variant())]),
            Some(&carried()),
        );
        assert!(
            matches!(&no_pidfd, Err(Error::NoProcessFd { sender }) if sender == ":1.7"),
            "{no_pidfd:?}"
        );
        let handle = |index: i32| ("ProcessFD", glib::variant::Handle(index).to_variant());
        for (unexpected, fds) in [
            (answer(&[handle(1)]), Some(carried())),
            (
                answer(&[("UnixUserID", "1000".to_variant()), handle(1)]),
                Some(carried()),
            ),
            (answer(&[user(), handle(2)]), Some(carried())),
            (answer(&[user(), handle(0)]), None),
            (1000_u32.to_variant(), Some(carried())),
        ] {
            let told = told(":1.7", &unexpected, fds.as_ref());
            assert!(
                matches!(&told, Err(Error::Unexpected { sender, .. }) if sender == ":1.7"),
                "{told:?}"
            );
        }
    }

    /// Verifies: R22.35, REQ-PERM-98. Technique: partition -- the bus, another
    /// connection, none. Oracle: specification -- the D-Bus Specification:
    /// the bus sends its own answers as `org.freedesktop.DBus`; a session
    /// bus lets another connection send a message of the same serial.
    #[test]
    fn only_the_bus_s_own_answer_is_believed() {
        assert!(by_the_bus(":1.7", Some("org.freedesktop.DBus")).is_ok());
        for (answerer, named) in [(Some(":1.9"), ":1.9"), (None, "")] {
            let refused = by_the_bus(":1.7", answerer).expect_err("forged");
            assert!(
                matches!(&refused, Error::Forged { sender, answerer } if sender == ":1.7" && answerer == named),
                "{refused:?}"
            );
        }
        assert_eq!(
            by_the_bus(":1.7", Some(":1.9"))
                .expect_err("forged")
                .to_string(),
            ":1.9, not the bus, answered who :1.7 is"
        );
    }

    /// Verifies: R22.35. Technique: partition -- a reply, an error with its
    /// text, an error without a body. Oracle: specification -- the D-Bus
    /// Specification: an error's name says it and its first argument, a
    /// string, is its text; GDBus's `g_dbus_error_new_for_dbus_error` keeps
    /// both in the error's message.
    #[test]
    fn a_reply_is_no_refusal_and_an_error_says_its_name_and_text() {
        let call = gio::DBusMessage::new_method_call(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetConnectionCredentials",
        );
        // A reply names the serial it answers: the call's, as sent.
        call.set_serial(1);
        assert!(refused(&call.new_method_reply()).is_ok());
        let why = refused(&call.new_method_error_literal(
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "nobody holds :1.7",
        ))
        .expect_err("an error")
        .message()
        .to_owned();
        assert!(
            why.contains("org.freedesktop.DBus.Error.NameHasNoOwner")
                && why.contains("nobody holds :1.7"),
            "{why}"
        );
        let bare = call.new_method_reply();
        bare.set_message_type(gio::DBusMessageType::Error);
        bare.set_error_name(Some("org.freedesktop.DBus.Error.Failed"));
        assert!(
            refused(&bare)
                .expect_err("an error")
                .message()
                .contains("org.freedesktop.DBus.Error.Failed")
        );
    }

    /// Verifies: R22.35. Technique: example, on a bus of the test's own --
    /// atomos's broker. Oracle: specification -- the D-Bus Specification:
    /// the bus says a connection's user and hands its process's pidfd, and
    /// answers a name nobody holds with an error.
    #[test]
    fn the_bus_names_a_connection_s_user_and_process_and_nobody_for_a_name_it_does_not_know() {
        let bus = Bus::start("credentials");
        let context = glib::MainContext::new();
        context.block_on(async {
            let connection = gio::DBusConnection::for_address_future(
                bus.address(),
                gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                    | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
                None,
            )
            .await
            .expect("connected");
            let own = connection.unique_name().expect("a unique name");
            let told = of(&connection, &own, -1).await.expect("told");
            let uid = std::fs::metadata("/proc/self").expect("our process").uid();
            assert_eq!(told.uid, uid);
            assert_eq!(
                named_by(&told.process),
                Some(std::process::id().to_string())
            );
            let untold = of(&connection, ":1.4096", -1).await;
            assert!(
                matches!(&untold, Err(Error::Unanswered { sender, .. }) if sender == ":1.4096"),
                "{untold:?}"
            );
        });
    }

    /// Verifies: R22.35. Technique: example -- a peer that never answers,
    /// its messages never processed. Oracle: specification -- GDBus's
    /// `g_dbus_connection_send_message_with_reply`: a call fails as timed
    /// out once its wait ends, a wait the caller gives (the Console's 15 s,
    /// not GDBus's default 25 s).
    #[test]
    fn a_bus_that_does_not_answer_within_the_wait_given_says_nobody() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let stream = |end: std::os::unix::net::UnixStream| {
            gio::Socket::from_fd(OwnedFd::from(end))
                .expect("a socket")
                .connection_factory_create_connection()
        };
        let (ours, theirs) = (stream(ours), stream(theirs));
        let context = glib::MainContext::new();
        let inner = context.clone();
        context.block_on(async move {
            let guid = gio::dbus_generate_guid();
            // The peer authenticates the connection and never reads a
            // message: its processing is delayed and never started.
            let silent = inner.spawn_local(gio::DBusConnection::new_future(
                &theirs,
                Some(&guid),
                gio::DBusConnectionFlags::AUTHENTICATION_SERVER
                    | gio::DBusConnectionFlags::DELAY_MESSAGE_PROCESSING,
                None,
            ));
            let connection = gio::DBusConnection::new_future(
                &ours,
                None,
                gio::DBusConnectionFlags::AUTHENTICATION_CLIENT,
                None,
            )
            .await
            .expect("connected");
            let _silent = silent
                .await
                .expect("the peer's task ran")
                .expect("the peer authenticated");
            let asked = std::time::Instant::now();
            let untold = of(&connection, ":1.7", 100).await;
            let took = asked.elapsed();
            assert!(
                matches!(
                    &untold,
                    Err(Error::Unanswered { sender, source })
                        if sender == ":1.7" && source.matches(gio::IOErrorEnum::TimedOut)
                ),
                "{untold:?}"
            );
            // A bound on what the call took, not a wait: the wait given
            // ends it, far before GDBus's own default of 25 000 ms would.
            assert!(took.as_millis() < 25_000, "{took:?}");
        });
    }
}
