// SPDX-License-Identifier: Apache-2.0

//! The accessibility bus's name held by a program of the person's, as
//! attack-r62 held it (attack-r62-1), for the desktop session's claim that
//! no program of the session asks it: `hold-accessibility-bus <seconds>
//! [enabled]`.
//!
//! Nothing of atomos owns `org.a11y.Bus` (D-20261226-1638), so any program
//! of the person's may own it on her session bus; a GTK program with
//! AT-SPI asks whoever owns it for the accessibility bus's address at each
//! start, and connects to what it is told. Run as the person over the
//! secure shell, the daemon owns the name on the bus its environment names
//! (`DBUS_SESSION_BUS_ADDRESS`, else the runtime directory's `bus`), says
//! once it holds it, and then, for `<seconds>` -- an hour at most --, says
//! every call it is asked, each with the caller's user and control group as
//! the bus and the kernel name them (`GetConnectionCredentials`' pidfd, its
//! process's `cgroup` file), and refuses it as a name nobody owns is
//! refused (`ServiceUnknown`): a caller goes on as it would with no owner.
//! It lets the name be taken from it (`RequestName`'s allow-replacement),
//! and ends once it is, saying so: a holder that no longer holds never
//! passes for one that was asked nothing.
//! Told `enabled`, it says instead what a launcher says while a screen
//! reader runs -- each property of `org.a11y.Status` read (`IsEnabled`,
//! `ScreenReaderEnabled`) is true -- and refuses every other call: for the
//! census of a program that asks whether to start its bridge before it
//! asks for the bus ([`Told`]). At its end it says how many calls it was
//! asked. Each line is said as it comes, so that a test reads the calls
//! while the name is still held.
//!
//! | Line | What it holds |
//! | --- | --- |
//! | `holds org.a11y.Bus as process <pid>` | the name is the daemon's, as the bus answered `RequestName` |
//! | `asked <interface>.<member> <path> [<word>...] by <sender> uid <uid> group <control group>` | a call, the texts it was given, and who made it; `group unread: <why>` or `unknown: <why>` where it could not be told |
//! | `released org.a11y.Bus after <n> calls` | its time is over |
//! | `lost org.a11y.Bus after <n> calls` | another connection took the name (`NameLost`) |

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_dbus::address::{self, Bus, Unnamed};
use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

/// The verb it is run by.
pub(crate) const VERB: &str = "hold-accessibility-bus";

/// The name it holds: the accessibility bus's launcher's, which a GTK
/// program with AT-SPI asks for the bus's address (`org.a11y.Bus`'s
/// `GetAddress`).
pub(crate) const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::AtSpi, "org.a11y.Bus");

/// `RequestName`'s flag that asks for the name now or not at all
/// (`DBUS_NAME_FLAG_DO_NOT_QUEUE`).
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s flag that lets another connection take the name from
/// its owner (`DBUS_NAME_FLAG_ALLOW_REPLACEMENT`).
const ALLOW_REPLACEMENT: u32 = 1;

/// `RequestName`'s answer for a name now the caller's
/// (`DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER`).
const PRIMARY_OWNER: u32 = 1;

/// How long it waits for the bus's answer to each of its own calls, and to
/// send each refusal.
const PATIENCE: Duration = Duration::from_secs(5);

/// The longest it holds the name, in seconds: a test that forgot it leaves
/// no holder beyond an hour.
const MOST: u64 = 3600;

/// The interface of the accessibility bus's state, whose properties say
/// whether accessibility is on (at-spi2-core's `org.a11y.Status`).
const STATUS: &str = "org.a11y.Status";

/// What the holder says of the accessibility bus's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Told {
    /// Nothing: every call refused, as a name nobody owns refuses it.
    Nothing,
    /// That accessibility is on, as a launcher says while a screen reader
    /// runs: each property of [`STATUS`] read is true; every other call
    /// refused.
    Enabled,
}

/// The text a call is refused with, under the error name the bus itself
/// answers a call to a name nobody owns with (`ServiceUnknown`).
const REFUSAL: &str =
    "no accessibility bus: the name is held by a test's stand-in, which serves nothing";

/// `hold-accessibility-bus <seconds> [enabled]`: [`hold_at`] the session
/// bus the process's environment names, its lines said to `out`.
pub(crate) fn hold(arguments: &[String], out: &mut impl Write) -> ExitCode {
    hold_at(arguments, address::of_the_process(Bus::Session), out)
}

/// The name held on the person's session bus at `address`, for the
/// `<seconds>` `arguments` say, telling that accessibility is on where
/// `enabled` follows, every call said to `out` ([`held`]), or how it is
/// called where `arguments` say nothing it takes.
fn hold_at(
    arguments: &[String],
    address: Result<String, Unnamed>,
    out: &mut impl Write,
) -> ExitCode {
    let Some((seconds, told)) = read(arguments) else {
        return crate::program::exited(
            VERB,
            Err(format!(
                "usage: {VERB} <seconds> [enabled], the seconds at most {MOST}"
            )),
        );
    };
    crate::program::exited(
        VERB,
        address
            .map_err(|error| format!("no session bus is named: {}", atomos_error::said(&error)))
            .and_then(|address| {
                held(
                    &address,
                    (Duration::from_secs(seconds), told),
                    Path::new("/proc"),
                    out,
                )
            }),
    )
}

/// The seconds `arguments` say, at most [`MOST`], and what the holder
/// tells: nothing, or with `enabled` after them that accessibility is on;
/// none where they say anything else.
fn read(arguments: &[String]) -> Option<(u64, Told)> {
    let (seconds, told) = match arguments {
        [seconds] => (seconds, Told::Nothing),
        [seconds, enabled] if enabled == "enabled" => (seconds, Told::Enabled),
        _ => return None,
    };
    let seconds = seconds.parse().ok().filter(|seconds| *seconds <= MOST)?;
    Some((seconds, told))
}

/// [`NAME`] held on the bus at `address` for `time`, or until another
/// connection takes it, telling what `told` says, the callers' files read
/// under `processes` (`/proc` on a machine), each line of the module's
/// table said to `out` as it comes.
///
/// # Errors
///
/// Where the bus cannot be connected to, does not give the name at once,
/// or fails on the way, and where `out` takes no line.
pub(crate) fn held(
    address: &str,
    (time, told): (Duration, Told),
    processes: &Path,
    out: &mut impl Write,
) -> Result<(), String> {
    let failed = |error: atomos_dbus::connection::Error| atomos_error::said(&error);
    let deadline = Instant::now() + time;
    let mut bus = Connection::open(address, PATIENCE).map_err(failed)?;
    let answered = bus
        .request_name(NAME, DO_NOT_QUEUE | ALLOW_REPLACEMENT, PATIENCE)
        .map_err(failed)?;
    if answered != PRIMARY_OWNER {
        return Err(format!(
            "{} is not given: the bus answered {answered}",
            NAME.word()
        ));
    }
    said(
        out,
        &format!("holds {} as process {}", NAME.word(), std::process::id()),
    )?;
    let mut asked = 0_u64;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let Some(call) = bus.receive(left).map_err(failed)? else {
            break;
        };
        if taken(&call) {
            return said(out, &format!("lost {} after {asked} calls", NAME.word()));
        }
        if call.kind() != Kind::MethodCall {
            continue;
        }
        asked += 1;
        let sender = call.sender().map_or_else(String::new, ToString::to_string);
        let caller = who(&mut bus, &sender, processes);
        // A body that cannot be read gives no texts: the call is said all
        // the same.
        let words: Vec<&str> = call
            .body()
            .into_iter()
            .flatten()
            .filter_map(Value::string)
            .collect();
        said(
            out,
            &format!(
                "asked {}.{} {}{} by {sender} {caller}",
                show(call.interface()),
                show(call.member()),
                show(call.path()),
                words
                    .iter()
                    .flat_map(|word| [" ", word])
                    .collect::<String>(),
            ),
        )?;
        if !call.flags().contains(Flags::NO_REPLY_EXPECTED) {
            bus.send(&answer(&call, &words, told)?, PATIENCE)
                .map_err(failed)?;
        }
    }
    said(
        out,
        &format!("released {} after {asked} calls", NAME.word()),
    )
}

/// The answer to `call`, given the texts `words`, of a holder that tells
/// what `told` says: true for a read of a property of [`STATUS`] where it
/// tells accessibility is on, else the refusal of a name nobody owns.
///
/// # Errors
///
/// Where the answer cannot be made, as for a call with no serial.
fn answer(call: &Message, words: &[&str], told: Told) -> Result<Message, String> {
    let made = |error: atomos_dbus::message::Error| atomos_error::said(&error);
    let read_of_the_status = call.member().is_some_and(|member| *member == "Get")
        && call
            .interface()
            .is_some_and(|interface| *interface == atomos_dbus::specified::PROPERTIES.word())
        && words.first() == Some(&STATUS);
    if told == Told::Enabled && read_of_the_status {
        Message::method_return(call)
            .and_then(|answer| {
                answer.with_body(vec![Value::Variant(Box::new(Value::Boolean(true)))])
            })
            .map_err(made)
    } else {
        Message::error(call, atomos_dbus::specified::SERVICE_UNKNOWN, REFUSAL).map_err(made)
    }
}

/// Whether `message` is the bus's word to the owner that [`NAME`] is
/// another's now: its `NameLost`, from the bus, of the bus's object and
/// interface, naming it.
fn taken(message: &Message) -> bool {
    let is = |field: Option<&str>, wanted: &str| field == Some(wanted);
    message.kind() == Kind::Signal
        && is(message.sender().map(AsRef::as_ref), BUS.word())
        && is(message.path().map(AsRef::as_ref), BUS_PATH)
        && is(message.interface().map(AsRef::as_ref), BUS.word())
        && is(message.member().map(AsRef::as_ref), "NameLost")
        && message
            .body()
            .is_ok_and(|body| body.first().and_then(Value::string) == Some(NAME.word()))
}

/// A header field as a line says it: `-` where the call has none.
fn show(field: Option<&impl std::fmt::Display>) -> String {
    field.map_or_else(|| "-".to_owned(), ToString::to_string)
}

/// Who the connection `sender` is, as a line says it: its user and its
/// process's control group, read under `processes`; what could not be told,
/// and why.
fn who(bus: &mut Connection, sender: &str, processes: &Path) -> String {
    match bus.credentials(sender, PATIENCE) {
        Ok(credentials) => {
            match atomos_peer::unit::grouped(&credentials.process, processes, |group| {
                Ok(group.path().to_owned())
            }) {
                Ok(group) => format!("uid {} group {group}", credentials.uid),
                Err(refusal) => format!(
                    "uid {} group unread: {}",
                    credentials.uid,
                    atomos_error::said(&refusal)
                ),
            }
        }
        Err(error) => format!("unknown: {}", atomos_error::said(&error)),
    }
}

/// `line` said to `out` at once, as a test reads it while the name is held.
fn said(out: &mut impl Write, line: &str) -> Result<(), String> {
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|error| format!("the line could not be said: {}", atomos_error::said(&error)))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::Path;
    use std::sync::mpsc;

    use atomos_dbus::connection::{Connection, Error};
    use atomos_dbus::message::{Flags, Message};
    use atomos_dbus::value::Value;
    use atomos_testkit::dbus_daemon::DbusDaemon;
    use atomos_testkit::timeout::Timeout;

    use super::{NAME, Told, answer, held, hold_at, read, show, who};

    /// What a holder says, handed line by line to the test as it is said.
    struct Lines(mpsc::Sender<String>, Vec<u8>);

    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.1.extend_from_slice(bytes);
            while let Some(end) = self.1.iter().position(|&byte| byte == b'\n') {
                let line: Vec<u8> = self.1.drain(..=end).collect();
                let _ = self
                    .0
                    .send(String::from_utf8_lossy(&line).trim_end().to_owned());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A writer that takes writes until `left` lines are taken and refuses
    /// every write after them, telling `told` of each: `None` for a line
    /// taken, the text for a write refused.
    struct Taking {
        left: usize,
        told: mpsc::Sender<Option<String>>,
    }

    impl Taking {
        /// A writer that takes nothing.
        fn nothing() -> Self {
            Self {
                left: 0,
                told: mpsc::channel().0,
            }
        }
    }

    impl Write for Taking {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                let _ = self
                    .told
                    .send(Some(String::from_utf8_lossy(bytes).into_owned()));
                return Err(std::io::Error::other("closed"));
            }
            for _ in bytes.iter().filter(|&&byte| byte == b'\n') {
                self.left = self.left.saturating_sub(1);
                let _ = self.told.send(None);
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The call GTK makes of the name for the accessibility bus's address
    /// (gtk/a11y/gtkatspicontext.c, `get_bus_address_dbus`).
    fn get_address() -> Message {
        Message::method_call("/org/a11y/bus", "GetAddress")
            .and_then(|call| call.with_interface(NAME))
            .and_then(|call| call.with_destination(NAME.word()))
            .expect("a call")
    }

    /// `RequestName`'s flag that takes a name from an owner that lets it
    /// be taken (`DBUS_NAME_FLAG_REPLACE_EXISTING`).
    const REPLACE_EXISTING: u32 = 2;

    /// The process's own control group, as its `cgroup` file says it.
    fn own_group() -> String {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").expect("the process's group");
        let group = crate::measured::own_group(&cgroup).expect("the unified hierarchy's");
        format!("/{}", group.display())
    }

    /// The name taken from the holder by `taker`, as another program would
    /// take it: the holder's end.
    fn taken_from_the_holder(taker: &mut Connection) {
        assert_eq!(
            taker
                .request_name(NAME, REPLACE_EXISTING, Timeout::Answer.duration())
                .ok(),
            Some(1),
            "the name is taken from the holder"
        );
    }

    /// Verifies: REQ-TEST-916. Technique: scenario, GTK's own call and a
    /// call that waits for no answer, on a bus of the test's. Oracle: the
    /// D-Bus specification's `RequestName`, `NameLost` and
    /// `GetConnectionCredentials`, `dbus-daemon`'s `ServiceUnknown`, and
    /// the caller's own `cgroup` file.
    ///
    /// A program of the person's owns `org.a11y.Bus` and says every call
    /// it is asked, with the caller's user and control group, refusing each
    /// as a name nobody owns is refused; a call that waits for no answer is
    /// said and answered nothing, a signal is no call; once the name is
    /// taken from it, it says so and how many it was asked.
    #[test]
    fn the_holder_says_each_call_it_is_asked_and_who_asked_it() {
        let bus = DbusDaemon::session("accessibility-bus");
        let address = bus.address().to_owned();
        let (lines, said) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            held(
                &address,
                (Timeout::Answer.duration(), Told::Nothing),
                Path::new("/proc"),
                &mut Lines(lines, Vec::new()),
            )
        });
        let holds = said
            .recv_timeout(Timeout::Answer.duration())
            .expect("the holder says it holds the name");
        assert_eq!(
            holds,
            format!("holds org.a11y.Bus as process {}", std::process::id())
        );
        let mut caller = bus.connect();
        match caller.call(&get_address(), Timeout::Answer.duration()) {
            Err(Error::Refused { name, text }) => {
                assert_eq!(name, "org.freedesktop.DBus.Error.ServiceUnknown");
                assert!(text.contains("no accessibility bus"), "{text}");
            }
            other => panic!("GetAddress is refused: {other:?}"),
        }
        caller
            .send(
                &get_address().with_flags(Flags::NO_REPLY_EXPECTED),
                Timeout::Answer.duration(),
            )
            .expect("sent");
        let signal = Message::signal("/org/a11y/bus", NAME, "Told")
            .and_then(|signal| signal.with_destination(NAME.word()))
            .expect("a signal");
        caller
            .send(&signal, Timeout::Answer.duration())
            .expect("sent");
        // The second call is said before the holder's time ends: nothing
        // answers it to wait for.
        let asked: Vec<String> = [
            said.recv_timeout(Timeout::Answer.duration()),
            said.recv_timeout(Timeout::Answer.duration()),
        ]
        .into_iter()
        .map(|line| line.expect("each call said"))
        .collect();
        let uid = std::fs::metadata("/proc/self")
            .map(|meta| std::os::unix::fs::MetadataExt::uid(&meta))
            .expect("the process's user");
        let by = format!("uid {uid} group {}", own_group());
        for line in &asked {
            assert!(
                line.starts_with("asked org.a11y.Bus.GetAddress /org/a11y/bus by :1.")
                    && line.ends_with(&by),
                "{line}, not by {by}"
            );
        }
        taken_from_the_holder(&mut caller);
        assert_eq!(holder.join().expect("the holder ends"), Ok(()));
        assert_eq!(
            said.recv_timeout(Timeout::Answer.duration()).as_deref(),
            Ok("lost org.a11y.Bus after 2 calls")
        );
    }

    /// Verifies: REQ-TEST-916. Technique: partition, each failure. Oracle:
    /// `RequestName`'s answer 3 for a name another owns and `do not
    /// queue`, the bus's `NameHasNoOwner`, a `/proc` that holds no process.
    ///
    /// A holder that cannot hold the name at once, or reach its bus, or
    /// say its lines, fails and says why; a call it cannot tell the caller
    /// of says why.
    #[test]
    fn a_holder_that_cannot_hold_reach_or_say_fails_and_says_why() {
        let bus = DbusDaemon::session("accessibility-bus-taken");
        let mut owner = bus.connect();
        assert_eq!(
            owner.request_name(NAME, 4, Timeout::Answer.duration()).ok(),
            Some(1)
        );
        assert_eq!(
            held(
                bus.address(),
                (Timeout::Answer.duration(), Told::Nothing),
                Path::new("/proc"),
                &mut Vec::new()
            ),
            Err("org.a11y.Bus is not given: the bus answered 3".to_owned())
        );
        let why = held(
            "unix:path=/nonexistent/bus",
            (Timeout::Answer.duration(), Told::Nothing),
            Path::new("/proc"),
            &mut Vec::new(),
        )
        .expect_err("no bus there");
        assert!(why.contains("/nonexistent/bus"), "{why}");
        // The name let go, and answered so, before the holder asks for it:
        // a connection dropped lets it go only once the bus has read its
        // end, which a holder's `RequestName` may come before.
        let release = Message::method_call(atomos_dbus::specified::BUS_PATH, "ReleaseName")
            .and_then(|call| call.with_interface(atomos_dbus::specified::BUS))
            .and_then(|call| call.with_destination(atomos_dbus::specified::BUS.word()))
            .and_then(|call| call.with_body(vec![NAME.word().into()]))
            .expect("a call");
        let released = owner
            .call(&release, Timeout::Answer.duration())
            .expect("the name let go");
        assert_eq!(
            released
                .body()
                .expect("a body")
                .first()
                .and_then(Value::uint32),
            Some(1),
            "ReleaseName answers released"
        );
        drop(owner);
        let why = held(
            bus.address(),
            (Timeout::Answer.duration(), Told::Nothing),
            Path::new("/proc"),
            &mut Taking::nothing(),
        )
        .expect_err("no line said");
        assert!(why.starts_with("the line could not be said"), "{why}");

        // A connection gone is told by nobody; one there whose process's
        // files are not where they are read is told by its user alone.
        let mut asking: Connection = bus.connect();
        let gone = who(&mut asking, ":1.4294967", Path::new("/proc"));
        assert!(gone.starts_with("unknown: "), "{gone}");
        let empty = tempfile::tempdir().expect("a directory");
        let itself = asking.unique_name().to_string();
        let unread = who(&mut asking, &itself, empty.path());
        assert!(unread.contains(" group unread: "), "{unread}");
    }

    /// Verifies: REQ-TEST-916. Technique: fault injection, the output
    /// closed after the holder's first line. Oracle: the module's table --
    /// every call is said as it comes -- and the writer's own record of
    /// each write it refused.
    ///
    /// A holder that cannot say a call it is asked fails and says why,
    /// rather than go on holding the name unheard: the one line it tried
    /// and could not say is the call's, and it tries no other after it.
    #[test]
    fn a_holder_that_cannot_say_a_call_fails_and_says_why() {
        let bus = DbusDaemon::session("accessibility-bus-unheard");
        let address = bus.address().to_owned();
        let (told, heard) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            held(
                &address,
                // Longer than any wait of the test's, so the holder's time
                // never runs out before the call comes.
                (Timeout::Start.duration(), Told::Nothing),
                Path::new("/proc"),
                &mut Taking { left: 1, told },
            )
        });
        assert_eq!(
            heard
                .recv_timeout(Timeout::Answer.duration())
                .expect("the holder says it holds the name"),
            None,
            "the first line is taken"
        );
        let mut caller = bus.connect();
        caller
            .send(
                &get_address().with_flags(Flags::NO_REPLY_EXPECTED),
                Timeout::Answer.duration(),
            )
            .expect("sent");
        let refused = heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the holder tries to say the call")
            .expect("a line refused");
        assert!(
            refused.starts_with("asked org.a11y.Bus.GetAddress /org/a11y/bus by "),
            "{refused}"
        );
        let why = holder
            .join()
            .expect("the holder ends")
            .expect_err("the call could not be said");
        assert!(why.starts_with("the line could not be said"), "{why}");
        assert_eq!(
            heard.iter().collect::<Vec<_>>(),
            Vec::<Option<String>>::new(),
            "nothing is tried after the call's line"
        );
        drop(caller);
    }

    /// Verifies: REQ-TEST-916. Technique: partition, a named bus, none, and
    /// words that are no seconds. Oracle: the D-Bus specification's
    /// `DBUS_SESSION_BUS_ADDRESS`, and the module's table.
    ///
    /// The verb holds the name on the session bus its environment names,
    /// and fails saying so where none is named or its words are not its
    /// seconds.
    #[test]
    fn the_verb_holds_the_name_on_the_bus_its_environment_names() {
        use atomos_dbus::address::{Bus, of};
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let bus = DbusDaemon::session("accessibility-bus-named");
        let address = std::ffi::OsString::from(bus.address());
        let named = |name: &str| (name == "DBUS_SESSION_BUS_ADDRESS").then(|| address.clone());
        let mut out = Vec::new();
        let held = hold_at(&["1".to_owned()], of(Bus::Session, named), &mut out);
        let said = String::from_utf8(out).expect("text");
        assert_eq!(exit(held), exit(std::process::ExitCode::SUCCESS), "{said}");
        assert!(
            said.ends_with("released org.a11y.Bus after 0 calls\n"),
            "{said}"
        );
        let mut out = Vec::new();
        for (words, environment) in [(["1"], false), (["an hour"], true)] {
            let words = words.map(ToOwned::to_owned);
            let address = if environment {
                of(Bus::Session, named)
            } else {
                of(Bus::Session, |_| None)
            };
            assert_eq!(
                exit(hold_at(&words, address, &mut out)),
                exit(std::process::ExitCode::FAILURE),
                "{words:?}"
            );
        }
        assert_eq!(out, Vec::<u8>::new());
    }

    /// Verifies: REQ-TEST-916. Technique: partition, a read of the state, a
    /// read of another interface's property, and GTK's `GetAddress`.
    /// Oracle: at-spi2-core's launcher, whose `org.a11y.Status` holds
    /// `IsEnabled` and `ScreenReaderEnabled` as booleans.
    ///
    /// A holder told `enabled` says accessibility is on to a read of
    /// `org.a11y.Status`'s properties, and refuses everything else as one
    /// told nothing does; each line holds the texts the call was given.
    #[test]
    fn a_holder_told_enabled_says_accessibility_is_on_and_nothing_more() {
        let bus = DbusDaemon::session("accessibility-bus-enabled");
        let address = bus.address().to_owned();
        let (lines, said) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            held(
                &address,
                (Timeout::Answer.duration(), Told::Enabled),
                Path::new("/proc"),
                &mut Lines(lines, Vec::new()),
            )
        });
        let holds = said.recv_timeout(Timeout::Answer.duration());
        assert!(
            holds
                .as_deref()
                .is_ok_and(|line| line.starts_with("holds ")),
            "{holds:?}"
        );
        let mut caller = bus.connect();
        let read = |interface: &str, property: &str| {
            Message::method_call("/org/a11y/bus", "Get")
                .and_then(|call| call.with_interface(atomos_dbus::specified::PROPERTIES))
                .and_then(|call| call.with_destination(NAME.word()))
                .and_then(|call| call.with_body(vec![interface.into(), property.into()]))
                .expect("a call")
        };
        let enabled = caller
            .call(
                &read("org.a11y.Status", "IsEnabled"),
                Timeout::Answer.duration(),
            )
            .expect("answered");
        assert_eq!(
            enabled.body().expect("a body"),
            [Value::Variant(Box::new(Value::Boolean(true)))]
        );
        for refused in [read("org.a11y.Other", "IsEnabled"), get_address()] {
            assert!(matches!(
                caller.call(&refused, Timeout::Answer.duration()),
                Err(Error::Refused { name, .. }) if name == "org.freedesktop.DBus.Error.ServiceUnknown"
            ));
        }
        let first = said.recv_timeout(Timeout::Answer.duration()).expect("said");
        assert!(
            first.starts_with(
                "asked org.freedesktop.DBus.Properties.Get /org/a11y/bus org.a11y.Status IsEnabled by :1."
            ),
            "{first}"
        );
        taken_from_the_holder(&mut caller);
        assert_eq!(holder.join().expect("the holder ends"), Ok(()));
    }

    /// Verifies: REQ-TEST-916. Technique: partition, the arguments' counts
    /// and values. Oracle: the module's table.
    ///
    /// The verb takes its seconds, an hour at most, and `enabled` after
    /// them alone, and a call's missing field is said as `-`.
    #[test]
    fn the_holder_takes_its_seconds_and_what_it_tells_and_says_a_missing_field_as_a_dash() {
        let words = |words: &[&str]| words.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(read(&words(&["90"])), Some((90, Told::Nothing)));
        assert_eq!(read(&words(&["3600"])), Some((3600, Told::Nothing)));
        assert_eq!(read(&words(&["90", "enabled"])), Some((90, Told::Enabled)));
        assert_eq!(read(&words(&["3601"])), None);
        assert_eq!(read(&words(&["3601", "enabled"])), None);
        assert_eq!(read(&words(&["ninety"])), None);
        assert_eq!(read(&words(&[])), None);
        assert_eq!(read(&words(&["1", "2"])), None);
        assert_eq!(read(&words(&["1", "enabled", "2"])), None);
        // A call never sent has no serial to answer, whatever is told.
        let unsent = Message::method_call("/org/a11y/bus", "Get")
            .and_then(|call| call.with_interface(atomos_dbus::specified::PROPERTIES))
            .expect("a call");
        for told in [Told::Nothing, Told::Enabled] {
            assert!(
                answer(&unsent, &["org.a11y.Status"], told).is_err(),
                "{told:?}"
            );
        }
        assert_eq!(show(None::<&String>), "-");
        assert_eq!(show(Some(&"GetAddress")), "GetAddress");
    }
}
