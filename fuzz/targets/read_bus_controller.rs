// SPDX-License-Identifier: Apache-2.0

//! What the bus's launcher and its broker read of each other over their
//! controller (roadmap M22.37, `atomos_bus::controller`), the first byte
//! choosing the end:
//!
//! - even: the rest as a message the launcher sent, through
//!   `Command::read`;
//! - odd: the rest as one the broker sent, through `Report::read`.
//!
//! A message read is a D-Bus message read whole by `atomos-dbus` and given
//! as many descriptors as it declares, two at the most. Anything is read or
//! refused, never a panic; what is read is written again as a message that
//! reads as the same command or report.

use std::num::NonZeroU32;
use std::os::fd::OwnedFd;

use atomos_bus::controller::{Command, Report};
use atomos_dbus::message::Message;

/// `bytes` as a message of the controller, given the descriptors it
/// declares: `None` where it is none, or declares more than two.
fn message(bytes: &[u8]) -> Option<Message> {
    let length = Message::length(bytes).ok()??;
    let mut message = Message::read(bytes.get(..length)?).ok()?;
    let declared = usize::try_from(message.unix_fds()).ok()?;
    if declared > 2 {
        return None;
    }
    let fds: Vec<OwnedFd> = (0..declared)
        .filter_map(|_| std::fs::File::open("/dev/null").ok().map(OwnedFd::from))
        .collect();
    message.attach(fds).ok()?;
    Some(message)
}

/// `message` as the other end reads it: written, and read back with its
/// descriptors.
fn carried(mut message: Message) -> Message {
    let bytes = message
        .encode(NonZeroU32::MIN)
        .expect("a message the codec made writes");
    let fds = message.take_fds();
    let mut read = Message::read(&bytes).expect("what the codec wrote reads");
    read.attach(fds).expect("its descriptors");
    read
}

/// The command's name.
const fn named(command: &Command) -> &'static str {
    match command {
        Command::Start { .. } => "Start",
        Command::Configure(_) => "Configure",
        Command::Unconfigured(_) => "Unconfigured",
        Command::Identified { .. } => "Identified",
        Command::Unidentified { .. } => "Unidentified",
    }
}

/// The rest as the launcher's message.
fn command(message: Message) {
    let Ok(command) = Command::read(message) else {
        return;
    };
    let name = named(&command);
    let (configuration, shown) = match &command {
        Command::Configure(configuration) | Command::Start { configuration, .. } => {
            (Some(configuration.clone()), None)
        }
        other => (None, Some(format!("{other:?}"))),
    };
    let again = Command::read(carried(command.message().expect("a command read writes")))
        .expect("a command written reads");
    assert_eq!(named(&again), name, "read again as another command");
    match &again {
        Command::Configure(read)
        | Command::Start {
            configuration: read,
            ..
        } => {
            assert_eq!(
                Some(read),
                configuration.as_ref(),
                "a configuration read again otherwise"
            );
        }
        other => assert_eq!(Some(format!("{other:?}")), shown, "read again otherwise"),
    }
}

/// The rest as the broker's message.
fn report(message: Message) {
    let Ok(report) = Report::read(message) else {
        return;
    };
    let connected = matches!(report, Report::Connected { .. });
    // Its descriptors lent to the write, which hands the reader the
    // kernel's copies: here, copies made for the reader.
    let lent: Vec<OwnedFd> = report
        .fds()
        .into_iter()
        .map(|fd| fd.try_clone_to_owned().expect("a copy"))
        .collect();
    let written = report
        .message()
        .expect("a report read writes")
        .with_fds(lent);
    let again = Report::read(carried(written)).expect("a report written reads");
    assert_eq!(
        matches!(again, Report::Connected { .. }),
        connected,
        "read again as another report"
    );
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Some(message) = message(rest) else {
        return;
    };
    if selector % 2 == 0 {
        command(message);
    } else {
        report(message);
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_bus_controller: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
