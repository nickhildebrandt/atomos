// SPDX-License-Identifier: Apache-2.0

//! An account that reads nothing of what the system bus sends it, and its
//! share of the bus's memory (`memory:bus_bounded`, decision 0354): the
//! bus stands out of the kernel's out-of-memory killer's reach, so what it
//! keeps for one account is bounded by its own limits, or by nothing.
//!
//! Three connections of the account that runs it, on the bus at an
//! address:
//!
//! 1. **The sender** sends **the hoarder** signals of [`CHUNK`] bytes, by
//!    its unique name, until it sent what it was told, or the bus stops
//!    reading it (within [`SENDING`]): the hoarder reads none of them
//!    meanwhile, so that the bus keeps what it cannot write to the
//!    hoarder's socket, as much as its limits let it keep -- refusing the
//!    sender beyond the hoarder's queue (`LimitsExceeded`), or holding it
//!    back once what it sent and the bus still keeps is what the bus reads
//!    of one connection.
//! 2. **The third** asks the bus its ID once all of it is sent: the bus
//!    serves another connection while one account's queue is full, or
//!    the verb fails.
//! 3. The hoarder then reads what the bus kept for it, until nothing more
//!    comes within [`QUIET`].
//!
//! Then it opens connections of the account until the bus refuses one as
//! beyond its limits (`LimitsExceeded`), at most one more than it was
//! told: how many of the account's connections the bus admits.
//!
//! It says `received <bytes> of <bytes>` and `admitted <n> of <n>`, the
//! claim judging both; any other failure is said on standard error, and
//! its exit status is 1.

use std::process::ExitCode;
use std::time::Duration;

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH, LIMITS_EXCEEDED};
use atomos_dbus::value::{Array, Value};

/// What one signal carries: 64 KiB, so that what the bus keeps beyond
/// its limit -- the one message it takes onto a queue still below it --
/// is small beside the limit.
pub(crate) const CHUNK: usize = 64 << 10;

/// How long each message is given to be sent or answered.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a signal is given to be sent: the bus that holds the sender
/// back reads none of it.
const SENDING: Duration = Duration::from_secs(2);

/// How long the hoarder waits for one more message before it holds that
/// it read everything the bus kept: the bus writes what it keeps as fast
/// as the hoarder reads it.
const QUIET: Duration = Duration::from_secs(1);

/// The signal's member.
const MEMBER: &str = "Hoarded";

/// What the verb is told.
#[derive(Debug, PartialEq, Eq)]
struct Told<'a> {
    /// The bus's address.
    address: &'a str,
    /// How many bytes the sender sends, in [`CHUNK`]s.
    bytes: usize,
    /// How many connections of the account the bus is held to admit.
    connections: usize,
}

/// `bus-hoard <address> <bytes> <connections>`: what it could not do, its
/// usage among it, said on standard error by [`crate::program::exited`].
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn bus_hoard(arguments: &[String]) -> ExitCode {
    let Some(told) = told(arguments) else {
        return crate::program::exited(
            "bus-hoard",
            Err("usage: bus-hoard <address> <bytes> <connections>".to_owned()),
        );
    };
    crate::program::exited(
        "bus-hoard",
        hoarded(&told).map(|lines| {
            for line in lines {
                println!("{line}");
            }
        }),
    )
}

/// What `arguments` tell the verb, where they tell it whole: an address,
/// at least one [`CHUNK`] and at least one connection.
fn told(arguments: &[String]) -> Option<Told<'_>> {
    let [address, bytes, connections] = arguments else {
        return None;
    };
    let bytes = bytes.parse().ok().filter(|bytes| *bytes >= CHUNK)?;
    let connections = connections.parse().ok().filter(|count| *count > 0)?;
    Some(Told {
        address,
        bytes,
        connections,
    })
}

/// The two lines, or why there are none.
fn hoarded(told: &Told<'_>) -> Result<[String; 2], String> {
    let open = || Connection::open(told.address, PATIENCE).map_err(failed("connecting"));
    let mut hoarder = open()?;
    let mut sender = open()?;
    let mut third = open()?;
    let signal = Message::signal("/", atomos_namespace::name!("Test"), MEMBER)
        .and_then(|signal| signal.with_destination(hoarder.unique_name()))
        .and_then(|signal| signal.with_body(vec![Value::Array(Array::of_bytes(&[0; CHUNK]))]))
        .map_err(failed("the signal"))?;
    let chunks = told.bytes.div_ceil(CHUNK);
    for _ in 0..chunks {
        match sender.send(&signal, SENDING) {
            // The bus reads no more of the sender while what it sent is
            // kept: held back, as the bus's limit of what it reads of a
            // connection says.
            Err(Error::TimedOut(_)) => break,
            sent => {
                sent.map_err(failed("sending"))?;
            }
        }
    }
    let ask = Message::method_call(BUS_PATH, "GetId")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .map_err(failed("the call"))?;
    third.call(&ask, PATIENCE).map_err(failed(
        "the bus served no other connection while one queue was full",
    ))?;
    let mut received = 0;
    while let Some(message) = hoarder.receive(QUIET).map_err(failed("reading"))? {
        if message.kind() == Kind::Signal && message.member().is_some_and(|member| member == MEMBER)
        {
            received += CHUNK;
        }
    }
    // Three of the account's connections are open: the rest are opened
    // until the bus refuses one, or one more than it should admit is.
    let mut held = vec![hoarder, sender, third];
    while held.len() <= told.connections {
        match Connection::open(told.address, PATIENCE) {
            Err(Error::Refused { name, .. }) if name == LIMITS_EXCEEDED.word() => break,
            opened => held.push(opened.map_err(failed("connecting"))?),
        }
    }
    Ok([
        format!("received {received} of {}", chunks * CHUNK),
        format!("admitted {} of {}", held.len(), told.connections),
    ])
}

/// What failed, `what` first.
fn failed<E: std::error::Error>(what: &'static str) -> impl Fn(E) -> String {
    move |error| format!("{what}: {}", atomos_error::said(&error))
}

#[cfg(test)]
mod tests {
    use super::{CHUNK, Told, told};

    fn words(text: &[&str]) -> Vec<String> {
        text.iter().map(ToString::to_string).collect()
    }

    /// Requirement: the verb is told an address, a chunk's bytes or more
    /// and one connection or more, and nothing less or other. Technique:
    /// equivalence partitioning and boundary values -- whole, the least it
    /// takes, and each word missing, one too many, no number or below its
    /// least. Oracle: the usage line's words.
    #[test]
    fn the_verb_is_told_an_address_bytes_of_a_chunk_or_more_and_connections() {
        let whole = words(&["unix:path=/a", "1048576", "96"]);
        assert_eq!(
            told(&whole),
            Some(Told {
                address: "unix:path=/a",
                bytes: 1 << 20,
                connections: 96,
            })
        );
        let least = CHUNK.to_string();
        assert!(told(&words(&["unix:path=/a", &least, "1"])).is_some());
        for wrong in [
            words(&["unix:path=/a", "1048576"]),
            words(&["unix:path=/a", "1048576", "96", "1"]),
            words(&["unix:path=/a", "x", "96"]),
            words(&["unix:path=/a", &(CHUNK - 1).to_string(), "96"]),
            words(&["unix:path=/a", "1048576", "0"]),
            words(&["unix:path=/a", "1048576", "x"]),
        ] {
            assert_eq!(told(&wrong), None, "{wrong:?}");
        }
    }
}
