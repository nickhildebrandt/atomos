// SPDX-License-Identifier: Apache-2.0

//! atomos-dbus's follower of a name's owner (`atomos_dbus::owner`,
//! decision 0150) driven through a connection by a bus of the target's
//! own, whose script is the input: the bus's changes of the name, a
//! service's signals, strangers' forgeries of the bus's signal, the bus's
//! words of other names and of the wrong shape -- some while the follower
//! waits for its answer, the rest after. The oracle is the bus's own
//! truth, as a bus keeps it: who owns the name changes by the bus's
//! `NameOwnerChanged` of it alone, each naming the owner before it. Each
//! message is believed as the owner's exactly when its sender owned the
//! name as the message came; the bus's changes before the answer are past,
//! no change to the program; the answer is the owner from then on; after
//! it, each change of the bus's is said once, a word that changes nothing
//! never, and nothing else ever moves the owner.
//!
//! **The input:** the first byte the owner as the follower comes, the
//! second how many of the records the bus sends while the follower waits
//! for its answer, then records of four bytes:
//!
//! - the sender: 0 the bus, 1 to 4 the peer `:1.<n>`, 5 none at all;
//! - the shape, its low three bits: 0 the bus's `NameOwnerChanged`, 1 the
//!   same at another path, 2 of another interface, 3 a method call of its
//!   name, 4 a signal of the service's interface, 5 two strings, 6 three
//!   numbers, 7 four strings; its bit 3 sends it to the follower alone
//!   rather than to everybody;
//! - the name: 0 the name followed, 1 another, 2 the empty string;
//! - the owners, its high four bits the old and its low four the new, each
//!   0 nobody, 1 to 4 the peer `:1.<n>`, 5 a well-known name. The bus's
//!   own change of the name followed names the owner it holds as the old,
//!   as a bus does, and a peer or nobody as the new.
//!
//! An owner and a count are taken modulo what they choose from.

use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::OnceLock;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::authentication::{Guid, Server};
use atomos_dbus::connection::{BUS, BUS_PATH, Connection, NAME_HAS_NO_OWNER};
use atomos_dbus::message::Message;
use atomos_dbus::names::BusName;
use atomos_dbus::owner::{Followed, Heard, NAME_OWNER_CHANGED};
use atomos_dbus::value::Value;

/// The name followed.
const NAME: &str = "org.atomos.Followed";

/// The unique name the bus gives the follower's connection.
const FOLLOWER: &str = ":1.99";

/// How long anything is waited for: the bus of the target's own answers
/// at once.
const PATIENCE: Duration = Duration::from_secs(5);

/// The longest script: what a record holds at most is a few hundred bytes,
/// so all of it fits the socket and the connection's queue.
const RECORDS: usize = 64;

/// The socket of the bus of the target's own, in the abstract namespace:
/// bound once for the process.
fn listener() -> &'static (UnixListener, String) {
    static LISTENER: OnceLock<(UnixListener, String)> = OnceLock::new();
    LISTENER.get_or_init(|| {
        let name = format!("atomos-fuzz-drive-name-follower-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes()).expect("an address");
        let listener = UnixListener::bind_addr(&address).expect("listening");
        (listener, format!("unix:abstract={name}"))
    })
}

/// A peer's unique name, nobody, or a well-known name, as `choice` picks.
fn owner(choice: u8) -> Option<String> {
    match choice % 6 {
        0 => None,
        5 => Some("org.example.Impostor".to_owned()),
        peer => Some(format!(":1.{peer}")),
    }
}

/// The owner as a `NameOwnerChanged` writes it: empty for nobody.
fn written(owner: Option<&str>) -> &str {
    owner.unwrap_or("")
}

/// One message of the script, and whether it is the bus's change of the
/// name followed: the new owner, as a bus says it.
struct Record {
    message: Message,
    change: Option<Option<String>>,
}

/// The record `bytes` makes, the bus holding the name for `holder`.
fn record(bytes: [u8; 4], holder: Option<&str>) -> Record {
    let [sender, shape, name, owners] = bytes;
    let sender = match sender % 6 {
        0 => Some(BUS.to_owned()),
        5 => None,
        peer => Some(format!(":1.{peer}")),
    };
    let name = match name % 3 {
        0 => NAME,
        1 => "org.example.Other",
        _ => "",
    };
    let old = owner(owners >> 4);
    let new = owner(owners & 0x0f);
    let kind = shape & 0x07;
    let truly = kind == 0 && sender.as_deref() == Some(BUS) && name == NAME;
    // The bus's own change names the owner before it, and a peer or nobody
    // after it.
    let (old, new) = if truly {
        (
            holder.map(ToOwned::to_owned),
            new.filter(|new| new.starts_with(':')),
        )
    } else {
        (old, new)
    };
    let strings =
        |names: &[&str]| -> Vec<Value> { names.iter().map(|name| Value::from(*name)).collect() };
    let three = strings(&[name, written(old.as_deref()), written(new.as_deref())]);
    let made = match kind {
        0 => Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
            .and_then(|message| message.with_body(three)),
        1 => Message::signal("/org/freedesktop/DBus/Other", BUS, NAME_OWNER_CHANGED)
            .and_then(|message| message.with_body(three)),
        2 => Message::signal(BUS_PATH, "org.example.Bus", NAME_OWNER_CHANGED)
            .and_then(|message| message.with_body(three)),
        3 => Message::method_call(BUS_PATH, NAME_OWNER_CHANGED)
            .and_then(|message| message.with_interface(BUS))
            .and_then(|message| message.with_body(three)),
        4 => Message::signal("/org/atomos/Followed", NAME, "Changed")
            .and_then(|message| message.with_body(strings(&[name]))),
        5 => Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
            .and_then(|message| message.with_body(strings(&[name, written(old.as_deref())]))),
        6 => Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED).and_then(|message| {
            message.with_body(vec![
                u32::from(owners).into(),
                u32::from(owners >> 4).into(),
                u32::from(owners & 0x0f).into(),
            ])
        }),
        _ => Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED).and_then(|message| {
            message.with_body(strings(&[
                name,
                written(old.as_deref()),
                written(new.as_deref()),
                "",
            ]))
        }),
    };
    let addressed = made.and_then(|message| {
        if shape & 0x08 == 0 {
            Ok(message)
        } else {
            message.with_destination(FOLLOWER)
        }
    });
    let message = match &sender {
        Some(sender) => addressed.and_then(|message| message.with_sender(sender)),
        None => addressed,
    }
    .expect("every record makes a message");
    Record {
        message,
        change: truly.then_some(new),
    }
}

/// The bus's side of the one connection: authenticated, its `Hello`,
/// `AddMatch` and `GetNameOwner` answered, `before` sent while the last
/// waits and `after` once it is answered with `answer`, and the
/// connection closed. A client that breaks off ends it early.
fn serve(stream: UnixStream, before: &[Message], answer: Option<&str>, after: &[Message]) {
    let mut bus = Bus {
        stream: Uninterrupted::new(stream, PATIENCE),
        incoming: Vec::new(),
        serial: 0,
    };
    let _ = bus.script(before, answer, after);
}

/// The bus of the target's own on one connection.
struct Bus {
    /// Each read bounded by [`PATIENCE`] (§5d rule 38).
    stream: Uninterrupted<UnixStream>,
    incoming: Vec<u8>,
    serial: u32,
}

impl Bus {
    /// The script, `None` where the client broke off.
    fn script(
        &mut self,
        before: &[Message],
        answer: Option<&str>,
        after: &[Message],
    ) -> Option<()> {
        let peer = atomos_syscall::process::getuid().as_raw();
        let mut server = Server::new(Guid::new([0x5a; 16]), peer, true);
        loop {
            let read = self.read()?;
            let received = server.receive(&read).ok()?;
            for reply in &received.replies {
                self.stream
                    .write_all(format!("{reply}\r\n").as_bytes())
                    .ok()?;
            }
            if let Some(begun) = received.begun {
                self.incoming = begun.rest;
                break;
            }
        }
        let hello = self.message()?;
        let welcome = Message::method_return(&hello)
            .and_then(|welcome| welcome.with_sender(BUS))
            .and_then(|welcome| welcome.with_body(vec![FOLLOWER.into()]))
            .ok()?;
        self.send(&welcome)?;
        let added = self.message()?;
        self.send(
            &Message::method_return(&added)
                .and_then(|done| done.with_sender(BUS))
                .ok()?,
        )?;
        let asked = self.message()?;
        for message in before {
            self.send(message)?;
        }
        let answered = match answer {
            Some(owner) => Message::method_return(&asked)
                .and_then(|answered| answered.with_body(vec![owner.into()])),
            None => Message::error(&asked, NAME_HAS_NO_OWNER, "nobody"),
        }
        .and_then(|answered| answered.with_sender(BUS))
        .ok()?;
        self.send(&answered)?;
        for message in after {
            self.send(message)?;
        }
        Some(())
    }

    /// What the socket has now: `None` where the client closed it.
    fn read(&mut self) -> Option<Vec<u8>> {
        let mut chunk = vec![0_u8; 4096];
        let count = self
            .stream
            .read(&mut chunk)
            .ok()
            .filter(|count| *count > 0)?;
        chunk.truncate(count);
        Some(chunk)
    }

    /// The client's next message.
    fn message(&mut self) -> Option<Message> {
        loop {
            if let Some(length) = Message::length(&self.incoming).ok()?
                && self.incoming.len() >= length
            {
                let bytes: Vec<u8> = self.incoming.drain(..length).collect();
                return Message::read(&bytes).ok();
            }
            let more = self.read()?;
            self.incoming.extend(more);
        }
    }

    /// `message` sent, with a serial of the bus's own.
    fn send(&mut self, message: &Message) -> Option<()> {
        self.serial += 1;
        let bytes = message.encode(NonZeroU32::new(self.serial)?).ok()?;
        self.stream.write_all(&bytes).ok()
    }
}

/// What the bus's truth says of a record: whether it is the bus's change
/// of the name, to whom; who owned the name as it came; and after it.
struct Truth {
    change: Option<Option<String>>,
    came_under: Option<String>,
    after: Option<String>,
}

/// `owner` as a bus name.
fn named(owner: Option<&str>) -> Option<BusName> {
    owner.map(|owner| BusName::read(owner).expect("a unique name"))
}

/// One run.
fn exercise(data: &[u8]) {
    let [start, before, records @ ..] = data else {
        return;
    };
    // The bus's truth: who owns the name as each record comes and after
    // it, the records made as the bus sends them, and the answer.
    let mut holder = owner(start % 5);
    let mut messages = Vec::new();
    let mut truths = Vec::new();
    let (records, _) = records.as_chunks::<4>();
    for bytes in records.iter().take(RECORDS) {
        let made = record(*bytes, holder.as_deref());
        let came_under = holder.clone();
        if let Some(new) = &made.change {
            holder.clone_from(new);
        }
        messages.push(made.message);
        truths.push(Truth {
            change: made.change,
            came_under,
            after: holder.clone(),
        });
    }
    let asked = usize::from(*before) % (truths.len() + 1);
    let answer = truths
        .get(asked)
        .map_or_else(|| holder.clone(), |truth| truth.came_under.clone());
    let (listener, address) = listener();
    std::thread::scope(|scope| {
        let answered = answer.clone();
        let bus = scope.spawn(move || {
            let (stream, _) = listener.accept().expect("the follower connects");
            let (sent_before, sent_after) = messages.split_at(asked);
            serve(stream, sent_before, answered.as_deref(), sent_after);
        });
        let mut connection = Connection::open(address, PATIENCE).expect("the bus welcomed it");
        let mut followed = Followed::follow(&mut connection, NAME, PATIENCE).expect("followed");
        assert_eq!(
            followed.owner(),
            named(answer.as_deref()).as_ref(),
            "the answer is the owner"
        );
        for (index, truth) in truths.iter().enumerate() {
            let message = connection
                .receive(PATIENCE)
                .expect("the bus's script read")
                .expect("each record comes");
            let heard = followed.heard(&message);
            let from_holder = truth
                .came_under
                .as_deref()
                .is_some_and(|holder| message.sender().is_some_and(|sender| **sender == *holder));
            let expected = match &truth.change {
                // Before the answer, the bus's changes are past.
                Some(_) if index < asked => Heard::Other,
                Some(new) if *new != truth.came_under => Heard::Owner(named(new.as_deref())),
                Some(_) => Heard::Other,
                None if from_holder => Heard::FromOwner,
                None => Heard::Other,
            };
            assert_eq!(heard, expected, "record {index}: {message:?}");
            let owner = if index < asked { &answer } else { &truth.after };
            assert_eq!(
                followed.owner(),
                named(owner.as_deref()).as_ref(),
                "record {index}"
            );
        }
        bus.join().expect("the bus's script ran");
    });
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("drive_name_follower: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
