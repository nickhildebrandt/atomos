// SPDX-License-Identifier: Apache-2.0

//! The guest's own programs of the store-key claim
//! (`tests/qemu/store_handed.rs`), one file with the standard library
//! alone, built by the test with `rustc` and written onto the machine:
//!
//! - `greeter <socket> <logins> <replies>`: the login screen, run in its
//!   unit, `atomos-greeter.service`. Each line written to the pipe
//!   `logins` is one login: the account, and the answers after it,
//!   separated by tabs. It is spoken to the login daemon at `socket` over
//!   Varlink, on a connection of its own -- `Begin` for the account, then
//!   `Answer` with each answer -- and each reply the daemon gave written to
//!   the pipe `replies` as a line of its own, the pipe closed after the
//!   last.
//! - `store <uid>`: a person's store, as its unit runs it: listening at
//!   `/run/atomos-credentials-store/<uid>/key`, it says systemd it is ready
//!   (`READY=1`) once it listens; each connection that hands it the byte
//!   the login daemon sends beside a key is answered with the byte that
//!   says it took it, and said on standard output.
//! - `idle`: a store that never listens: ready at once, and nothing after.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::ExitCode;

/// What the login daemon sends beside a person's key
/// (`atomos_login::store_key::HANDING`).
const HANDING_BYTE: u8 = b'S';

/// What a store answers once it took the key
/// (`atomos_login::store_key::TAKEN`).
const TAKEN_BYTE: u8 = b'T';

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let ran = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["greeter", socket, logins, replies] => greeter_logins(socket, logins, replies),
        ["store", uid] => store_listening(uid),
        ["idle"] => idle_store(),
        _ => {
            eprintln!("usage: guest greeter <socket> <logins> <replies> | store <uid> | idle");
            return ExitCode::from(2);
        }
    };
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("guest: {}", io_said(&error));
            ExitCode::FAILURE
        }
    }
}

/// An error of the standard library's, said by its kind and the number the
/// kernel gave, where it gave one.
fn io_said(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(number) => format!("{:?} (errno {number})", error.kind()),
        None => format!("{:?}", error.kind()),
    }
}

/// The login screen: each login read from `logins` spoken to the daemon at
/// `socket`, its replies written to `replies`, until the machine stops it.
fn greeter_logins(socket: &str, logins: &str, replies: &str) -> std::io::Result<()> {
    loop {
        let read = BufReader::new(std::fs::File::open(logins)?);
        for line in read.lines() {
            let line = line?;
            let mut fields = line.split('\t');
            let Some(account) = fields.next() else {
                continue;
            };
            let said = one_login(socket, account, fields)?;
            let mut out = std::fs::OpenOptions::new().write(true).open(replies)?;
            for reply in said {
                writeln!(out, "REPLY {reply}")?;
            }
        }
    }
}

/// One login of `account` on a connection of its own: `Begin`, then
/// `Answer` with each of `answers`; each reply as the daemon wrote it.
fn one_login<'a>(
    socket: &str,
    account: &str,
    answers: impl Iterator<Item = &'a str>,
) -> std::io::Result<Vec<String>> {
    let stream = UnixStream::connect(socket)?;
    let mut read = BufReader::new(stream.try_clone()?);
    let mut stream = stream;
    let mut said = Vec::new();
    let begin = format!(
        "{{\"method\":\"de.ts13.atomos.Login.Begin\",\"parameters\":{{\"account\":{}}}}}",
        json_string(account)
    );
    for call in std::iter::once(begin).chain(answers.map(|answer| {
        format!(
            "{{\"method\":\"de.ts13.atomos.Login.Answer\",\"parameters\":{{\"answer\":{}}}}}",
            json_string(answer)
        )
    })) {
        stream.write_all(call.as_bytes())?;
        stream.write_all(&[0])?;
        let mut reply = Vec::new();
        read.read_until(0, &mut reply)?;
        if reply.pop() != Some(0) {
            said.push("the daemon closed the connection".to_owned());
            break;
        }
        said.push(String::from_utf8_lossy(&reply).into_owned());
    }
    Ok(said)
}

/// `text` as a JSON string.
fn json_string(text: &str) -> String {
    let mut quoted = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                quoted.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

/// `READY=1` said to systemd at `$NOTIFY_SOCKET`: a path, or a name in the
/// abstract namespace where it begins with `@`.
fn ready() -> std::io::Result<()> {
    use std::os::linux::net::SocketAddrExt as _;
    let Some(place) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let place = place.to_string_lossy().into_owned();
    let address = match place.strip_prefix('@') {
        Some(name) => std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?,
        None => std::os::unix::net::SocketAddr::from_pathname(&place)?,
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

/// The store of `uid`: listening at its place, ready, and each hand-over
/// answered and said.
fn store_listening(uid: &str) -> std::io::Result<()> {
    let place = format!("/run/atomos-credentials-store/{uid}/key");
    let listener = UnixListener::bind(&place)?;
    ready()?;
    for connection in listener.incoming() {
        let mut connection = connection?;
        let mut handing = [0_u8; 1];
        connection.read_exact(&mut handing)?;
        if handing == [HANDING_BYTE] {
            connection.write_all(&[TAKEN_BYTE])?;
            println!("STORE taken by the store of {uid} at {place}");
        } else {
            println!("STORE handed {handing:?}, not a key");
        }
    }
    Ok(())
}

/// A store that never listens: ready, and parked until it is stopped.
fn idle_store() -> std::io::Result<()> {
    ready()?;
    loop {
        std::thread::park();
    }
}
