// SPDX-License-Identifier: Apache-2.0

//! A call to the login daemon as atomos-login reads it (roadmap M22.16;
//! §7: every parser boundary): what the greeter and a lock screen send
//! over the daemon's socket, a Varlink call of `de.ts13.atomos.Login`. Any bytes
//! are read as a call or refused, never a panic; a call read with an
//! account is the same call when Varlink writes it again; and every reply
//! the daemon writes -- a refusal, `org.varlink.service`'s answer -- is
//! one Varlink reads. Varlink's message itself is `read_varlink_message`'s.
//!
//! Checksums: none.

use atomos_login::protocol::{self, Method, Reply, Unreadable};
use atomos_varlink::message::{self, Message};

/// The reply's frame is one message, a reply, ended by its NUL.
fn readable(reply: Reply) {
    let written = protocol::write(reply);
    let frame = written.expose_secret();
    assert_eq!(frame.last(), Some(&0));
    assert!(matches!(
        message::read(&frame[..frame.len() - 1]),
        Ok(Message::Reply(_))
    ));
}

/// One run: the bytes as one frame, its NUL taken off.
fn exercise(data: &[u8]) {
    match protocol::read(data) {
        Ok(call) => match call.method {
            Method::Begin {
                account: Some(account),
            } => {
                let mut parameters = atomos_json::Map::new();
                parameters.insert("account".to_owned(), account.clone().into());
                let method = format!("{}.Begin", protocol::INTERFACE);
                let frame = message::Call::new(&method, parameters).json();
                let again = protocol::read(&frame).expect("written, read");
                // A method holds a secret answer, so it has no equality:
                // the account read back is the one written.
                let Method::Begin {
                    account: Some(read_back),
                } = again.method
                else {
                    panic!("a Begin written is read as one");
                };
                assert_eq!(read_back, account);
            }
            Method::Service(reply) => readable(Reply::Varlink(reply)),
            _ => {}
        },
        Err(Unreadable::Refused(failure)) => readable(Reply::Varlink(failure.into_reply())),
        Err(Unreadable::Malformed) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
