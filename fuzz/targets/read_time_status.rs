// SPDX-License-Identifier: Apache-2.0

//! A reply of the time service's interface, `de.ts13.atomos.Time`'s
//! `Status` or `Watch` (decision 0207), as its one client reads it: any
//! bytes read as a Varlink message, and a reply's parameters as the
//! synchronisation they carry, held to the interface's types and bounds.
//! A synchronisation read is written again as a reply and reads back as
//! itself.

/// One run: the bytes as one message, without its NUL.
fn exercise(data: &[u8]) {
    use atomos_time_interface::Synchronisation;
    use atomos_varlink::message::{Message, read};
    let Ok(Message::Reply(reply)) = read(data) else {
        return;
    };
    if reply.error.is_some() {
        return;
    }
    if let Ok(said) = Synchronisation::replied(&reply.parameters) {
        let written = said.reply(reply.continues).json();
        let Ok(Message::Reply(again)) = read(&written) else {
            panic!("a reply written is no reply read");
        };
        assert_eq!(again.continues, reply.continues);
        assert_eq!(Synchronisation::replied(&again.parameters), Ok(said));
    }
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
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_time_status: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
