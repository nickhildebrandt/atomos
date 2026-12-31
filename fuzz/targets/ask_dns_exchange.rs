// SPDX-License-Identifier: Apache-2.0

//! One exchange with a server over a stream (§7: every parser boundary),
//! by `atomos_dns_exchange::ask_on`: the answer DNS over TLS and the
//! dynamic DNS client's update take from a server, each message after its
//! two octets of length (RFC 1035 section 4.2.2, RFC 7858). Anybody at the
//! other end may send it.
//!
//! The first byte chooses what was asked -- a question, or an update of a
//! zone -- and the rest is what the stream gave back. The exchange ends in
//! an answer or a refusal, never a panic; and an answer it takes is the
//! one to what was asked: its id and the response bit, and the question
//! asked -- or none, where the reply's whole response code is one of a
//! server that could not read the query (FORMERR, NOTIMP, BADVERS) or it
//! answers the update, and then no record in its answer and authority
//! sections (RFC 5452 section 9.1, RFC 2136 section 3.8, RFC 6891 section
//! 6.1.3).
//!
//! Checksums: none.

use std::io::{Cursor, Read, Write};

use atomos_dns::edns::{self, RCODE_BADVERS};
use atomos_dns::message::{
    self, CLASS_IN, Flag, Flags, Message, OPCODE_UPDATE, Question, RCODE_FORMERR, RCODE_NOTIMP,
    TYPE_A, TYPE_SOA,
};

/// The id of what is asked.
const ID: u16 = 39;

/// A stream whose reads are the fuzzer's bytes and whose writes go
/// nowhere: the server at the other end.
struct Server<'a> {
    sent: Cursor<&'a [u8]>,
}

impl Read for Server<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.sent.read(buffer)
    }
}

impl Write for Server<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What is asked: `Time.Example`'s address, or, as an update, the zone
/// `Example`'s.
fn asked(update: bool) -> Message {
    let (flags, kind, name) = if update {
        (
            Flags::default().with_opcode(OPCODE_UPDATE),
            TYPE_SOA,
            "Example",
        )
    } else {
        (
            Flags::default().with(Flag::RecursionDesired, true),
            TYPE_A,
            "Time.Example",
        )
    };
    Message {
        id: ID,
        flags,
        questions: vec![Question {
            name: name.parse().expect("a name"),
            kind,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
}

/// One run: the first byte what was asked, the rest the server's stream.
fn exercise(data: &[u8]) {
    let Some((&which, sent)) = data.split_first() else {
        return;
    };
    let update = which % 2 == 1;
    let asked = asked(update);
    let query = asked.bytes().expect("a query");
    let mut server = Server {
        sent: Cursor::new(sent),
    };
    let Ok(answer) = atomos_dns_exchange::ask_on(&mut server, &query) else {
        return;
    };
    let taken = &answer.message;
    assert_eq!(taken.id, ID, "the id asked");
    assert!(taken.flags.has(Flag::Response), "a response");
    assert_eq!(
        message::read(&answer.bytes).as_ref(),
        Ok(taken),
        "the bytes it was read from"
    );
    if taken.questions != asked.questions {
        assert!(taken.questions.is_empty(), "the question asked, or none");
        assert!(
            taken.answers.is_empty() && taken.authorities.is_empty(),
            "a reply of no question holds no record"
        );
        let code = edns::response_code(taken);
        assert!(
            update
                || code == u16::from(RCODE_FORMERR)
                || code == u16::from(RCODE_NOTIMP)
                || code == RCODE_BADVERS,
            "no question only where the query could not be read: {code}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
