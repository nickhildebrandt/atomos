// SPDX-License-Identifier: Apache-2.0

//! A provider's families kept between its runs: the replies it would
//! answer a reading with -- `Describe`'s, then `List`'s, each message
//! ended by its NUL as on the wire ([`crate::wire`]) -- in one file of the
//! provider's own, which its instance reads back with the reader every
//! reading is read with. For a program whose families are known only while
//! it runs, and answered after it ended: the firewall's sets, as they were
//! loaded (decision 0092).

use atomos_varlink::message::Message;

use crate::family::Family;
use crate::wire::{Problem, Read, Replies, described, listed, read as read_replies, replies};

atomos_error::error! {
    /// Why a record is none.
    #[derive(Debug)]
    pub enum Error {
        /// A message that is no reply.
        #[error("a message is no reply")]
        Message(#[from] atomos_varlink::message::Error),
        /// A call where a reply is kept.
        #[error("a call is kept where a reply is")]
        Call,
        /// It ends before its last reply, or past it.
        #[error("it ends before its last reply, or holds more past it")]
        Unended,
        /// Its replies are no reading: why.
        #[error(transparent)]
        Problem(#[from] Problem),
    }
}

/// `families` as their record.
#[must_use]
pub fn written(families: &[Family]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for reply in replies(described(families))
        .into_iter()
        .chain(replies(listed(families)))
    {
        bytes.extend(reply.json());
        bytes.push(0);
    }
    bytes
}

/// The families of the provider of `interface` that `bytes` keeps.
///
/// # Errors
///
/// [`Error`], at the first message that is not the record's.
pub fn read(interface: &str, bytes: &[u8]) -> Result<Read, Error> {
    let Some(kept) = bytes.strip_suffix(&[0]) else {
        return Err(Error::Unended);
    };
    let (mut describe, mut list) = (Replies::default(), Replies::default());
    for message in kept.split(|byte| *byte == 0) {
        let Message::Reply(reply) = atomos_varlink::message::read(message)? else {
            return Err(Error::Call);
        };
        if describe.ended {
            list.took(reply)?;
        } else {
            describe.took(reply)?;
        }
    }
    if !list.ended {
        return Err(Error::Unended);
    }
    Ok(read_replies(
        interface,
        &describe.parameters,
        &list.parameters,
    )?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Error, read, written};
    use crate::family::{Family, Number, Subject};
    use crate::metric_name;
    use crate::wire::Problem;

    fn families() -> Vec<Family> {
        vec![Family::gauge(
            metric_name!("Example", "Loaded"),
            "When it was loaded",
            BTreeMap::from([(Subject::default(), Number::from(1_766_500_000_i64))]),
        )]
    }

    /// A record read back is the families written; none kept reads as none.
    #[test]
    fn a_record_reads_back_as_it_was_written() {
        assert_eq!(
            read("de.ts13.atomos.Example", &written(&families()))
                .map(|read| read.families)
                .ok(),
            Some(families())
        );
        assert_eq!(
            read("de.ts13.atomos.Example", &written(&[]))
                .map(|read| read.families)
                .ok(),
            Some(Vec::new())
        );
    }

    /// Partition of what is no record: cut off, `List`'s replies missing,
    /// holding more past its end, a call, no JSON, another provider's
    /// families.
    #[test]
    fn what_is_no_record_is_refused() {
        let whole = written(&families());
        let mut past = whole.clone();
        past.extend(&whole);
        let mut called =
            atomos_varlink::message::Call::new("io.a.B", atomos_json::Map::new()).json();
        called.push(0);
        // `Describe`'s replies whole, and none of `List`'s.
        let none = written(&[]);
        let describing = &none[..=none.iter().position(|byte| *byte == 0).unwrap_or_default()];
        for (bytes, refused) in [
            (
                describing,
                "it ends before its last reply, or holds more past it",
            ),
            (
                &whole[..whole.len() - 1],
                "it ends before its last reply, or holds more past it",
            ),
            (b"{\0", "a message is no reply"),
            (&past[..], "a reply came after the last one"),
            (&called[..], "a call is kept where a reply is"),
            (b"\0", "a message is no reply"),
            (b"", "it ends before its last reply, or holds more past it"),
        ] {
            let read = read("de.ts13.atomos.Example", bytes);
            assert!(
                matches!(&read, Err(error) if error.to_string() == refused),
                "{read:?}"
            );
        }
        assert!(matches!(
            read("de.ts13.atomos.Other", &whole),
            Err(Error::Problem(Problem::Name { .. }))
        ));
    }
}
