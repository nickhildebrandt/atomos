// SPDX-License-Identifier: Apache-2.0

//! A provider's side: one connection answered, as systemd accepts it for a
//! provider's socket and starts an instance of its service for it
//! (`Accept=yes`), the connection the instance's standard input and output.
//! The calls a reader makes -- `Describe`, `List`, and the service
//! interface's `GetInfo` and `GetInterfaceDescription` (`varlinkctl
//! introspect`) -- are answered until it ends the connection; the families
//! made once, at the first call that needs them, so that a reading's
//! `Describe` and `List` say the same.

use std::io::{BufRead, Write};

use atomos_json::{Map, Value};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::family::Family;
use crate::wire::{DEFINITION, DESCRIBE, INTERFACE, LIST, described, listed, replies};

/// The longest call a provider reads, in bytes: a reader's calls carry no
/// parameter.
pub const CALL: usize = 4096;

/// The error a provider answers where its families could not be made: as
/// systemd's providers answer an errno.
pub const SYSTEM: &str = "io.systemd.System";

atomos_error::error! {
    /// Why a connection ended other than by its reader.
    #[derive(Debug)]
    pub enum Error {
        /// Its stream failed.
        #[error("the connection failed")]
        Io(#[from] std::io::Error),
        /// A call longer than [`CALL`].
        #[error("a call is longer than {CALL} bytes")]
        Long,
        /// A message that is no call.
        #[error("a message is no call")]
        Message(#[from] atomos_varlink::message::Error),
        /// A reply where a call was awaited.
        #[error("a reply came where a call was awaited")]
        Unexpected,
    }
}

impl atomos_error::Sided for Error {
    /// The reader's for what it sent -- a call too long, a message that is
    /// none, a reply out of turn -- and for its stream where it ended the
    /// connection under it or left a call cut; the provider's own where its
    /// stream failed otherwise.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::Io(failed) => atomos_error::Side::of_stream(failed),
            Self::Long | Self::Message(_) | Self::Unexpected => atomos_error::Side::Peer,
        }
    }
}

/// The next call of `input`, read to its NUL; none where the reader ended
/// the connection.
fn call(input: &mut dyn BufRead) -> Result<Option<Call>, Error> {
    let mut bytes = Vec::new();
    let read = std::io::Read::take(&mut *input, (CALL + 1) as u64).read_until(0, &mut bytes)?;
    if read == 0 {
        return Ok(None);
    }
    if bytes.pop() != Some(0) {
        return Err(if bytes.len() >= CALL {
            Error::Long
        } else {
            Error::Io(std::io::ErrorKind::UnexpectedEof.into())
        });
    }
    match atomos_varlink::message::read(&bytes)? {
        Message::Call(call) => Ok(Some(call)),
        Message::Reply(_) => Err(Error::Unexpected),
    }
}

/// Answers the connection of `input` and `output` as the provider `product`,
/// its families made by `families` -- where they cannot be, `SYSTEM` with
/// the errno, as systemd's providers answer one.
///
/// # Errors
///
/// [`Error`], where the connection fails or carries what is no call; the
/// instance then ends, and the reader sees the connection end.
pub fn serve(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    product: &str,
    families: &mut dyn FnMut() -> Result<Vec<Family>, std::io::Error>,
) -> Result<(), Error> {
    let info = Info::of(product, &[DEFINITION]);
    let mut made: Option<Result<Vec<Family>, i32>> = None;
    while let Some(call) = call(input)? {
        let answers = if let Some(reply) = info.answer(&call) {
            vec![reply]
        } else if call.method == LIST || call.method == DESCRIBE {
            if !call.more {
                vec![Failure::ExpectedMore.reply()]
            } else if let Some(parameter) = call.parameters.keys().next() {
                vec![Failure::InvalidParameter(parameter.clone()).reply()]
            } else {
                let made = made.get_or_insert_with(|| {
                    families().map_err(|error| error.raw_os_error().unwrap_or(5))
                });
                match made {
                    Ok(families) if call.method == LIST => replies(listed(families)),
                    Ok(families) => replies(described(families)),
                    Err(errno) => {
                        let mut parameters = Map::new();
                        parameters.insert("errno".to_owned(), Value::from(*errno));
                        vec![Reply::failed(SYSTEM, parameters)]
                    }
                }
            }
        } else if call.method.starts_with(INTERFACE)
            && call
                .method
                .get(INTERFACE.len()..)
                .is_some_and(|rest| rest.starts_with('.'))
        {
            vec![Failure::MethodNotFound(call.method.clone()).reply()]
        } else {
            let interface = call
                .method
                .rsplit_once('.')
                .map_or(call.method.as_str(), |(interface, _)| interface);
            vec![Failure::InterfaceNotFound(interface.to_owned()).reply()]
        };
        if call.oneway {
            continue;
        }
        for answer in answers {
            output.write_all(&answer.json())?;
            output.write_all(&[0])?;
        }
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufReader, Write as _};
    use std::os::unix::net::UnixStream;

    use atomos_error::{Side, Sided as _};
    use atomos_json::{Map, Value, json};
    use atomos_varlink::message::{Call, Message, Reply};

    use super::{CALL, Error, SYSTEM, serve};
    use crate::family::{Family, Number, Subject};
    use crate::metric_name;
    use crate::wire::{DESCRIBE, DESCRIPTION, LIST, NO_SUCH_METRIC, Replies, read};

    fn calls(calls: &[Call]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for call in calls {
            bytes.extend(call.json());
            bytes.push(0);
        }
        bytes
    }

    fn more(method: &str) -> Call {
        let mut call = Call::new(method, Map::new());
        call.more = true;
        call
    }

    fn answered(bytes: &[u8]) -> Vec<Reply> {
        bytes
            .split(|byte| *byte == 0)
            .filter(|message| !message.is_empty())
            .map(|message| match atomos_varlink::message::read(message) {
                Ok(Message::Reply(reply)) => reply,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "a provider's maker of families, which may fail"
    )]
    fn families() -> Result<Vec<Family>, std::io::Error> {
        Ok(vec![Family::gauge(
            metric_name!("Example", "Up"),
            "Whether it is up",
            BTreeMap::from([(Subject::default(), Number::from(true))]),
        )])
    }

    /// A reading's two calls answered on one connection, read back as the
    /// families made -- made once.
    #[test]
    fn a_reading_is_answered_with_the_families_made_once() {
        let mut made = 0;
        let mut output = Vec::new();
        let input = calls(&[more(DESCRIBE), more(LIST)]);
        let served = serve(
            &mut input.as_slice(),
            &mut output,
            "atomos-example",
            &mut || {
                made += 1;
                families()
            },
        );
        assert!(served.is_ok(), "{served:?}");
        assert_eq!(made, 1);
        let answers = answered(&output);
        let (mut describe, mut list) = (Replies::default(), Replies::default());
        let mut answers = answers.into_iter();
        while !describe.ended {
            let reply = answers.next().unwrap_or_default();
            assert!(describe.took(reply).is_ok());
        }
        for reply in answers {
            assert!(list.took(reply).is_ok());
        }
        assert_eq!(
            read(
                "de.ts13.atomos.Example",
                &describe.parameters,
                &list.parameters
            )
            .map(|read| read.families),
            families().map_err(|_| unreachable!("the test's families are made without an error"))
        );
    }

    /// The service interface's calls, as `varlinkctl introspect` asks them,
    /// answered with systemd 263's description of the interface.
    #[test]
    fn the_interface_is_described_as_systemd_describes_it() {
        let mut output = Vec::new();
        let mut asked = Call::new(
            "org.varlink.service.GetInterfaceDescription",
            atomos_json::from_value(json!({"interface": "io.systemd.Metrics"})).unwrap_or_default(),
        );
        asked.more = false;
        let input = calls(&[Call::new("org.varlink.service.GetInfo", Map::new()), asked]);
        assert!(
            serve(
                &mut input.as_slice(),
                &mut output,
                "atomos-example",
                &mut families
            )
            .is_ok()
        );
        let answers = answered(&output);
        assert_eq!(answers[0].parameters["product"], "atomos-example");
        assert_eq!(answers[0].parameters["vendor"], "atomos");
        assert_eq!(answers[0].parameters["version"], atomos_version::STATED);
        assert_eq!(answers[0].parameters["url"], "https://atomos.ts13.de");
        assert_eq!(
            answers[1].parameters["description"],
            Value::from(DESCRIPTION)
        );
    }

    /// Calls a provider refuses, each with the protocol's error; a family
    /// that could not be made answered with the errno; a oneway call
    /// unanswered.
    #[test]
    fn calls_a_provider_refuses_are_answered_with_their_error() {
        let mut once = Call::new(LIST, Map::new());
        once.more = false;
        let mut parametered = more(DESCRIBE);
        parametered
            .parameters
            .insert("name".to_owned(), Value::from("x"));
        let mut oneway = more(LIST);
        oneway.oneway = true;
        let input = calls(&[
            once,
            parametered,
            Call::new("io.systemd.Metrics.Reset", Map::new()),
            Call::new("de.ts13.atomos.Other.Get", Map::new()),
            oneway,
            more(LIST),
        ]);
        let mut output = Vec::new();
        let served = serve(
            &mut input.as_slice(),
            &mut output,
            "atomos-example",
            &mut || Err(std::io::Error::from_raw_os_error(13)),
        );
        assert!(served.is_ok(), "{served:?}");
        let errors: Vec<(Option<String>, Map<String, Value>)> = answered(&output)
            .into_iter()
            .map(|reply| (reply.error, reply.parameters))
            .collect();
        assert_eq!(
            errors,
            [
                (
                    Some("org.varlink.service.ExpectedMore".to_owned()),
                    Map::new()
                ),
                (
                    Some("org.varlink.service.InvalidParameter".to_owned()),
                    atomos_json::from_value(json!({"parameter": "name"})).unwrap_or_default()
                ),
                (
                    Some("org.varlink.service.MethodNotFound".to_owned()),
                    atomos_json::from_value(json!({"method": "io.systemd.Metrics.Reset"}))
                        .unwrap_or_default()
                ),
                (
                    Some("org.varlink.service.InterfaceNotFound".to_owned()),
                    atomos_json::from_value(json!({"interface": "de.ts13.atomos.Other"}))
                        .unwrap_or_default()
                ),
                (
                    Some(SYSTEM.to_owned()),
                    atomos_json::from_value(json!({"errno": 13})).unwrap_or_default()
                ),
            ]
        );
        // A provider with nothing to say: NoSuchMetric alone.
        let mut output = Vec::new();
        let input = calls(&[more(LIST)]);
        assert!(
            serve(
                &mut input.as_slice(),
                &mut output,
                "atomos-example",
                &mut || Ok(Vec::new())
            )
            .is_ok()
        );
        assert_eq!(answered(&output)[0].error.as_deref(), Some(NO_SUCH_METRIC));
    }

    /// What is no call ends the connection, with why: a call past its
    /// bound, one cut off, a reply, no JSON.
    #[test]
    fn what_is_no_call_ends_the_connection() {
        let long = vec![b' '; CALL + 1];
        let reply = {
            let mut bytes = Reply::new(Map::new()).json();
            bytes.push(0);
            bytes
        };
        for (input, ended) in [
            (long, "a call is longer than 4096 bytes"),
            (b"{\"method\":\"io.a.B\"}".to_vec(), "the connection failed"),
            (reply, "a reply came where a call was awaited"),
            (b"nothing\0".to_vec(), "a message is no call"),
        ] {
            let mut output = Vec::new();
            let served = serve(
                &mut input.as_slice(),
                &mut output,
                "atomos-example",
                &mut families,
            );
            assert!(
                matches!(&served, Err(error) if error.to_string() == ended),
                "{served:?}"
            );
            assert_eq!(output, Vec::<u8>::new());
        }
        assert!(matches!(
            serve(
                &mut [].as_slice(),
                &mut Vec::new(),
                "atomos-example",
                &mut families
            ),
            Ok(())
        ));
    }

    /// What a reader sends or leaves unsent ends the connection on the
    /// reader's side -- a call cut, a call too long, garbage, a reply, the
    /// connection ended under an answer, each over a real connection as
    /// the kernel fails it -- and a descriptor the provider cannot write
    /// to on the provider's own (CONTRIBUTING §6).
    #[test]
    fn what_a_reader_sends_is_its_own_side_and_a_stream_that_fails_the_provider_s() {
        let mut long = vec![b' '; CALL + 1];
        long.push(0);
        let reply = {
            let mut bytes = Reply::default().json();
            bytes.push(0);
            bytes
        };
        let asked = calls(&[more(LIST)]);
        // Each sent by a reader that hangs up after it: the last asks
        // properly and is gone before its answer.
        for sent in [&b"{\"method\":"[..], &long, b"garbage\0", &reply, &asked] {
            let (ours, mut theirs) = UnixStream::pair().expect("a pair");
            theirs.write_all(sent).expect("sent");
            drop(theirs);
            let mut input = BufReader::new(ours.try_clone().expect("cloned"));
            let served = serve(&mut input, &mut &ours, "atomos-example", &mut families);
            let Err(ended) = served else {
                panic!("served what is no call: {sent:?}")
            };
            assert_eq!(ended.side(), Side::Peer, "{}", atomos_error::said(&ended));
        }
        // A descriptor opened only to read, the kernel's EBADF.
        let unwritable = std::fs::File::open("/dev/null").expect("opened");
        let served = serve(
            &mut &asked[..],
            &mut &unwritable,
            "atomos-example",
            &mut families,
        );
        let Err(ended) = served else {
            panic!("answered onto a descriptor opened to read")
        };
        assert!(
            matches!(ended, Error::Io(_)),
            "{}",
            atomos_error::said(&ended)
        );
        assert_eq!(ended.side(), Side::Own, "{}", atomos_error::said(&ended));
    }
}
