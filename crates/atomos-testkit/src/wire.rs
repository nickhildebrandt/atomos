// SPDX-License-Identifier: Apache-2.0

//! The Wayland wire spoken by hand: what a hostile client sends and reads.
//!
//! A test of how the compositor bears a client no library would let a
//! program be -- one that floods, makes objects past every bound, or sends
//! what a well-behaved client never would -- writes its requests itself.
//! A message is its object's id, a word holding its size in bytes above its
//! opcode, and its arguments in words of the machine's byte order; a string
//! is its length with the terminating NUL, then its bytes padded to a word
//! (the Wayland protocol's wire format). Ids a client makes are handed out
//! in order from 2, `wl_display` being 1, and an id is free again once the
//! compositor deleted its object.

use std::io::{self, Read as _};
use std::os::unix::net::UnixStream;

/// `wl_display`'s id, on every connection.
pub const DISPLAY: u32 = 1;

/// One event a client was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The object it is an event of.
    pub object: u32,
    /// Its opcode in that object's interface.
    pub opcode: u16,
    /// Its arguments, as words.
    pub words: Vec<u32>,
}

impl Event {
    /// The string argument whose length is the word at `at`, where the
    /// words hold it whole.
    #[must_use]
    pub fn string(&self, at: usize) -> Option<String> {
        let length = usize::try_from(*self.words.get(at)?).ok()?;
        let bytes: Vec<u8> = self
            .words
            .get(at + 1..)?
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect();
        let text = bytes.get(..length.checked_sub(1)?)?;
        String::from_utf8(text.to_vec()).ok()
    }
}

/// A request to `object`, its opcode `opcode`, its arguments `words`.
///
/// # Panics
///
/// When the message would be longer than the wire's 16 bits of size can
/// say: a test's own mistake.
#[must_use]
pub fn message(object: u32, opcode: u16, words: &[u32]) -> Vec<u8> {
    let size = u16::try_from(8 + 4 * words.len()).expect("a message the wire can carry");
    let mut bytes = Vec::with_capacity(usize::from(size));
    bytes.extend_from_slice(&object.to_ne_bytes());
    bytes.extend_from_slice(&((u32::from(size) << 16) | u32::from(opcode)).to_ne_bytes());
    for word in words {
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    bytes
}

/// A string argument, as words: its length with the NUL, then its bytes,
/// padded to a word. Bytes, not text: the wire carries any but NUL, and a
/// hostile client sends what no text is.
///
/// # Panics
///
/// When the text is longer than a word can count: a test's own mistake.
#[must_use]
pub fn string(text: &[u8]) -> Vec<u32> {
    let mut bytes = text.to_vec();
    bytes.push(0);
    let length = u32::try_from(bytes.len()).expect("a string a word can count");
    bytes.resize(bytes.len().div_ceil(4) * 4, 0);
    std::iter::once(length).chain(words(&bytes)).collect()
}

/// `wl_display.get_registry`, the registry given the id `registry`.
#[must_use]
pub fn get_registry(registry: u32) -> Vec<u8> {
    message(DISPLAY, 1, &[registry])
}

/// `wl_registry.bind` on the registry `registry`: the global `name`,
/// `interface` at `version`, as the object `id`.
#[must_use]
pub fn bind(registry: u32, name: u32, interface: &str, version: u32, id: u32) -> Vec<u8> {
    let mut words = vec![name];
    words.extend(string(interface.as_bytes()));
    words.extend([version, id]);
    message(registry, 0, &words)
}

/// `wl_display.sync`, its callback given the id `callback`.
#[must_use]
pub fn sync(callback: u32) -> Vec<u8> {
    message(DISPLAY, 0, &[callback])
}

/// The events in `bytes`, in order; a message cut short at the end is
/// left out.
#[must_use]
pub fn events(bytes: &[u8]) -> Vec<Event> {
    let words = words(bytes);
    let mut said = Vec::new();
    let mut rest = words.as_slice();
    while let [object, header, after @ ..] = rest {
        let Some(length) = usize::try_from(header >> 16)
            .ok()
            .and_then(|size| (size / 4).checked_sub(2))
        else {
            break;
        };
        let Some(arguments) = after.get(..length) else {
            break;
        };
        said.push(Event {
            object: *object,
            opcode: u16::try_from(header & 0xffff).unwrap_or(u16::MAX),
            words: arguments.to_vec(),
        });
        rest = after.get(length..).unwrap_or_default();
    }
    said
}

/// Every event `client` has been sent and not yet read, read without a
/// wait: what was there when nothing more was, or when the connection
/// ended -- closed, or reset by a compositor that closed it with requests
/// unread.
///
/// # Errors
///
/// When the socket cannot be made non-blocking and back.
pub fn read_events(client: &mut UnixStream) -> Result<Vec<Event>, io::Error> {
    client.set_nonblocking(true)?;
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    while let Ok(read @ 1..) = client.read(&mut buffer) {
        bytes.extend_from_slice(buffer.get(..read).unwrap_or_default());
    }
    client.set_nonblocking(false)?;
    Ok(events(&bytes))
}

/// The `wl_display.error` among `events`: its code and its message.
#[must_use]
pub fn error(events: &[Event]) -> Option<(u32, String)> {
    events
        .iter()
        .find(|event| (event.object, event.opcode) == (DISPLAY, 0))
        .and_then(|event| Some((*event.words.get(1)?, event.string(2)?)))
}

/// The globals the registry `registry` announced among `events`: each name,
/// interface and version.
#[must_use]
pub fn globals(events: &[Event], registry: u32) -> Vec<(u32, String, u32)> {
    events
        .iter()
        .filter(|event| (event.object, event.opcode) == (registry, 0))
        .filter_map(|event| {
            let interface = event.string(1)?;
            let after = 2 + event.words.get(1)?.div_ceil(4);
            let version = *event.words.get(usize::try_from(after).ok()?)?;
            Some((*event.words.first()?, interface, version))
        })
        .collect()
}

/// `bytes` as words of the machine's byte order, a last part word left out.
fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_ne_bytes(*word))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    use super::{
        Event, bind, error, events, get_registry, globals, message, read_events, string, sync,
    };

    /// `bytes` read back as words.
    fn words(bytes: &[u8]) -> Vec<u32> {
        super::words(bytes)
    }

    #[test]
    fn a_message_is_its_object_its_size_above_its_opcode_and_its_words() {
        assert_eq!(words(&message(3, 1, &[7, 8])), [3, (16 << 16) | 1, 7, 8]);
        assert_eq!(words(&sync(2)), [1, (12 << 16), 2]);
        assert_eq!(words(&get_registry(2)), [1, (12 << 16) | 1, 2]);
    }

    #[test]
    fn a_string_is_its_length_with_the_nul_then_its_padded_bytes() {
        let said = string(b"wl_seat");
        assert_eq!(said[0], 8);
        assert_eq!(said.len(), 3);
        let bytes: Vec<u8> = said[1..]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect();
        assert_eq!(bytes, b"wl_seat\0");
        // An empty one is its NUL alone, in a word.
        assert_eq!(string(b"")[0], 1);
        assert_eq!(string(b"").len(), 2);
    }

    #[test]
    fn a_bind_names_its_global_interface_version_and_id() {
        let mut expected = vec![2, (40 << 16), 5];
        expected.extend(string(b"wl_compositor"));
        expected.extend([6, 3]);
        assert_eq!(words(&bind(2, 5, "wl_compositor", 6, 3)), expected);
    }

    #[test]
    fn events_are_read_in_order_and_a_cut_one_is_left_out() {
        let mut bytes = message(1, 0, &[1, 3]);
        bytes.extend(message(9, 2, &[]));
        let mut cut = message(4, 0, &[5, 6]);
        cut.truncate(12);
        bytes.extend(&cut);
        assert_eq!(
            events(&bytes),
            [
                Event {
                    object: 1,
                    opcode: 0,
                    words: vec![1, 3]
                },
                Event {
                    object: 9,
                    opcode: 2,
                    words: Vec::new()
                },
            ]
        );
        // A size below a header's own says no message.
        let mut wrong = 1_u32.to_ne_bytes().to_vec();
        wrong.extend((4_u32 << 16).to_ne_bytes());
        assert_eq!(events(&wrong), []);
    }

    #[test]
    fn a_display_error_and_the_globals_announced_are_read_back() {
        let mut words = vec![1, 2];
        words.extend(string(b"the client holds too much"));
        let mut announced = vec![2];
        announced.extend(string(b"wl_output"));
        announced.push(4);
        let said = events(
            &[
                message(2, 0, &announced),
                message(1, 0, &words),
                message(2, 1, &[2]),
            ]
            .concat(),
        );
        assert_eq!(
            error(&said),
            Some((2, "the client holds too much".to_owned()))
        );
        assert_eq!(globals(&said, 2), [(2, "wl_output".to_owned(), 4)]);
        assert_eq!(error(&said[..1]), None);
        // A string whose length runs past its event is no string.
        let short = Event {
            object: 1,
            opcode: 0,
            words: vec![0, 2, 40],
        };
        assert_eq!(short.string(2), None);
        assert_eq!(short.string(9), None);
    }

    #[test]
    fn what_a_client_was_sent_is_read_without_a_wait_to_the_end() {
        let (mut ours, mut theirs) = UnixStream::pair().expect("a pair");
        assert_eq!(read_events(&mut ours).expect("read"), []);
        theirs.write_all(&sync(2)).expect("written");
        assert_eq!(
            read_events(&mut ours).expect("read"),
            [Event {
                object: 1,
                opcode: 0,
                words: vec![2]
            }]
        );
        theirs.write_all(&message(5, 1, &[])).expect("written");
        drop(theirs);
        assert_eq!(read_events(&mut ours).expect("read").len(), 1);
        assert_eq!(read_events(&mut ours).expect("read"), []);
    }
}
