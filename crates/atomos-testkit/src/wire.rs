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
//! compositor deleted its object. A client that hears its compositor out,
//! read after read, holds what it heard to how the compositor ended it
//! ([`Hearing`]): the fuzz targets of the server's wire and of the
//! compositor's clients judge every answer so.

use std::io::{self, Read as _};
use std::os::unix::net::UnixStream;

use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{RecvFlags, recvmsg};
use atomos_syscall_process::Errno;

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

/// The longest message the wire carries, in bytes: libwayland's
/// `WL_MAX_MESSAGE_SIZE`, which a peer's buffer holds whole.
pub const LONGEST: usize = 4096;

/// The most bytes of words a `wl_display.error` carries: libwayland's
/// buffer of 128, less its NUL (`wl_resource_post_error_vargs`).
pub const ERROR_BYTES: usize = 127;

/// A client's end of its connection, heard as the compositor's events
/// come, read after read, and held to what the compositor did to the
/// client: each event framed whole, in words, within [`LONGEST`]; nothing
/// after a `wl_display.error`; the connection's end once the compositor
/// closed its side.
#[derive(Debug, Default)]
pub struct Hearing {
    /// What was read and makes no whole event yet.
    partial: Vec<u8>,
    /// The `wl_display.error` heard.
    error: Option<Event>,
    /// Whether the connection's end was read.
    ended: bool,
}

impl Hearing {
    /// What `client`, a client's end, is heard to hold, taken off its
    /// socket without a wait -- the descriptors beside it closed --, and
    /// the events that made whole, in order. Named for the socket it
    /// drains, not for a reader of bytes given it (§5d rule 17).
    ///
    /// # Panics
    ///
    /// Where the socket fails other than by its end -- closed, or reset by
    /// a compositor that closed it with requests unread (`unix(7)`) --, and
    /// where an event is framed in fewer bytes than its header, in more
    /// than [`LONGEST`] or in no whole number of words, or follows a
    /// `wl_display.error`: what no compositor sends.
    pub fn hear(&mut self, client: &UnixStream) -> Vec<Event> {
        let mut buffer = [0_u8; LONGEST];
        while !self.ended {
            match retry_on_intr(|| recvmsg(client, &mut buffer, RecvFlags::DONTWAIT)) {
                Ok(received) if received.length == 0 => self.ended = true,
                Ok(received) => self
                    .partial
                    .extend_from_slice(buffer.get(..received.length).unwrap_or_default()),
                Err(Errno::AGAIN) => break,
                Err(Errno::CONNRESET) => self.ended = true,
                Err(errno) => panic!("the client's end failed: {errno:?}"),
            }
        }
        let mut whole = Vec::new();
        loop {
            let head = words(self.partial.get(..8).unwrap_or_default());
            let [object, header] = head[..] else {
                break;
            };
            let size = usize::try_from(header >> 16).unwrap_or(usize::MAX);
            assert!(
                (8..=LONGEST).contains(&size) && size.is_multiple_of(4),
                "an event of {object} framed in {size} bytes"
            );
            let Some(frame) = self.partial.get(8..size) else {
                break;
            };
            assert!(
                self.error.is_none(),
                "an event of {object} after wl_display.error"
            );
            let event = Event {
                object,
                opcode: u16::try_from(header & 0xffff).unwrap_or(u16::MAX),
                words: words(frame),
            };
            self.partial.drain(..size);
            if (event.object, event.opcode) == (DISPLAY, 0) {
                self.error = Some(event.clone());
            }
            whole.push(event);
        }
        whole
    }

    /// Whether the connection's end was read.
    #[must_use]
    pub const fn is_ended(&self) -> bool {
        self.ended
    }

    /// The bytes read that make no whole event.
    #[must_use]
    pub fn partial(&self) -> &[u8] {
        &self.partial
    }

    /// The `wl_display.error` heard: the object it was posted on, its code
    /// and its words; none where none was.
    #[must_use]
    pub fn error(&self) -> Option<(u32, u32, Option<String>)> {
        let error = self.error.as_ref()?;
        Some((*error.words.first()?, *error.words.get(1)?, error.string(2)))
    }

    /// What was heard held to how the compositor ended the client, `told`:
    /// the object, code and words of the protocol error it was ended with,
    /// or none. Told one, the client heard that `wl_display.error`, its
    /// words those told, each NUL a space, cut to as many whole characters
    /// as [`ERROR_BYTES`] hold, as the server bounds them to libwayland's
    /// buffer; told none, it heard none.
    ///
    /// # Panics
    ///
    /// Where what was heard is not that.
    pub fn hold_to(&self, told: Option<(u32, u32, &str)>) {
        let heard = self.error();
        let Some((object, code, words)) = told else {
            assert_eq!(heard, None, "heard wl_display.error, told none");
            return;
        };
        let Some((heard_object, heard_code, said)) = heard else {
            panic!("told {object}, {code}: {words:?}, heard no wl_display.error");
        };
        assert_eq!((heard_object, heard_code), (object, code), "{words:?}");
        let said = said.unwrap_or_else(|| panic!("told {words:?}, heard no words"));
        let whole = words.replace('\0', " ");
        let carried = whole
            .get(..whole.floor_char_boundary(ERROR_BYTES))
            .unwrap_or_default();
        assert_eq!(said, carried, "told {whole:?}");
    }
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
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;

    use super::{
        ERROR_BYTES, Event, Hearing, LONGEST, bind, error, events, get_registry, globals, message,
        read_events, string, sync,
    };
    use crate::timeout::Timeout;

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

    /// A `wl_display.error` on `object`, of `code`, saying `said`.
    fn display_error(object: u32, code: u32, said: &[u8]) -> Vec<u8> {
        let mut words = vec![object, code];
        words.extend(string(said));
        message(1, 0, &words)
    }

    /// What a client's end `ours` heard once the compositor's end sent
    /// `bytes` and was shut: shut, not closed alone, as a process another
    /// test of this binary forks holds a copy of every descriptor until its
    /// exec, and the socket ends only once the last copy is closed.
    fn heard(bytes: &[u8]) -> Hearing {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs.write_all(bytes).expect("written");
        theirs.shutdown(Shutdown::Write).expect("shut");
        drop(theirs);
        let mut hearing = Hearing::default();
        let _events = hearing.hear(&ours);
        hearing
    }

    /// Everything `ours` is heard to hold up to its end, which comes within
    /// [`Timeout::Answer`] -- once every copy of the other end is closed.
    fn heard_to_its_end(hearing: &mut Hearing, ours: &UnixStream) -> Vec<Event> {
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut events = hearing.hear(ours);
        while !hearing.is_ended() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "no end within {:?}",
                Timeout::Answer.duration()
            );
            let mut waited = [PollFd::new(ours, PollFlags::IN | PollFlags::READ_HANG_UP)];
            let _polled = poll(&mut waited, Some(&Timespec::from(left)));
            events.extend(hearing.hear(ours));
        }
        events
    }

    /// Verifies: M0.830. Technique: state transition -- nothing yet, an
    /// event cut across two reads and one whole after it, a
    /// `wl_display.error` of words past what it carries, the end, shut
    /// while a copy of the compositor's end stays open. Oracle:
    /// specification (the wire format; libwayland's bound of an error's
    /// words; `shutdown(2)`).
    #[test]
    fn events_are_heard_whole_across_reads_then_an_error_then_the_end() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let mut hearing = Hearing::default();
        assert_eq!(hearing.hear(&ours), []);
        assert!(!hearing.is_ended());
        let first = message(3, 1, &[7, 8]);
        theirs.write_all(&first[..10]).expect("written");
        assert_eq!(hearing.hear(&ours), []);
        assert_eq!(hearing.partial(), &first[..10]);
        theirs.write_all(&first[10..]).expect("written");
        theirs.write_all(&message(2, 0, &[4])).expect("written");
        assert_eq!(
            hearing.hear(&ours),
            [
                Event {
                    object: 3,
                    opcode: 1,
                    words: vec![7, 8]
                },
                Event {
                    object: 2,
                    opcode: 0,
                    words: vec![4]
                },
            ]
        );
        assert_eq!(hearing.partial(), [0_u8; 0]);
        hearing.hold_to(None);
        let long = "w".repeat(ERROR_BYTES + 9);
        let said = &long[..ERROR_BYTES];
        theirs
            .write_all(&display_error(3, 2, said.as_bytes()))
            .expect("written");
        // A copy of the compositor's end, as a process forked beside the
        // test holds one until its exec: the end is its shutting, which
        // every copy shares, not its closing.
        let forked = theirs.try_clone().expect("a copy");
        theirs.shutdown(Shutdown::Write).expect("shut");
        drop(theirs);
        assert_eq!(hearing.hear(&ours).len(), 1);
        assert!(hearing.is_ended());
        drop(forked);
        assert_eq!(hearing.error(), Some((3, 2, Some(said.to_owned()))));
        hearing.hold_to(Some((3, 2, &long)));
        // The end read, nothing more is heard.
        assert_eq!(hearing.hear(&ours), []);
        // Words with a NUL are heard with a space in its place.
        heard(&display_error(1, 1, b"a b")).hold_to(Some((1, 1, "a\0b")));
    }

    /// Verifies: M0.830. Technique: decision table -- told an error and
    /// heard none, heard one and told none, another code, another object,
    /// fewer words than were told within the bound and fewer than the
    /// bound carries of words past it, other words, words that are no
    /// string. Oracle: specification: what a client hears is how it was
    /// ended.
    #[test]
    fn what_was_heard_is_refused_where_it_is_not_how_the_client_was_ended() {
        let words = "wl_display#1: a string does not end in its NUL";
        heard(&display_error(1, 1, words.as_bytes())).hold_to(Some((1, 1, words)));
        let long = "w".repeat(ERROR_BYTES + 1);
        let cases = [
            (Hearing::default(), Some((1, 1, words))),
            (heard(&display_error(1, 1, words.as_bytes())), None),
            (
                heard(&display_error(1, 1, words.as_bytes())),
                Some((1, 3, words)),
            ),
            (
                heard(&display_error(1, 1, words.as_bytes())),
                Some((2, 1, words)),
            ),
            (
                heard(&display_error(1, 1, b"wl_display#1: a string")),
                Some((1, 1, words)),
            ),
            (
                heard(&display_error(1, 1, b"other words")),
                Some((1, 1, words)),
            ),
            (
                heard(&display_error(1, 1, &[b'w'; ERROR_BYTES - 1])),
                Some((1, 1, long.as_str())),
            ),
            (heard(&message(1, 0, &[1, 1, 40])), Some((1, 1, words))),
        ];
        for (hearing, told) in cases {
            assert!(
                std::panic::catch_unwind(|| hearing.hold_to(told)).is_err(),
                "{told:?}"
            );
        }
    }

    /// Verifies: M0.830. Technique: boundary -- a frame of the longest
    /// message, of fewer bytes than its header, of more than the longest,
    /// of no whole number of words; an event after the error. Oracle:
    /// specification (the wire format; an error ends the client).
    #[test]
    fn a_frame_no_compositor_writes_and_an_event_after_the_error_are_refused() {
        let framed = |size: usize| {
            let mut bytes = 5_u32.to_ne_bytes().to_vec();
            bytes.extend((u32::try_from(size).expect("a word") << 16).to_ne_bytes());
            bytes.resize(LONGEST, 0);
            bytes
        };
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs.write_all(&framed(LONGEST)).expect("written");
        let longest = Hearing::default().hear(&ours);
        assert_eq!(longest.len(), 1);
        assert_eq!(longest[0].words.len(), (LONGEST - 8) / 4);
        for wrong in [
            framed(4),
            framed(LONGEST + 4),
            framed(10),
            [display_error(1, 1, b"ended"), message(2, 0, &[])].concat(),
        ] {
            assert!(
                std::panic::catch_unwind(|| heard(&wrong)).is_err(),
                "{wrong:?}"
            );
        }
    }

    /// Verifies: M0.830. Technique: fault-injection -- the compositor
    /// closes its end with what the client sent unread, a copy of it
    /// closed after the client read what was sent; a socket that never
    /// connected. Oracle: `unix(7)`: the client reads what was sent
    /// and then a connection reset, which is its end; a read of a socket
    /// with no peer fails.
    #[test]
    fn a_connection_reset_is_heard_as_its_end_and_a_socket_of_no_peer_refused() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        (&ours).write_all(&sync(2)).expect("a request");
        theirs.write_all(&message(2, 0, &[])).expect("an event");
        // A copy of the compositor's end, as a process forked beside the
        // test holds one until its exec: the reset comes once it is
        // closed too, after the compositor's own.
        let forked = theirs.try_clone().expect("a copy");
        drop(theirs);
        let mut hearing = Hearing::default();
        assert_eq!(hearing.hear(&ours).len(), 1);
        assert!(!hearing.is_ended(), "ended while a copy is open");
        drop(forked);
        assert_eq!(heard_to_its_end(&mut hearing, &ours), []);
        assert!(hearing.is_ended());
        let lone = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::UNIX,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket");
        let lone = UnixStream::from(lone);
        assert!(std::panic::catch_unwind(|| Hearing::default().hear(&lone)).is_err());
    }
}
