// SPDX-License-Identifier: Apache-2.0

//! The one reader of a terminal's input: bytes in, as they were read, and
//! whole events out.
//!
//! **A sequence cut by a read is held** until the bytes that complete it
//! come: what is decided depends on the bytes alone, never on where a read
//! ended, so that any cut of a stream gives the events the whole gives.
//! **A lone Escape** is the one thing bytes cannot decide: in the legacy
//! encoding the Escape key sends `ESC` alone, and `ESC` also begins every
//! sequence and, before a character, is Alt. The caller's event loop gives
//! what a read left held one deadline, [`ESCAPE_DEADLINE`]: when it passes
//! with nothing more read, what is held is decided as the end of the input
//! -- `ESC` is the Escape key, `ESC [`, `ESC O`, `ESC /` and a string's
//! introducer (`ESC P`, `ESC X`, `ESC ]`, `ESC ^`, `ESC _`) are Alt with
//! their letter,
//! and a sequence or a string still open is unrecognised. Where the
//! terminal said that kitty's protocol disambiguates (its flags' reply,
//! read in the stream like every other reply), the Escape key is `CSI 27 u`
//! and Alt a modifier of `CSI ... u`, decided at once, so that the deadline
//! only ends what a transport cut; it is kept there all the same, since a
//! terminal's flags can be popped -- by the program before this one, on the
//! other screen's stack -- with no reply to say so, and a lone `ESC` is
//! then the Escape key again.
//!
//! **Replies come in order:** a terminal answers its queries in the order
//! it was asked them, and leaves unanswered what it does not know. The
//! decoder is told what was asked ([`Decoder::asked`]); a reply drops the
//! query it answers and every one asked before it, which will not be
//! answered now, and only a reply to a query asked teaches the decoder
//! anything (kitty's flags).
//!
//! **Nothing a remote host makes the terminal send is a key**, but for
//! three exceptions named below (REQ-CLI-294). Any program
//! that writes to the terminal -- one the program ran, a remote host's
//! through ssh, a file shown -- can ask it for a report, and the reply comes
//! to whoever reads the terminal next. So every reply the terminals atomos
//! meets can be made to send (ECMA-48, xterm's ctlseqs, VTE's and the Linux
//! console's own; the table in this module's tests) is a reply or one
//! unrecognised event, never a key: those with a form no key has are read
//! asked or not; a cursor position (`CSI row ; column R`), which xterm's F3
//! with a modifier also sends, only while one is awaited and otherwise is
//! no key, so that F3 with a modifier is read only in the forms no report
//! has (kitty's `CSI 13 ; m ~`); xterm's mouse reports whose values are
//! bytes (X10's `CSI M`, highlight tracking's `CSI t` and `CSI T`) are
//! consumed whole, a byte a value; and the VT52's identification, `ESC /
//! Z`, is one event, `ESC /` Alt and `/` only where nothing follows it by
//! the deadline. A program can switch the terminal to 8-bit controls
//! (S8C1T, `ESC SP G`, or DECSCL), and the terminal then sends CSI, SS3 and
//! the string introducers as their C1 codes, raw: they are read by the
//! states of their 7-bit forms wherever a byte cannot be UTF-8, a paste's
//! end mark among them. In UTF-8, where xterm's Alt makes C1 characters of
//! a person's keys, only the string introducers open a string, so that no
//! byte of a string's text is typed in either form; the other C1
//! characters are no key. Whoever takes the terminal over writes
//! [`TAKEOVER_RESET`](crate::TAKEOVER_RESET) at its start and after each
//! program it ran: out of VT52 mode (in which the terminal parses nothing
//! else and sends Up as `ESC A`), 7-bit controls again, and xterm's mode
//! 1005 off, whose mouse values past 95 are characters of UTF-8 that no
//! byte tells apart from X10's.
//!
//! REQ-CLI-294's three exceptions, what a remote host can still make
//! typed, each needing a setting of the terminal or a click of the person:
//! ENQ's answerback, plain text that no terminal atomos meets sends unless
//! a person set it (xterm's `answerbackString` is empty, VTE and the Linux
//! console have none); a 1005 report past column or row 95 before the
//! takeover's reset, or after a program the person runs in the background
//! sets the mode, whose byte past three values is a character typed, never
//! a control key; and a title the terminal reports in 8 bits, where a
//! person allowed title reports (xterm's `allowWindowOps`; VTE's titles are
//! empty), that ends in a character of UTF-8 not complete -- a Latin-1
//! letter, or the first bytes of a character a remote host set -- which
//! ST's code and the byte after it continue, so that the string stays open
//! until a click at column 124, a mouse report whose value is ST's code,
//! ends it and the report's values after it are typed.
//!
//! **A control string is never keys.** ECMA-48's five introducers of one
//! (§8.3: DCS `ESC P`, SOS `ESC X`, OSC `ESC ]`, PM `ESC ^`, APC `ESC _`,
//! and their C1 codes, raw or in UTF-8) begin a string read to its end --
//! ST (`ESC \`, or its C1 code in the form the introducer came in, raw
//! only where it is no byte of a character of UTF-8, as in a title's
//! U+201C), BEL for an operating system command alone, or CAN or SUB,
//! which cancel it -- as one reply or one unrecognised
//! event, asked for or not: its text may be a remote host's (the title
//! xterm reports, a clipboard), and a byte of it typed would be input a
//! remote host injected. In the legacy encoding `ESC` and the letter are
//! also a person's Alt with `P`, `X`, `]`, `^` or `_`, which a terminal
//! sends alone; they are told apart by what follows. Nothing by the
//! deadline, or an `ESC` that begins no ST (a key's sequence, the Escape
//! key): Alt and the letter. Any other byte: a string, which a terminal's
//! string always is, its text following its introducer in the same write. A
//! key a person types after such an Alt within the deadline, or one a
//! transport gathers with it into a read, is taken into the string and lost
//! with it up to the string's end or the deadline, never read as typed. A
//! string that never ends is given up when the deadline passes with nothing
//! more read, what it held dropped, and keys are read again: a person who
//! stops typing for the deadline gets Control and C through, and an Escape
//! the deadline finds alone inside a string gives it up and is the Escape
//! key. Its bound is in time, not in bytes: a string given up at a byte
//! count would have the rest of its text typed, the very injection. Past
//! [`STRING_LIMIT`] only its first bytes are kept. Where kitty's protocol
//! disambiguates, Alt is a sequence of its own and `ESC` and the letter
//! always a string. What a remote host can still do is only what time
//! allows: a reply a transport holds back for longer than the deadline --
//! after its introducer, or inside its text -- is cut there, the introducer
//! Alt and its letter or the string unrecognised, and the text after the
//! gap is read as keys, as a key's sequence cut so long is.
//!
//! **A paste is one only while the program set bracketed paste** and told
//! the decoder ([`Decoder::bracketed_paste`]): everything read inside one
//! is taken into it until its end mark, so that a paste whose end is lost
//! -- the open mark pasted into a terminal that does not bracket, a
//! terminal gone in a paste's middle -- would take every key after it. The
//! decoder says that it is inside one ([`Decoder::pasting`]), and the
//! program that resets the mode ends it, refused.
//!
//! What is held stays bounded: a control sequence past [`SEQUENCE_LIMIT`]
//! bytes and a string past [`STRING_LIMIT`] are consumed to their end and
//! reported unrecognised with their first bytes; a paste past the
//! caller's bound is counted to its end and refused whole. Every byte the
//! decoder holds is overwritten wherever it lets go of it -- decided,
//! moved, outgrown or the decoder dropped --, and a [`Paste`] overwrites
//! its own when it goes, since what is typed or pasted may be a
//! passphrase.

mod report;
mod sequence;

use std::collections::VecDeque;
use std::time::Duration;

use crate::event::{Event, Paste};
use crate::key::{Key, KeyCode, Modifiers};
use crate::reply::{Query, Reply};
use crate::wiped::Wiped;

/// How long the caller's event loop waits, after a read that left bytes
/// held ([`Decoder::awaits_deadline`]), before the decoder decides them as
/// the end of the input ([`Decoder::expire`]).
///
/// The one timer of a program's loop (atomos-event-loop's `Timer`), armed
/// anew after every read that leaves bytes held, so that it measures the
/// gap between two reads, never a sequence's whole length. It is longer
/// than any gap a transport puts between the bytes of one key, as measured
/// on the recorded peers (the recordings' test holds every gap below it):
/// atomos's serial console runs at the kernel's default of 9,600 baud
/// (`console=ttyS0` names no speed), 1.04 ms a byte, and on a recorded
/// serial line at that speed the 16550's receive FIFO hands a key's bytes
/// on in reads about 9.5 ms apart, the widest gap 22.4 ms (2026-12-30, the
/// Escape before the rest of `CSI 27 ; 4 ; 27 ~`); an ssh hop handed every
/// key's bytes in one read, and no terminal recorded left more than 1.5 ms
/// between two. Twice the serial line's widest gap, it is short enough
/// that the Escape key, which waits for it, does not feel slow: well below
/// the tenth of a second a person notices.
///
/// No deadline tells apart what a transport gathered into one read: ssh
/// behind a slow link, or a multiplexer, can hand the Escape key and the
/// key typed after it together, and they are then Alt and that key. Only
/// kitty's protocol, where the Escape key is a sequence of its own, does.
pub const ESCAPE_DEADLINE: Duration = Duration::from_millis(50);

/// The longest control sequence kept: a longer one is consumed to its
/// final byte and reported unrecognised with its first bytes. kitty's
/// longest key report, a key with its alternates and its text, is far
/// shorter.
pub const SEQUENCE_LIMIT: usize = 1024;

/// The longest string kept -- an operating system command, a device
/// control string --; a longer one is consumed to its end and reported
/// unrecognised with its first bytes. The background's reply is some
/// thirty bytes.
pub const STRING_LIMIT: usize = 4096;

/// How many queries are remembered unanswered: a terminal that answers
/// none of them is asked again by a program that starts again, not
/// thousands of times.
const AWAITED_LIMIT: usize = 64;

/// The mark that ends a bracketed paste.
const PASTE_END: &[u8] = b"\x1b[201~";

/// The mark that ends a bracketed paste whose opening mark came with
/// CSI's C1 code raw: the terminal sends its 8-bit controls.
const RAW_PASTE_END: &[u8] = b"\x9b201~";

/// The C1 codes of ECMA-48's string introducers (§8.3): DCS, SOS, OSC, PM
/// and APC.
const C1_INTRODUCERS: [u8; 5] = [0x90, 0x98, 0x9d, 0x9e, 0x9f];

/// The C1 code of the control sequence introducer, `ESC [` in 7 bits.
const CSI: u8 = 0x9b;

/// The C1 code of the single shift three, `ESC O` in 7 bits.
const SS3: u8 = 0x8f;

/// The C1 code of the string terminator, `ESC \` in 7 bits.
const ST: u8 = 0x9c;

/// The reader of one terminal's input.
///
/// # Examples
///
/// ```
/// use atomos_terminal_input::{Decoder, Event, Key, KeyCode, Modifiers};
///
/// let mut decoder = Decoder::new(1 << 20);
/// let mut events = Vec::new();
/// // Control and the arrow up, cut by a read after its third byte.
/// decoder.decode(b"\x1b[1", &mut events);
/// assert_eq!(events, []);
/// decoder.decode(b";5A", &mut events);
/// assert_eq!(
///     events,
///     [Event::Key(Key::pressed(KeyCode::Up, Modifiers::CONTROL))]
/// );
/// ```
#[derive(Debug)]
pub struct Decoder {
    /// What was read and is not decided yet.
    held: Wiped,
    /// Where in the stream the decoder is.
    state: State,
    /// What was asked and is not answered, in the order it was asked.
    awaited: VecDeque<Query>,
    /// Whether the terminal said kitty's protocol disambiguates its keys.
    disambiguating: bool,
    /// Whether the program set bracketed paste, private mode 2004.
    bracketing: bool,
    /// The longest paste taken.
    paste_limit: usize,
}

/// Where in the stream the decoder is.
#[derive(Debug)]
enum State {
    /// Between sequences.
    Ground,
    /// Inside a bracketed paste: what it held so far while within the
    /// bound, and its length; where it opened with CSI's C1 code raw, the
    /// bytes of a character of UTF-8 its text is in the middle of.
    Paste {
        text: Wiped,
        length: usize,
        character: Option<Wiped>,
    },
    /// Inside a string, kept with its introducer to the bound, and the
    /// bytes of a character of UTF-8 its text is in the middle of.
    String { kept: Wiped, character: Wiped },
    /// Inside a control sequence past the bound, kept to it.
    Overlong { kept: Wiped },
}

/// What one whole piece of the ground decides.
#[derive(Debug)]
enum Step {
    /// An event.
    Event(Event),
    /// A bracketed paste begins, its opening mark with CSI's C1 code raw
    /// or not.
    Paste { raw: bool },
    /// A string begins: its introducer.
    String(Wiped),
    /// A control sequence runs past the bound: its first bytes.
    Overlong(Wiped),
}

/// How far a read went inside a paste, a string or an overlong sequence.
#[derive(Debug)]
enum Inside {
    /// It took this many bytes and goes on.
    Took(usize),
    /// What is left may be the start of its end: more must come.
    Waits,
    /// It ended after this many bytes, as this event.
    Ended(usize, Event),
}

impl Decoder {
    /// A decoder of a terminal's input from its start, in the legacy
    /// encoding until the terminal says otherwise and without bracketed
    /// paste until the program sets it, that takes a paste of at most
    /// `paste_limit` bytes.
    #[must_use]
    pub const fn new(paste_limit: usize) -> Self {
        Self {
            held: Wiped::new(),
            state: State::Ground,
            awaited: VecDeque::new(),
            disambiguating: false,
            bracketing: false,
            paste_limit,
        }
    }

    /// Note that `query` was written to the terminal, so that its reply is
    /// read as one.
    ///
    /// A program ends each round of queries with
    /// [`Query::PrimaryAttributes`], which every terminal answers: its
    /// reply drops every query of the round the terminal left unanswered,
    /// so that none is still awaited when a key of its form comes.
    pub fn asked(&mut self, query: Query) {
        if self.awaited.len() == AWAITED_LIMIT {
            self.awaited.pop_front();
        }
        self.awaited.push_back(query);
    }

    /// Note that the program set bracketed paste (private mode 2004,
    /// `CSI ? 2004 h`), or reset it (`CSI ? 2004 l`): `CSI 200 ~` opens a
    /// paste only while it is set, and is no key otherwise. A paste still
    /// open when it is reset -- its end lost, the terminal gone in its
    /// middle -- ends refused, its event added to `events`, so that what
    /// comes after reaches the program as keys again.
    pub fn bracketed_paste(&mut self, set: bool, events: &mut Vec<Event>) {
        self.bracketing = set;
        if set {
            return;
        }
        if let State::Paste { length, .. } = &self.state {
            // What is held inside a paste is the start of its end mark.
            let length = length.saturating_add(self.held.len());
            self.held.clear();
            self.state = State::Ground;
            events.push(Event::PasteRefused { length });
        }
    }

    /// Whether a bracketed paste is open: everything read is taken into
    /// it until its end mark, so that a program may say that it is taking
    /// a paste, and offer to end it by resetting the mode
    /// ([`Decoder::bracketed_paste`]).
    #[must_use]
    pub const fn pasting(&self) -> bool {
        matches!(self.state, State::Paste { .. })
    }

    /// Read `bytes`, as one read gave them, and add every event they
    /// complete to `events`, in order.
    pub fn decode(&mut self, bytes: &[u8], events: &mut Vec<Event>) {
        self.held.extend(bytes);
        self.run(false, events);
    }

    /// Whether what was read is not decided yet and the caller's deadline
    /// decides it -- bytes held, a string open, a control sequence past its
    /// bound open; never a paste, which a slow transport may cut for longer
    /// --: the loop arms [`ESCAPE_DEADLINE`] after a read that leaves this
    /// true, and calls [`Decoder::expire`] when it passes with nothing more
    /// read.
    #[must_use]
    pub fn awaits_deadline(&self) -> bool {
        match self.state {
            State::Ground => !self.held.is_empty(),
            State::String { .. } | State::Overlong { .. } => true,
            State::Paste { .. } => false,
        }
    }

    /// The deadline passed with nothing more read: decide what is held as
    /// the end of the input, and add its events to `events`. A string or a
    /// sequence still open is unrecognised, with what is held of it.
    pub fn expire(&mut self, events: &mut Vec<Event>) {
        // What is held inside a string is what may end it -- an `ESC`,
        // which the deadline leaving it alone makes a person's Escape key
        // that gives the string up; ST's code in a character not complete,
        // which is the string's end -- and is decided first.
        self.run(true, events);
        let open = match &mut self.state {
            // Nothing is held inside a sequence past its bound, which waits
            // for no byte: it is kept to `SEQUENCE_LIMIT` as it began.
            State::String { kept, .. } | State::Overlong { kept } => kept.take(),
            State::Ground | State::Paste { .. } => return,
        };
        self.state = State::Ground;
        events.push(Event::Unrecognised(open));
    }

    /// Decide what is held, as far as it goes; `end` where nothing more
    /// comes.
    fn run(&mut self, end: bool, events: &mut Vec<Event>) {
        let mut held = std::mem::take(&mut self.held);
        let mut at = 0;
        while at < held.len() {
            let rest = &held.bytes()[at..];
            let inside = match &mut self.state {
                State::Ground => None,
                State::Paste {
                    text,
                    length,
                    character,
                } => Some(paste(
                    (text, length, character.as_mut()),
                    self.paste_limit,
                    rest,
                    end,
                )),
                State::String { kept, character } => Some(string(kept, character, rest, end)),
                State::Overlong { kept } => Some(overlong(kept, rest)),
            };
            let used = match inside {
                None => match self.ground(rest, end) {
                    Some((used, step)) => {
                        self.take(step, events);
                        used
                    }
                    None => break,
                },
                Some(Inside::Took(used)) => used,
                Some(Inside::Waits) => break,
                Some(Inside::Ended(used, event)) => {
                    self.state = State::Ground;
                    self.take(Step::Event(event), events);
                    used
                }
            };
            at += used;
        }
        // What is left moves to the front, and every byte behind it -- read
        // and decided, or a copy of what moved -- is overwritten.
        held.drain_to(at);
        self.held = held;
    }

    /// Take a step of the ground.
    fn take(&mut self, step: Step, events: &mut Vec<Event>) {
        match step {
            Step::Event(event) => {
                if let Event::Reply(reply) = &event {
                    self.answered(reply);
                }
                events.push(event);
            }
            Step::Paste { raw } => {
                self.state = State::Paste {
                    text: Wiped::new(),
                    length: 0,
                    character: raw.then(Wiped::new),
                };
            }
            Step::String(kept) => {
                self.state = State::String {
                    kept,
                    character: Wiped::new(),
                };
            }
            Step::Overlong(kept) => self.state = State::Overlong { kept },
        }
    }

    /// Drop the query `reply` answers and every query asked before it;
    /// learn from kitty's flags, where they were asked, whether keys are
    /// disambiguated from now on. Flags no query of the program's asked
    /// for change nothing: a remote host's program can ask the terminal
    /// for them, and the reply then comes to the program, whose own
    /// encoding it need not say.
    fn answered(&mut self, reply: &Reply) {
        let Some(place) = self
            .awaited
            .iter()
            .position(|query| query.answered_by(reply))
        else {
            return;
        };
        self.awaited.drain(..=place);
        if let Reply::KeyboardFlags(flags) = reply {
            self.disambiguating = flags & 1 != 0;
        }
    }

    /// Whether `query` is asked and not answered.
    fn awaits(&self, query: Query) -> bool {
        self.awaited.contains(&query)
    }

    /// The first whole piece of `bytes` between sequences, and how many
    /// bytes it took: none while it is not whole and more may come.
    fn ground(&self, bytes: &[u8], end: bool) -> Option<(usize, Step)> {
        let first = *bytes.first()?;
        let plain = |code| Some((1, pressed(code, Modifiers::NONE)));
        match first {
            0x1b => self.escape(bytes, end),
            // Control and the space bar: NUL, ASCII's Control and `@`.
            0x00 => Some((1, pressed(KeyCode::Character(' '), Modifiers::CONTROL))),
            // Backspace sends DEL, and with Control BS -- foot, kitty,
            // xterm and VTE as recorded --, which is also Control and H.
            0x7f => plain(KeyCode::Backspace),
            0x08 => Some((1, pressed(KeyCode::Backspace, Modifiers::CONTROL))),
            b'\t' => plain(KeyCode::Tab),
            b'\r' => plain(KeyCode::Enter),
            0x01..=0x1a => Some((
                1,
                pressed(
                    KeyCode::Character(char::from(first - 1 + b'a')),
                    Modifiers::CONTROL,
                ),
            )),
            // Control with `\`, `]`, `^` and `_`: ASCII's bit 0x40 taken
            // away.
            0x1c..=0x1f => Some((
                1,
                pressed(
                    KeyCode::Character(char::from(first | 0x40)),
                    Modifiers::CONTROL,
                ),
            )),
            0x20..=0x7e => plain(KeyCode::Character(char::from(first))),
            // The 8-bit introducers, raw, where no character of UTF-8 can
            // begin: read by the states of their 7-bit forms. A terminal
            // sends them once a program set its 8-bit controls (S8C1T,
            // `ESC SP G`, or DECSCL), its replies and its keys alike.
            CSI => self.control_sequence(bytes, 1, end),
            SS3 => single_shift(bytes, 1, end),
            // A string's introducer in 8 bits, raw or in UTF-8: no key
            // sends one, and the string begins at once, so that no byte of
            // its text is ever typed (REQ-CLI-292). In UTF-8 the other C1
            // controls, CSI's and SS3's among them, are characters that
            // are no key: xterm's Alt with Escape sends U+009B.
            _ if C1_INTRODUCERS.contains(&first) => {
                Some((1, Step::String(Wiped::from(&bytes[..1]))))
            }
            0xc2 if bytes
                .get(1)
                .is_some_and(|code| C1_INTRODUCERS.contains(code)) =>
            {
                Some((2, Step::String(Wiped::from(&bytes[..2]))))
            }
            _ => text(bytes, end),
        }
    }

    /// What `ESC` and the bytes after it are.
    fn escape(&self, bytes: &[u8], end: bool) -> Option<(usize, Step)> {
        let Some(&second) = bytes.get(1) else {
            return end.then(|| (1, pressed(KeyCode::Escape, Modifiers::NONE)));
        };
        match second {
            b'[' => self.control_sequence(bytes, 2, end),
            b'O' => single_shift(bytes, 2, end),
            b'P' | b'X' | b']' | b'^' | b'_' => self.introducer(bytes, end),
            b'/' => report::identification(bytes, end),
            // Alt and Escape, or Alt and a key of a sequence (`ESC ESC [ A`);
            // before anything else the first Escape is the Escape key.
            0x1b => {
                let inner = match bytes.get(2) {
                    None => return end.then(|| (2, pressed(KeyCode::Escape, Modifiers::ALT))),
                    Some(b'[') => self.control_sequence(&bytes[1..], 2, end)?,
                    Some(b'O') => single_shift(&bytes[1..], 2, end)?,
                    Some(_) => return Some((1, pressed(KeyCode::Escape, Modifiers::NONE))),
                };
                Some(alt(inner))
            }
            // Alt and a key.
            _ => Some(alt(self.ground(&bytes[1..], end)?)),
        }
    }

    /// `ESC` and a string's introducer (ECMA-48 §8.3: a device control
    /// string, a start of string, an operating system command, a privacy
    /// message, an application program command), in the legacy encoding
    /// also a person's Alt with `P`, `X`, `]`, `^` or `_`, which a terminal
    /// sends alone: Alt and the letter where nothing follows by the
    /// deadline, or an `ESC` that begins no ST; a string before any other
    /// byte, as a terminal's string has its text after its introducer, and
    /// always where kitty's protocol disambiguates. A string's text is
    /// never read as keys: what a person types within the deadline of such
    /// an Alt is lost into the string, never a remote host's text typed.
    fn introducer(&self, bytes: &[u8], end: bool) -> Option<(usize, Step)> {
        let string = (2, Step::String(Wiped::from(&bytes[..2])));
        if self.disambiguating {
            return Some(string);
        }
        let alt = (
            2,
            pressed(KeyCode::Character(char::from(bytes[1])), Modifiers::ALT),
        );
        match (bytes.get(2).copied(), bytes.get(3).copied()) {
            (Some(0x1b), Some(b'\\')) => Some(string),
            (Some(0x1b), Some(_)) => Some(alt),
            (None | Some(0x1b), _) => end.then_some(alt),
            (Some(_), _) => Some(string),
        }
    }

    /// A control sequence, its introducer of `open` bytes (`ESC [`, or CSI's
    /// C1 code), its parameter and intermediate bytes, and its final byte
    /// (ECMA-48 §5.4); the Linux console's F1 to F5, `ESC [ [` and a letter
    /// (`console_codes(4)`: "after CSI [ a single character is read"); and
    /// xterm's mouse reports whose values are bytes, not parameters.
    fn control_sequence(&self, bytes: &[u8], open: usize, end: bool) -> Option<(usize, Step)> {
        let Some(&third) = bytes.get(open) else {
            return end.then(|| introducer_alone(bytes, open, '['));
        };
        // xterm's mouse reports of the X10 form (ctlseqs, "Mouse
        // Tracking"): `CSI M` and three values from a terminal that
        // ignores SGR's form, highlight tracking's `CSI t` and two and
        // `CSI T` and six; no key sends these finals bare.
        if let Some(values) = match third {
            b'M' => Some(3),
            b't' => Some(2),
            b'T' => Some(6),
            _ => None,
        } {
            return report::mouse_values(bytes, open + 1, values, end);
        }
        if third == b'[' {
            let whole = open + 2;
            return match bytes.get(open + 1) {
                None => end.then(|| (open + 1, unrecognised(&bytes[..=open]))),
                Some(&letter @ b'A'..=b'E') => Some((
                    whole,
                    pressed(KeyCode::Function(letter - b'A' + 1), Modifiers::NONE),
                )),
                Some(0x20..=0x7e) => Some((whole, unrecognised(&bytes[..whole]))),
                Some(_) => Some((open + 1, unrecognised(&bytes[..=open]))),
            };
        }
        let mut index = open;
        loop {
            if index >= SEQUENCE_LIMIT {
                return Some((
                    SEQUENCE_LIMIT,
                    Step::Overlong(Wiped::from(&bytes[..SEQUENCE_LIMIT])),
                ));
            }
            let Some(&byte) = bytes.get(index) else {
                return end.then(|| (bytes.len(), unrecognised(bytes)));
            };
            match byte {
                0x20..=0x3f => index += 1,
                0x40..=0x7e => {
                    return Some((
                        index + 1,
                        self.control(&bytes[open..=index], &bytes[..=index]),
                    ));
                }
                // A byte no control sequence holds: right after `ESC [`,
                // that was Alt and `[`.
                _ if index == open => return Some(introducer_alone(bytes, open, '[')),
                _ => return Some((index, unrecognised(&bytes[..index]))),
            }
        }
    }
}

/// An introducer of `open` bytes with nothing of its sequence after it:
/// `ESC` and `letter`, a person's Alt with it; CSI's or SS3's C1 code, no
/// key.
fn introducer_alone(bytes: &[u8], open: usize, letter: char) -> (usize, Step) {
    if open == 2 {
        (2, pressed(KeyCode::Character(letter), Modifiers::ALT))
    } else {
        (1, unrecognised(&bytes[..1]))
    }
}

/// Alt and the key `inner` is, after the `ESC` that says it; an Escape
/// key where what follows is no key, or a key with Alt already.
fn alt((used, step): (usize, Step)) -> (usize, Step) {
    match step {
        Step::Event(Event::Key(key)) if !key.modifiers.contains(Modifiers::ALT) => {
            (used + 1, Step::Event(Event::Key(key.with(Modifiers::ALT))))
        }
        _ => (1, pressed(KeyCode::Escape, Modifiers::NONE)),
    }
}

/// A key pressed, as a step.
fn pressed(code: KeyCode, modifiers: Modifiers) -> Step {
    Step::Event(Event::Key(Key::pressed(code, modifiers)))
}

/// A sequence not known, as a step.
fn unrecognised(bytes: &[u8]) -> Step {
    Step::Event(Event::Unrecognised(bytes.to_vec()))
}

/// A character typed, in UTF-8: a byte that is no part of a character, and
/// a C1 control character, is unrecognised, and a character cut by the
/// read is held.
fn text(bytes: &[u8], end: bool) -> Option<(usize, Step)> {
    let window = &bytes[..bytes.len().min(4)];
    let valid = match std::str::from_utf8(window) {
        Ok(text) => text,
        Err(error) if error.valid_up_to() > 0 => {
            std::str::from_utf8(&window[..error.valid_up_to()]).ok()?
        }
        Err(error) => {
            return match error.error_len() {
                Some(length) => Some((length, unrecognised(&window[..length]))),
                None => end.then(|| (window.len(), unrecognised(window))),
            };
        }
    };
    let character = valid.chars().next()?;
    let length = character.len_utf8();
    // A C1 control character in UTF-8 is no key, and is never handed on
    // as text, which a terminal written it back would act on.
    if character.is_control() {
        return Some((length, unrecognised(&bytes[..length])));
    }
    Some((
        length,
        pressed(KeyCode::Character(character), Modifiers::NONE),
    ))
}

/// A single shift, its introducer of `open` bytes (`ESC O`, or SS3's C1
/// code), and the byte it shifts (xterm's application cursor and keypad
/// keys and its F1 to F4), with the parameters some terminals put between
/// them.
fn single_shift(bytes: &[u8], open: usize, end: bool) -> Option<(usize, Step)> {
    let mut index = open;
    while index < open + 16
        && bytes
            .get(index)
            .is_some_and(|byte| (0x30..=0x3f).contains(byte))
    {
        index += 1;
    }
    let Some(&last) = bytes.get(index) else {
        return end.then(|| {
            if index == open {
                introducer_alone(bytes, open, 'O')
            } else {
                (bytes.len(), unrecognised(bytes))
            }
        });
    };
    let whole = &bytes[..=index];
    match (last, sequence::single_shift(&bytes[open..=index])) {
        (0x20..=0x7e, Some(key)) => Some((index + 1, Step::Event(Event::Key(key)))),
        // A byte no single shift ends with, or none a sequence holds: right
        // after `ESC O`, that was Alt and `O`.
        _ if index == open => Some(introducer_alone(bytes, open, 'O')),
        (0x20..=0x7e, None) => Some((index + 1, unrecognised(whole))),
        _ => Some((index, unrecognised(&bytes[..index]))),
    }
}

/// The rest of a bracketed paste of `length` bytes so far, `text` while
/// within `limit`: to `ESC [ 201 ~`, or where it opened raw, also to its
/// mark with CSI's C1 code raw where the code is no byte of a character of
/// the pasted text (U+201B's last byte), which `character`, the bytes of
/// one it is in the middle of, tells; `end` where nothing more comes.
fn paste(
    (text, length, mut character): (&mut Wiped, &mut usize, Option<&mut Wiped>),
    limit: usize,
    bytes: &[u8],
    end: bool,
) -> Inside {
    let raw = character.is_some();
    let mut scan = 0;
    while let Some(offset) = bytes[scan..]
        .iter()
        .position(|byte| *byte == 0x1b || (raw && *byte == CSI))
    {
        let at = scan + offset;
        if let Some(character) = character.as_deref_mut() {
            for &byte in &bytes[scan..at] {
                extend_character(character, byte);
            }
        }
        let tail = &bytes[at..];
        let mark = if bytes[at] == CSI {
            RAW_PASTE_END
        } else {
            PASTE_END
        };
        let marked = tail.starts_with(mark) || mark.starts_with(tail);
        let ends = match character.as_deref() {
            Some(character) if marked && bytes[at] == CSI => {
                terminates(character.bytes(), tail, end)
            }
            _ => Some(marked),
        };
        match ends {
            Some(true) if tail.starts_with(mark) => {
                pasted(text, length, &bytes[..at], limit);
                let event = if *length <= limit {
                    Event::Paste(Paste::new(text.take()))
                } else {
                    Event::PasteRefused { length: *length }
                };
                return Inside::Ended(at + mark.len(), event);
            }
            // The start of its mark, or what decides whether CSI's code
            // is one, has not come: it waits, held.
            Some(true) | None => {
                pasted(text, length, &bytes[..at], limit);
                return if at > 0 {
                    Inside::Took(at)
                } else {
                    Inside::Waits
                };
            }
            Some(false) => {
                if let Some(character) = character.as_deref_mut() {
                    extend_character(character, bytes[at]);
                }
                scan = at + 1;
            }
        }
    }
    if let Some(character) = character {
        for &byte in &bytes[scan..] {
            extend_character(character, byte);
        }
    }
    pasted(text, length, bytes, limit);
    Inside::Took(bytes.len())
}

/// The rest of a string, ended by ECMA-48's string terminator -- `ESC \`;
/// its C1 code where the introducer came raw and the code is no byte of a
/// character of UTF-8; its C1 code in UTF-8 where the introducer came in
/// UTF-8 -- or, an operating system command alone, by
/// BEL, as xterm ends its replies (ctlseqs: "OSC Ps ; Pt BEL"; in the
/// others BEL is text); cancelled, unrecognised, by CAN or SUB, as a
/// terminal cancels one. An `ESC` that begins no terminator breaks it off
/// unrecognised and begins what follows; `end` where nothing more comes.
/// `character` holds the bytes of a character of UTF-8 its text is in the
/// middle of.
fn string(kept: &mut Wiped, character: &mut Wiped, bytes: &[u8], end: bool) -> Inside {
    let introducer = kept.bytes();
    // ST's code raw ends only a string whose introducer came raw, and
    // there only where it is no byte of a character: in UTF-8 it continues
    // many a one (U+201C's last byte), and a title a remote host set holds
    // any. Where it may continue the character begun before it, the bytes
    // after it decide -- the character completed, it was its own; broken,
    // it was the end -- and are waited for. ST's code in UTF-8, U+009C,
    // ends only a string introduced in UTF-8: in the others it is a
    // character of the text (ctlseqs: "It is not possible to use a C1
    // control obtained from decoding the UTF-8 text"), and a title a
    // remote host set that holds it is never ended there, its rest typed.
    let raw = introducer
        .first()
        .is_some_and(|first| C1_INTRODUCERS.contains(first));
    let in_utf_8 = introducer.first() == Some(&0xc2);
    let command = matches!(introducer, [0x1b, b']', ..] | [0xc2, 0x9d, ..] | [0x9d, ..]);
    for (index, &byte) in bytes.iter().enumerate() {
        let (used, cancelled) = match (byte, bytes.get(index + 1).copied()) {
            (0x07, _) if command => (index + 1, false),
            (ST, _) if raw => match terminates(character.bytes(), &bytes[index..], end) {
                Some(true) => (index + 1, false),
                Some(false) => {
                    extend_character(character, byte);
                    continue;
                }
                // What decides it has not come: it waits, held.
                None => {
                    kept_to(kept, &bytes[..index], STRING_LIMIT);
                    return if index > 0 {
                        Inside::Took(index)
                    } else {
                        Inside::Waits
                    };
                }
            },
            (0x18 | 0x1a, _) => (index + 1, true),
            (0x1b, Some(b'\\')) => (index + 2, false),
            (0xc2, Some(ST)) if in_utf_8 => (index + 2, false),
            // An `ESC` that begins no terminator, or one the deadline left
            // alone: the string broken off, the `ESC` read anew.
            (0x1b, next) if next.is_some() || end => {
                kept_to(kept, &bytes[..index], STRING_LIMIT);
                return Inside::Ended(index, Event::Unrecognised(kept.take()));
            }
            // What may begin a terminator waits for the byte after it.
            (0x1b | 0xc2, None) if byte == 0x1b || (in_utf_8 && !end) => {
                kept_to(kept, &bytes[..index], STRING_LIMIT);
                return if index > 0 {
                    Inside::Took(index)
                } else {
                    Inside::Waits
                };
            }
            _ => {
                extend_character(character, byte);
                continue;
            }
        };
        kept_to(kept, &bytes[..index], STRING_LIMIT);
        character.clear();
        let event = if cancelled {
            Event::Unrecognised(kept.take())
        } else {
            sequence::string(kept.take())
        };
        return Inside::Ended(used, event);
    }
    kept_to(kept, bytes, STRING_LIMIT);
    Inside::Took(bytes.len())
}

/// Whether ST's code at the start of `rest` ends a string whose text is in
/// the middle of the character `character` (none where it is not): where
/// it is no byte of the character, or the bytes after it break the
/// character; none where those bytes have not come and more may.
fn terminates(character: &[u8], rest: &[u8], end: bool) -> Option<bool> {
    if character.is_empty() {
        return Some(true);
    }
    // The candidate is the text's: it is wiped as the text is.
    let mut candidate = Wiped::from(character);
    for &byte in rest {
        candidate.extend(&[byte]);
        match std::str::from_utf8(candidate.bytes()) {
            Ok(_) => return Some(false),
            Err(error) if error.error_len().is_some() => return Some(true),
            // Well formed so far: the character awaits more.
            Err(_) => {}
        }
    }
    end.then_some(true)
}

/// The character of UTF-8 a string's text is in the middle of, after
/// `byte`: the byte added where it continues it, a character begun anew
/// where it is the first byte of one, and none where it ends or breaks
/// it.
fn extend_character(character: &mut Wiped, byte: u8) {
    if !character.is_empty() {
        let mut candidate = Wiped::from(character.bytes());
        candidate.extend(&[byte]);
        match std::str::from_utf8(candidate.bytes()) {
            Ok(_) => {
                character.clear();
                return;
            }
            Err(error) if error.error_len().is_none() => {
                character.extend(&[byte]);
                return;
            }
            Err(_) => character.clear(),
        }
    }
    if matches!(byte, 0xc2..=0xf4) {
        character.extend(&[byte]);
    }
}

/// The rest of a control sequence past the bound, to its final byte or to
/// a byte no sequence holds, which is left for what follows.
fn overlong(kept: &mut Wiped, bytes: &[u8]) -> Inside {
    match bytes.iter().position(|byte| !(0x20..=0x3f).contains(byte)) {
        None => Inside::Took(bytes.len()),
        Some(index) => {
            let used = if (0x40..=0x7e).contains(&bytes[index]) {
                index + 1
            } else {
                index
            };
            Inside::Ended(used, Event::Unrecognised(kept.take()))
        }
    }
}

/// Add `bytes` to a paste of `length` so far, keeping them while the paste
/// is within `limit` and letting go of all it kept once it is past it.
fn pasted(text: &mut Wiped, length: &mut usize, bytes: &[u8], limit: usize) {
    *length = length.saturating_add(bytes.len());
    if *length <= limit {
        text.extend(bytes);
    } else {
        text.clear();
    }
}

/// Add as much of `bytes` to `kept` as keeps it within `limit`.
fn kept_to(kept: &mut Wiped, bytes: &[u8], limit: usize) {
    let room = limit.saturating_sub(kept.len());
    kept.extend(&bytes[..bytes.len().min(room)]);
}

#[cfg(test)]
mod tests {
    use super::{Decoder, SEQUENCE_LIMIT, STRING_LIMIT};
    use crate::event::Event;
    use crate::key::{Key, KeyCode, Modifiers};
    use crate::reply::{Query, Reply};

    /// The bound of the pastes the tests take.
    pub(super) const PASTE_LIMIT: usize = 64;

    /// What a fresh decoder makes of `bytes` read at once.
    pub(super) fn read(decoder: &mut Decoder, bytes: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        decoder.decode(bytes, &mut events);
        events
    }

    /// What a fresh decoder makes of `bytes` read at once, with the
    /// deadline passed after them.
    fn ended(bytes: &[u8]) -> Vec<Event> {
        let mut decoder = Decoder::new(PASTE_LIMIT);
        let mut events = read(&mut decoder, bytes);
        decoder.expire(&mut events);
        events
    }

    /// A key pressed.
    pub(super) fn key(code: KeyCode, modifiers: Modifiers) -> Event {
        Event::Key(Key::pressed(code, modifiers))
    }

    /// A character typed alone.
    pub(super) fn typed(character: char) -> Event {
        key(KeyCode::Character(character), Modifiers::NONE)
    }

    /// A decoder whose program set bracketed paste.
    pub(super) fn bracketing() -> Decoder {
        let mut decoder = Decoder::new(PASTE_LIMIT);
        decoder.bracketed_paste(true, &mut Vec::new());
        decoder
    }

    /// A decoder whose terminal said that kitty's protocol disambiguates.
    pub(super) fn disambiguating() -> Decoder {
        let mut decoder = Decoder::new(PASTE_LIMIT);
        decoder.asked(Query::KeyboardFlags);
        assert_eq!(
            read(&mut decoder, b"\x1b[?1u"),
            [Event::Reply(Reply::KeyboardFlags(1))]
        );
        decoder
    }

    mod legacy_bytes {
        use super::{ended, key, typed};
        use crate::event::Event;
        use crate::key::{KeyCode, Modifiers};

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (ASCII's control characters as a terminal sends them for Control
        /// and a key).
        #[test]
        fn each_control_byte_is_the_key_a_person_presses_for_it() {
            let control = |character| key(KeyCode::Character(character), Modifiers::CONTROL);
            for (bytes, event) in [
                (&b"\x00"[..], control(' ')),
                (b"\x01", control('a')),
                (b"\x0a", control('j')),
                (b"\x1a", control('z')),
                (b"\x1c", control('\\')),
                (b"\x1d", control(']')),
                (b"\x1e", control('^')),
                (b"\x1f", control('_')),
                (b"\x08", key(KeyCode::Backspace, Modifiers::CONTROL)),
                (b"\x7f", key(KeyCode::Backspace, Modifiers::NONE)),
                (b"\t", key(KeyCode::Tab, Modifiers::NONE)),
                (b"\r", key(KeyCode::Enter, Modifiers::NONE)),
                (b" ", typed(' ')),
                (b"~", typed('~')),
            ] {
                assert_eq!(ended(bytes), [event], "{bytes:?}");
            }
        }

        /// Verifies: REQ-CLI-284, REQ-CLI-288. Technique: partition. Oracle:
        /// specification (UTF-8, RFC 3629).
        #[test]
        fn utf_8_is_read_a_character_at_a_time_and_a_malformed_byte_alone() {
            assert_eq!(
                ended("\u{e9}\u{1f980}".as_bytes()),
                [typed('\u{e9}'), typed('\u{1f980}')]
            );
            assert_eq!(
                ended(b"\xc3\xa9\x80"),
                [typed('\u{e9}'), Event::Unrecognised(vec![0x80])]
            );
            assert_eq!(
                ended(b"\xe2\x82a"),
                [Event::Unrecognised(vec![0xe2, 0x82]), typed('a')]
            );
            assert_eq!(ended(b"\xc3"), [Event::Unrecognised(vec![0xc3])]);
        }

        /// Verifies: REQ-CLI-288, REQ-CLI-292, REQ-CLI-294. Technique:
        /// boundary. Oracle: specification (Unicode's C1 controls, U+0080 to
        /// U+009F, are no character typed: xterm's Alt with Escape sends
        /// CSI's, U+009B, in UTF-8, which is no introducer; a string's
        /// introducer in UTF-8 opens a string, ended by ST in UTF-8, and one
        /// the deadline leaves open is unrecognised).
        #[test]
        fn a_c1_control_in_utf_8_is_unrecognised_and_never_typed() {
            assert_eq!(
                ended(b"\xc2\x9b2J\xc2\x80\xc2\xa0\xc2\x8fA\xc2\x90x\xc2\x9c\xc2\x9f"),
                [
                    Event::Unrecognised(vec![0xc2, 0x9b]),
                    typed('2'),
                    typed('J'),
                    Event::Unrecognised(vec![0xc2, 0x80]),
                    typed('\u{a0}'),
                    Event::Unrecognised(vec![0xc2, 0x8f]),
                    typed('A'),
                    Event::Unrecognised(vec![0xc2, 0x90, b'x']),
                    Event::Unrecognised(vec![0xc2, 0x9f]),
                ]
            );
        }
    }

    mod escape {
        use super::{Decoder, PASTE_LIMIT, bracketing, disambiguating, ended, key, read};
        use crate::event::Event;
        use crate::key::{KeyCode, Modifiers};

        /// Verifies: REQ-CLI-285. Technique: state-transition. Oracle:
        /// specification (the legacy encoding's Escape key is `ESC` alone).
        #[test]
        fn a_lone_escape_waits_for_the_deadline_and_is_then_the_escape_key() {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            assert_eq!(read(&mut decoder, b"\x1b"), []);
            assert!(decoder.awaits_deadline());
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, [key(KeyCode::Escape, Modifiers::NONE)]);
            assert!(!decoder.awaits_deadline());
            // A deadline with nothing held decides nothing.
            decoder.expire(&mut events);
            assert_eq!(events.len(), 1);
        }

        /// Verifies: REQ-CLI-285. Technique: partition. Oracle: specification
        /// (xterm's `metaSendsEscape`: Alt is `ESC` before the key).
        #[test]
        fn escape_before_a_key_is_alt_with_it() {
            let alt = |code| key(code, Modifiers::ALT);
            assert_eq!(ended(b"\x1ba"), [alt(KeyCode::Character('a'))]);
            assert_eq!(ended(b"\x1b\x1b"), [alt(KeyCode::Escape)]);
            assert_eq!(ended(b"\x1b\x1b[A"), [alt(KeyCode::Up)]);
            assert_eq!(ended(b"\x1b\x1bOA"), [alt(KeyCode::Up)]);
            assert_eq!(
                ended(b"\x1b\x1ba"),
                [
                    key(KeyCode::Escape, Modifiers::NONE),
                    alt(KeyCode::Character('a'))
                ]
            );
            assert_eq!(
                ended(b"\x1b\x01"),
                [key(
                    KeyCode::Character('a'),
                    Modifiers::ALT | Modifiers::CONTROL
                )]
            );
            assert_eq!(ended(b"\x1b\x7f"), [alt(KeyCode::Backspace)]);
            assert_eq!(
                ended("\x1b\u{e9}".as_bytes()),
                [alt(KeyCode::Character('\u{e9}'))]
            );
            assert_eq!(ended(b"\x1b]"), [alt(KeyCode::Character(']'))]);
            assert_eq!(ended(b"\x1bP"), [alt(KeyCode::Character('P'))]);
        }

        /// Verifies: REQ-CLI-285. Technique: partition. Oracle: specification
        /// (an introducer the deadline left alone is Alt with its letter).
        #[test]
        fn an_introducer_the_deadline_leaves_alone_is_alt_with_its_letter() {
            assert_eq!(
                ended(b"\x1b["),
                [key(KeyCode::Character('['), Modifiers::ALT)]
            );
            assert_eq!(
                ended(b"\x1bO"),
                [key(KeyCode::Character('O'), Modifiers::ALT)]
            );
            assert_eq!(
                ended(b"\x1b[\x01"),
                [
                    key(KeyCode::Character('['), Modifiers::ALT),
                    key(KeyCode::Character('a'), Modifiers::CONTROL)
                ]
            );
            assert_eq!(
                ended(b"\x1bO\x01"),
                [
                    key(KeyCode::Character('O'), Modifiers::ALT),
                    key(KeyCode::Character('a'), Modifiers::CONTROL)
                ]
            );
            // Alt is said once: an `ESC` before Alt and `[` is the Escape
            // key.
            assert_eq!(
                ended(b"\x1b\x1b["),
                [
                    key(KeyCode::Escape, Modifiers::NONE),
                    key(KeyCode::Character('['), Modifiers::ALT)
                ]
            );
            // A byte no single shift ends with: Alt and `O`, then the byte.
            assert_eq!(
                ended(b"\x1bOa"),
                [
                    key(KeyCode::Character('O'), Modifiers::ALT),
                    key(KeyCode::Character('a'), Modifiers::NONE)
                ]
            );
        }

        /// Verifies: REQ-CLI-285, REQ-CLI-288. Technique: partition. Oracle:
        /// specification (a sequence the deadline left open is no key).
        #[test]
        fn a_sequence_the_deadline_leaves_open_is_unrecognised() {
            assert_eq!(
                ended(b"\x1b[1;"),
                [Event::Unrecognised(b"\x1b[1;".to_vec())]
            );
            assert_eq!(ended(b"\x1bO5"), [Event::Unrecognised(b"\x1bO5".to_vec())]);
            assert_eq!(ended(b"\x1b[["), [Event::Unrecognised(b"\x1b[[".to_vec())]);
            assert_eq!(
                ended(b"\x1b[1\x1bOA"),
                [
                    Event::Unrecognised(b"\x1b[1".to_vec()),
                    key(KeyCode::Up, Modifiers::NONE)
                ]
            );
            assert_eq!(
                ended(b"\x1bO5\x1b"),
                [
                    Event::Unrecognised(b"\x1bO5".to_vec()),
                    key(KeyCode::Escape, Modifiers::NONE)
                ]
            );
        }

        /// Verifies: REQ-CLI-285. Technique: partition. Oracle: specification
        /// (an Escape before what is no key is the Escape key).
        #[test]
        fn escape_before_what_is_no_key_is_the_escape_key() {
            assert_eq!(
                ended(b"\x1b\x80"),
                [
                    key(KeyCode::Escape, Modifiers::NONE),
                    Event::Unrecognised(vec![0x80])
                ]
            );
            let mut decoder = bracketing();
            assert_eq!(
                read(&mut decoder, b"\x1b\x1b[200~x\x1b[201~"),
                [
                    key(KeyCode::Escape, Modifiers::NONE),
                    Event::Paste(crate::event::Paste::new(b"x".to_vec()))
                ]
            );
        }

        /// Verifies: REQ-CLI-285. Technique: state-transition. Oracle:
        /// specification (kitty's protocol, flag 1: the Escape key is `CSI 27
        /// u`, Alt a modifier of `CSI u`; a lone `ESC` is a cut sequence, or
        /// the Escape key of a terminal whose flags were popped).
        #[test]
        fn where_kitty_disambiguates_the_escape_key_waits_for_no_deadline() {
            let mut decoder = disambiguating();
            assert_eq!(
                read(&mut decoder, b"\x1b[27u"),
                [key(KeyCode::Escape, Modifiers::NONE)]
            );
            assert!(!decoder.awaits_deadline());
            // A sequence cut after its `ESC` is whole before the deadline.
            assert_eq!(read(&mut decoder, b"\x1b"), []);
            assert!(decoder.awaits_deadline());
            assert_eq!(
                read(&mut decoder, b"[97;3u"),
                [key(KeyCode::Character('a'), Modifiers::ALT)]
            );
            // A terminal whose flags were popped with no reply to say so
            // sends the legacy Escape: the deadline decides it all the same.
            assert_eq!(read(&mut decoder, b"\x1b"), []);
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, [key(KeyCode::Escape, Modifiers::NONE)]);
            // A reply of no flags turns it back to the legacy encoding.
            decoder.asked(crate::reply::Query::KeyboardFlags);
            assert_eq!(
                read(&mut decoder, b"\x1b[?0u\x1b"),
                [Event::Reply(crate::reply::Reply::KeyboardFlags(0))]
            );
            assert!(decoder.awaits_deadline());
            assert_eq!(
                read(&mut decoder, b"x"),
                [key(KeyCode::Character('x'), Modifiers::ALT)]
            );
        }
    }

    mod control_sequences {
        use super::{ended, key};
        use crate::event::{Event, Focus};
        use crate::key::{Key, KeyCode, Keypad, Kind, Modifiers};

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (ctlseqs, "PC-Style Function Keys": the cursor keys, Home, End,
        /// Begin and F1 to F4, with xterm's modifier parameter).
        #[test]
        fn a_lettered_sequence_is_its_key_with_the_modifiers_its_parameter_says() {
            for (bytes, code, modifiers) in [
                (&b"\x1b[A"[..], KeyCode::Up, Modifiers::NONE),
                (b"\x1b[B", KeyCode::Down, Modifiers::NONE),
                (b"\x1b[1A", KeyCode::Up, Modifiers::NONE),
                (b"\x1b[1;5C", KeyCode::Right, Modifiers::CONTROL),
                (b"\x1b[;2D", KeyCode::Left, Modifiers::SHIFT),
                (b"\x1b[H", KeyCode::Home, Modifiers::NONE),
                (b"\x1b[1;3F", KeyCode::End, Modifiers::ALT),
                (b"\x1b[E", KeyCode::Begin, Modifiers::NONE),
                (b"\x1b[G", KeyCode::Begin, Modifiers::NONE),
                (b"\x1b[P", KeyCode::Function(1), Modifiers::NONE),
                (b"\x1b[1;2Q", KeyCode::Function(2), Modifiers::SHIFT),
                (
                    b"\x1b[1;6S",
                    KeyCode::Function(4),
                    Modifiers::SHIFT | Modifiers::CONTROL,
                ),
                (b"\x1b[Z", KeyCode::Tab, Modifiers::SHIFT),
                (
                    b"\x1b[1;5Z",
                    KeyCode::Tab,
                    Modifiers::SHIFT | Modifiers::CONTROL,
                ),
            ] {
                assert_eq!(ended(bytes), [key(code, modifiers)], "{bytes:?}");
            }
        }

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (ctlseqs, "VT220-Style Function Keys"; the Linux console's and
        /// rxvt's Home and End; kitty's keypad Begin, `CSI 57427 ~`).
        #[test]
        fn a_numbered_sequence_is_the_vt220_s_key_of_its_number() {
            for (number, code) in [
                (1, KeyCode::Home),
                (2, KeyCode::Insert),
                (3, KeyCode::Delete),
                (4, KeyCode::End),
                (5, KeyCode::PageUp),
                (6, KeyCode::PageDown),
                (7, KeyCode::Home),
                (8, KeyCode::End),
                (11, KeyCode::Function(1)),
                (15, KeyCode::Function(5)),
                (17, KeyCode::Function(6)),
                (21, KeyCode::Function(10)),
                (23, KeyCode::Function(11)),
                (26, KeyCode::Function(14)),
                (28, KeyCode::Function(15)),
                (29, KeyCode::Function(16)),
                (31, KeyCode::Function(17)),
                (34, KeyCode::Function(20)),
                (57_427, KeyCode::Keypad(Keypad::Begin)),
            ] {
                let plain = format!("\x1b[{number}~");
                assert_eq!(
                    ended(plain.as_bytes()),
                    [key(code, Modifiers::NONE)],
                    "{plain:?}"
                );
                let held = format!("\x1b[{number};7~");
                assert_eq!(
                    ended(held.as_bytes()),
                    [key(code, Modifiers::ALT | Modifiers::CONTROL)],
                    "{held:?}"
                );
            }
        }

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (kitty's protocol: the event type after the modifiers; xterm's
        /// `modifyOtherKeys` form `CSI 27 ; modifiers ; code ~`).
        #[test]
        fn a_sequence_s_event_type_and_xterm_s_other_keys_are_read() {
            assert_eq!(
                ended(b"\x1b[1;1:3A"),
                [Event::Key(Key {
                    kind: Kind::Release,
                    ..Key::pressed(KeyCode::Up, Modifiers::NONE)
                })]
            );
            assert_eq!(
                ended(b"\x1b[3;1:2~"),
                [Event::Key(Key {
                    kind: Kind::Repeat,
                    ..Key::pressed(KeyCode::Delete, Modifiers::NONE)
                })]
            );
            assert_eq!(
                ended(b"\x1bO1:3P"),
                [Event::Key(Key {
                    kind: Kind::Release,
                    ..Key::pressed(KeyCode::Function(1), Modifiers::NONE)
                })]
            );
            assert_eq!(
                ended(b"\x1b[27;5;13~"),
                [key(KeyCode::Enter, Modifiers::CONTROL)]
            );
            assert_eq!(
                ended(b"\x1b[27;6;65~"),
                [key(
                    KeyCode::Character('A'),
                    Modifiers::SHIFT | Modifiers::CONTROL
                )]
            );
        }

        /// Verifies: REQ-CLI-289. Technique: exhaustive. Oracle:
        /// specification (X11's `keysymdef.h`: the keypad's keysyms, which
        /// foot sends in `modifyOtherKeys`'s form).
        #[test]
        fn a_keypad_keysym_in_xterm_s_other_keys_is_its_keypad_key() {
            for (keysym, keypad) in [
                (0xff80, Keypad::Space),
                (0xff89, Keypad::Tab),
                (0xff8d, Keypad::Enter),
                (0xff95, Keypad::Home),
                (0xff96, Keypad::Left),
                (0xff97, Keypad::Up),
                (0xff98, Keypad::Right),
                (0xff99, Keypad::Down),
                (0xff9a, Keypad::PageUp),
                (0xff9b, Keypad::PageDown),
                (0xff9c, Keypad::End),
                (0xff9d, Keypad::Begin),
                (0xff9e, Keypad::Insert),
                (0xff9f, Keypad::Delete),
                (0xffaa, Keypad::Multiply),
                (0xffab, Keypad::Add),
                (0xffac, Keypad::Separator),
                (0xffad, Keypad::Subtract),
                (0xffae, Keypad::Decimal),
                (0xffaf, Keypad::Divide),
                (0xffb0, Keypad::Digit(0)),
                (0xffb9, Keypad::Digit(9)),
                (0xffbd, Keypad::Equal),
            ] {
                let bytes = format!("\x1b[27;5;{keysym}~");
                assert_eq!(
                    ended(bytes.as_bytes()),
                    [key(KeyCode::Keypad(keypad), Modifiers::CONTROL)],
                    "{bytes:?}"
                );
            }
            // The keypad's F1 and a code between that names no key.
            for keysym in [0xff91, 0xffbb] {
                let bytes = format!("\x1b[27;5;{keysym}~");
                assert_eq!(
                    ended(bytes.as_bytes()),
                    [Event::Unrecognised(bytes.clone().into_bytes())],
                    "{bytes:?}"
                );
            }
        }

        /// Verifies: REQ-CLI-288. Technique: syntax. Oracle: specification
        /// (each production of a key's sequence, mutated: what no
        /// specification gives is no key).
        #[test]
        fn a_sequence_no_specification_gives_is_unrecognised_whole() {
            for bytes in [
                &b"\x1b[9~"[..],
                b"\x1b[201~",
                b"\x1b[200;1~",
                b"\x1b[2;5;1~",
                b"\x1b[~",
                b"\x1b[27;5~",
                b"\x1b[27;5;;~",
                b"\x1b[27;5;~",
                b"\x1b[27;5;1~",
                b"\x1b[27;0;13~",
                b"\x1b[;5~",
                b"\x1b[3;0~",
                b"\x1b[2A",
                b"\x1b[1;0A",
                b"\x1b[1;257A",
                b"\x1b[1;1:4A",
                b"\x1b[1;1:1:1A",
                b"\x1b[1;2;3A",
                b"\x1b[99999999999~",
                b"\x1b[1$A",
                b"\x1b[?1A",
                b"\x1b[1?A",
                b"\x1b[$1y",
                b"\x1b[1I",
                b"\x1b[1O",
                b"\x1b[J",
                b"\x1b[>1;2c",
                b"\x1b[4;1$y",
                b"\x1bO5z",
                b"\x1b[~",
                b"\x1bO1;2P",
                b"\x1bO12345678901234567",
            ] {
                assert_eq!(
                    ended(bytes),
                    [Event::Unrecognised(bytes.to_vec())],
                    "{bytes:?}"
                );
            }
        }

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (ctlseqs, "FocusIn/FocusOut").
        #[test]
        fn the_focus_gained_and_lost_are_read() {
            assert_eq!(ended(b"\x1b[I"), [Event::Focus(Focus::Gained)]);
            assert_eq!(ended(b"\x1b[O"), [Event::Focus(Focus::Lost)]);
        }

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (`console_codes(4)`: "after CSI [ a single character is read").
        #[test]
        fn the_linux_console_s_first_five_function_keys_are_read() {
            for (letter, number) in [(b'A', 1), (b'B', 2), (b'C', 3), (b'D', 4), (b'E', 5)] {
                let bytes = [0x1b, b'[', b'[', letter];
                assert_eq!(
                    ended(&bytes),
                    [key(KeyCode::Function(number), Modifiers::NONE)]
                );
            }
            assert_eq!(
                ended(b"\x1b[[Z"),
                [Event::Unrecognised(b"\x1b[[Z".to_vec())]
            );
            assert_eq!(
                ended(b"\x1b[[\x1b[A"),
                [
                    Event::Unrecognised(b"\x1b[[".to_vec()),
                    key(KeyCode::Up, Modifiers::NONE)
                ]
            );
        }
    }

    mod single_shifts {
        use super::{ended, key};
        use crate::event::Event;
        use crate::key::{KeyCode, Keypad, Modifiers};

        /// Verifies: REQ-CLI-289. Technique: exhaustive. Oracle:
        /// specification (ctlseqs, "PC-Style Function Keys" and the VT220's
        /// application keypad).
        #[test]
        fn every_single_shift_xterm_sends_is_its_key() {
            let mut table = vec![
                (b'A', KeyCode::Up),
                (b'B', KeyCode::Down),
                (b'C', KeyCode::Right),
                (b'D', KeyCode::Left),
                (b'H', KeyCode::Home),
                (b'F', KeyCode::End),
                (b'E', KeyCode::Begin),
                (b'P', KeyCode::Function(1)),
                (b'Q', KeyCode::Function(2)),
                (b'R', KeyCode::Function(3)),
                (b'S', KeyCode::Function(4)),
                (b'j', KeyCode::Keypad(Keypad::Multiply)),
                (b'k', KeyCode::Keypad(Keypad::Add)),
                (b'l', KeyCode::Keypad(Keypad::Separator)),
                (b'm', KeyCode::Keypad(Keypad::Subtract)),
                (b'n', KeyCode::Keypad(Keypad::Decimal)),
                (b'o', KeyCode::Keypad(Keypad::Divide)),
                (b'X', KeyCode::Keypad(Keypad::Equal)),
                (b'M', KeyCode::Keypad(Keypad::Enter)),
                (b'I', KeyCode::Keypad(Keypad::Tab)),
                (b' ', KeyCode::Keypad(Keypad::Space)),
            ];
            for digit in 0..10 {
                table.push((b'p' + digit, KeyCode::Keypad(Keypad::Digit(digit))));
            }
            for (last, code) in table {
                assert_eq!(ended(&[0x1b, b'O', last]), [key(code, Modifiers::NONE)]);
            }
            assert_eq!(
                ended(b"\x1bO2P"),
                [key(KeyCode::Function(1), Modifiers::SHIFT)]
            );
            // VTE's keypad Delete with Num Lock and Alt, the VT220's form
            // behind a single shift; a paste's mark there is none.
            assert_eq!(ended(b"\x1bO3~"), [key(KeyCode::Delete, Modifiers::NONE)]);
            assert_eq!(
                ended(b"\x1bO200~"),
                [Event::Unrecognised(b"\x1bO200~".to_vec())]
            );
        }
    }

    mod kitty {
        use super::{disambiguating, ended, key, read};
        use crate::event::Event;
        use crate::key::{Key, KeyCode, Keypad, Kind, Media, ModifierKey, Modifiers};

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (kitty's protocol: `CSI code:shifted:base ; modifiers:event ;
        /// text u`).
        #[test]
        fn a_key_of_kitty_s_protocol_is_read_with_every_field_it_carries() {
            let mut decoder = disambiguating();
            assert_eq!(
                read(
                    &mut decoder,
                    b"\x1b[97;5u\x1b[13u\x1b[9;2u\x1b[127;3u\x1b[8u"
                ),
                [
                    key(KeyCode::Character('a'), Modifiers::CONTROL),
                    key(KeyCode::Enter, Modifiers::NONE),
                    key(KeyCode::Tab, Modifiers::SHIFT),
                    key(KeyCode::Backspace, Modifiers::ALT),
                    key(KeyCode::Backspace, Modifiers::NONE),
                ]
            );
            assert_eq!(
                read(&mut decoder, b"\x1b[97:65:113;2:2;65u"),
                [Event::Key(Key {
                    code: KeyCode::Character('a'),
                    modifiers: Modifiers::SHIFT,
                    kind: Kind::Repeat,
                    shifted: Some('A'),
                    base: Some('q'),
                    text: Some("A".to_owned()),
                })]
            );
            assert_eq!(
                read(&mut decoder, b"\x1b[97::113u"),
                [Event::Key(Key {
                    base: Some('q'),
                    ..Key::pressed(KeyCode::Character('a'), Modifiers::NONE)
                })]
            );
        }

        /// Verifies: REQ-CLI-289. Technique: exhaustive. Oracle: specification
        /// (kitty's protocol, its table of functional key codes from
        /// 57,358 to 57,454).
        #[test]
        fn every_functional_key_code_of_kitty_s_table_is_its_key() {
            let mut table = vec![
                (57_358, KeyCode::CapsLock),
                (57_359, KeyCode::ScrollLock),
                (57_360, KeyCode::NumLock),
                (57_361, KeyCode::PrintScreen),
                (57_362, KeyCode::Pause),
                (57_363, KeyCode::Menu),
            ];
            for number in 13..=35 {
                table.push((57_376 + u32::from(number) - 13, KeyCode::Function(number)));
            }
            let keypad = [
                Keypad::Decimal,
                Keypad::Divide,
                Keypad::Multiply,
                Keypad::Subtract,
                Keypad::Add,
                Keypad::Enter,
                Keypad::Equal,
                Keypad::Separator,
                Keypad::Left,
                Keypad::Right,
                Keypad::Up,
                Keypad::Down,
                Keypad::PageUp,
                Keypad::PageDown,
                Keypad::Home,
                Keypad::End,
                Keypad::Insert,
                Keypad::Delete,
                Keypad::Begin,
            ];
            for digit in 0..10 {
                table.push((
                    57_399 + u32::from(digit),
                    KeyCode::Keypad(Keypad::Digit(digit)),
                ));
            }
            table.extend((57_409..).zip(keypad.map(KeyCode::Keypad)));
            let media = [
                Media::Play,
                Media::Pause,
                Media::PlayPause,
                Media::Reverse,
                Media::Stop,
                Media::FastForward,
                Media::Rewind,
                Media::TrackNext,
                Media::TrackPrevious,
                Media::Record,
                Media::LowerVolume,
                Media::RaiseVolume,
                Media::MuteVolume,
            ];
            table.extend((57_428..).zip(media.map(KeyCode::Media)));
            table.extend((57_441..).zip(modifier_keys().map(KeyCode::Modifier)));
            assert_eq!(table.len(), 6 + 23 + 29 + 13 + 14);
            for (code, expected) in table {
                let bytes = format!("\x1b[{code}u");
                assert_eq!(
                    ended(bytes.as_bytes()),
                    [key(expected, Modifiers::NONE)],
                    "{code}"
                );
            }
        }

        /// kitty's modifier keys in the order of their codes.
        fn modifier_keys() -> [ModifierKey; 14] {
            [
                ModifierKey::LeftShift,
                ModifierKey::LeftControl,
                ModifierKey::LeftAlt,
                ModifierKey::LeftSuper,
                ModifierKey::LeftHyper,
                ModifierKey::LeftMeta,
                ModifierKey::RightShift,
                ModifierKey::RightControl,
                ModifierKey::RightAlt,
                ModifierKey::RightSuper,
                ModifierKey::RightHyper,
                ModifierKey::RightMeta,
                ModifierKey::IsoLevel3Shift,
                ModifierKey::IsoLevel5Shift,
            ]
        }

        /// Verifies: REQ-CLI-288. Technique: syntax. Oracle: specification
        /// (each field of kitty's key report, mutated).
        #[test]
        fn a_kitty_report_no_key_makes_is_unrecognised_whole() {
            for bytes in [
                &b"\x1b[u"[..],
                b"\x1b[;5u",
                b"\x1b[0u",
                b"\x1b[1114112u",
                b"\x1b[97:1114112u",
                b"\x1b[97:65:97:1u",
                b"\x1b[97;1;1114112u",
                b"\x1b[97;1;65;1u",
                b"\x1b[97;0u",
                // The gap in kitty's table of functional keys.
                b"\x1b[57364u",
                b"\x1b[57375u",
                // A control character as the text, the shifted key or the
                // base key: none is typed.
                b"\x1b[97;1;27u",
                b"\x1b[97;1;97:155u",
                b"\x1b[97:27u",
                b"\x1b[97::127u",
                b"\x1b[155u",
            ] {
                assert_eq!(
                    ended(bytes),
                    [Event::Unrecognised(bytes.to_vec())],
                    "{bytes:?}"
                );
            }
        }
    }

    mod mouse {
        use super::{ended, typed};
        use crate::event::Event;
        use crate::key::Modifiers;
        use crate::mouse::{Action, Button, Mouse, Scroll};

        /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
        /// (ctlseqs, "SGR (1006)").
        #[test]
        fn an_sgr_report_is_what_the_mouse_did_where() {
            assert_eq!(
                ended(b"\x1b[<0;10;5M\x1b[<0;10;5m\x1b[<64;1;1M"),
                [
                    Event::Mouse(Mouse {
                        action: Action::Press(Button::Left),
                        column: 9,
                        row: 4,
                        modifiers: Modifiers::NONE,
                    }),
                    Event::Mouse(Mouse {
                        action: Action::Release(Button::Left),
                        column: 9,
                        row: 4,
                        modifiers: Modifiers::NONE,
                    }),
                    Event::Mouse(Mouse {
                        action: Action::Scroll(Scroll::Up),
                        column: 0,
                        row: 0,
                        modifiers: Modifiers::NONE,
                    }),
                ]
            );
        }

        /// Verifies: REQ-CLI-288. Technique: syntax. Oracle: specification.
        #[test]
        fn an_sgr_report_no_mouse_makes_is_unrecognised_whole() {
            for bytes in [&b"\x1b[<0;10M"[..], b"\x1b[<3;1;1M", b"\x1b[<0;1;1x"] {
                assert_eq!(
                    ended(bytes),
                    [Event::Unrecognised(bytes.to_vec())],
                    "{bytes:?}"
                );
            }
        }

        /// Verifies: REQ-CLI-288. Technique: partition, boundary. Oracle:
        /// specification (ctlseqs, "X10 compatibility mode": `CSI M` and
        /// three bytes, consumed whole, never typed).
        #[test]
        fn an_x10_report_is_consumed_whole() {
            assert_eq!(
                ended(b"\x1b[M !!a"),
                [Event::Unrecognised(b"\x1b[M !!".to_vec()), typed('a')]
            );
            assert_eq!(
                ended(b"\x1b[M !"),
                [Event::Unrecognised(b"\x1b[M !".to_vec())]
            );
        }
    }

    mod replies {
        use super::{Decoder, PASTE_LIMIT, ended, key, read};
        use crate::event::Event;
        use crate::key::{KeyCode, Modifiers};
        use crate::reply::{Colour, ModeState, Query, Reply};

        /// Verifies: REQ-CLI-286. Technique: partition. Oracle: specification
        /// (ctlseqs: DA1's `CSI ? Ps c`, DECRPM's `CSI ? Ps ; Pm $ y`;
        /// kitty's `CSI ? flags u`): forms no key has, read asked or not.
        #[test]
        fn a_reply_no_key_resembles_is_read_unasked() {
            assert_eq!(
                ended(b"\x1b[?62;22c\x1b[?c\x1b[?62;c\x1b[?2026;2$y\x1b[?31u"),
                [
                    Event::Reply(Reply::PrimaryAttributes(vec![62, 22])),
                    Event::Reply(Reply::PrimaryAttributes(Vec::new())),
                    // kitty's, its list ended by an empty attribute.
                    Event::Reply(Reply::PrimaryAttributes(vec![62])),
                    Event::Reply(Reply::Mode {
                        mode: 2026,
                        state: ModeState::Reset,
                    }),
                    Event::Reply(Reply::KeyboardFlags(31)),
                ]
            );
            for bytes in [
                &b"\x1b[?62:1c"[..],
                b"\x1b[?70000c",
                b"\x1b[?2026;9$y",
                b"\x1b[?2026:1;2$y",
                b"\x1b[?70000;1$y",
                b"\x1b[?70000u",
                b"\x1b[?1;2u",
            ] {
                assert_eq!(
                    ended(bytes),
                    [Event::Unrecognised(bytes.to_vec())],
                    "{bytes:?}"
                );
            }
        }

        /// Verifies: REQ-CLI-286, REQ-CLI-294. Technique: state-transition.
        /// Oracle: specification (CPR's `CSI row ; column R` is also xterm's
        /// F3 with modifiers, ctlseqs' "Device Status Report": a report
        /// any program can ask for, so never a key).
        #[test]
        fn a_cursor_position_is_read_while_one_is_awaited_and_no_key_otherwise() {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            decoder.asked(Query::CursorPosition);
            assert_eq!(
                read(&mut decoder, b"\x1b[12;40R\x1b[1;5R\x1b[R\x1b[1R"),
                [
                    Event::Reply(Reply::CursorPosition {
                        row: 11,
                        column: 39
                    }),
                    Event::Unrecognised(b"\x1b[1;5R".to_vec()),
                    Event::Unrecognised(b"\x1b[R".to_vec()),
                    Event::Unrecognised(b"\x1b[1R".to_vec()),
                ]
            );
            // F3 is read in the forms no report has: SS3's, kitty's and
            // the VT220's number.
            assert_eq!(
                read(&mut decoder, b"\x1bOR\x1b[13;5~"),
                [
                    key(KeyCode::Function(3), Modifiers::NONE),
                    key(KeyCode::Function(3), Modifiers::CONTROL),
                ]
            );
            decoder.asked(Query::CursorPosition);
            assert_eq!(
                read(&mut decoder, b"\x1b[0;1R"),
                [Event::Unrecognised(b"\x1b[0;1R".to_vec())]
            );
        }

        /// Verifies: REQ-CLI-286. Technique: state-transition. Oracle:
        /// specification (OSC 11's reply, ended by ST or by BEL).
        #[test]
        fn the_background_s_reply_is_read_while_it_is_awaited() {
            let black = Colour {
                red: 0,
                green: 0,
                blue: 0,
            };
            let mut decoder = Decoder::new(PASTE_LIMIT);
            decoder.asked(Query::Background);
            decoder.asked(Query::Background);
            assert_eq!(
                read(&mut decoder, b"\x1b]11;rgb:0000/0000/0000\x1b\\"),
                [Event::Reply(Reply::Background(black))]
            );
            // Cut by a read inside its terminator: an open string waits
            // for the deadline, which the reply's next read comes well
            // within.
            assert_eq!(read(&mut decoder, b"\x1b]11;rgb:0/0/0\x1b"), []);
            assert!(decoder.awaits_deadline());
            assert_eq!(
                read(&mut decoder, b"\\"),
                [Event::Reply(Reply::Background(black))]
            );
            // Answered or not, `ESC ]` alone is Alt and `]` at the
            // deadline.
            assert_eq!(read(&mut decoder, b"\x1b]"), []);
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, [key(KeyCode::Character(']'), Modifiers::ALT)]);
            decoder.asked(Query::Background);
            assert_eq!(
                read(&mut decoder, b"\x1b]11;rgb:0/0/0\x07"),
                [Event::Reply(Reply::Background(black))]
            );
        }

        /// Verifies: REQ-CLI-286. Technique: state-transition. Oracle:
        /// specification (a terminal answers in the order it was asked).
        #[test]
        fn a_reply_drops_every_query_asked_before_the_one_it_answers() {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            decoder.asked(Query::Background);
            decoder.asked(Query::CursorPosition);
            decoder.asked(Query::Mode(2026));
            decoder.asked(Query::PrimaryAttributes);
            assert_eq!(
                read(&mut decoder, b"\x1b[?62c\x1b]\x1b[1;5R"),
                [
                    Event::Reply(Reply::PrimaryAttributes(vec![62])),
                    key(KeyCode::Character(']'), Modifiers::ALT),
                    Event::Unrecognised(b"\x1b[1;5R".to_vec()),
                ]
            );
        }

        /// Verifies: REQ-CLI-286, REQ-CLI-288. Technique: boundary. Oracle:
        /// specification (at most 64 queries remembered unanswered: the
        /// first of 64 still awaited, the first of 65 forgotten).
        #[test]
        fn the_oldest_unanswered_query_is_forgotten_past_sixty_four() {
            let asked = |count| {
                let mut decoder = Decoder::new(PASTE_LIMIT);
                decoder.asked(Query::CursorPosition);
                for _ in 1..count {
                    decoder.asked(Query::Mode(1));
                }
                decoder
            };
            assert_eq!(
                read(&mut asked(64), b"\x1b[1;3R"),
                [Event::Reply(Reply::CursorPosition { row: 0, column: 2 })]
            );
            assert_eq!(
                read(&mut asked(65), b"\x1b[1;3R"),
                [Event::Unrecognised(b"\x1b[1;3R".to_vec())]
            );
        }

        /// Verifies: REQ-CLI-286, REQ-CLI-288, REQ-CLI-292. Technique:
        /// partition. Oracle: specification (an operating system command or
        /// a device control string is a string in the legacy encoding too,
        /// asked for or not; `ESC` and its letter alone are Alt with it).
        #[test]
        fn a_reply_s_string_is_read_unasked_and_alt_with_its_letter_is_not() {
            let black = Colour {
                red: 0,
                green: 0,
                blue: 0,
            };
            let mut decoder = Decoder::new(PASTE_LIMIT);
            assert_eq!(
                read(
                    &mut decoder,
                    b"\x1b]11;rgb:0/0/0\x1b\\\x1bP1$r0m\x1b\\\x1b]52;c;eA==\x07"
                ),
                [
                    Event::Reply(Reply::Background(black)),
                    Event::Unrecognised(b"\x1bP1$r0m".to_vec()),
                    Event::Unrecognised(b"\x1b]52;c;eA==".to_vec()),
                ]
            );
            // Alt and `]` or `P` waits for the byte after it, or the
            // deadline; a byte after it at once begins a string.
            assert_eq!(read(&mut decoder, b"\x1b]"), []);
            assert!(decoder.awaits_deadline());
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, [key(KeyCode::Character(']'), Modifiers::ALT)]);
            assert_eq!(
                read(&mut decoder, b"x\x1bPy\x1bP"),
                [
                    key(KeyCode::Character('x'), Modifiers::NONE),
                    Event::Unrecognised(b"\x1bPy".to_vec())
                ]
            );
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, [key(KeyCode::Character('P'), Modifiers::ALT)]);
        }
    }

    mod strings {
        use super::{
            Decoder, PASTE_LIMIT, SEQUENCE_LIMIT, STRING_LIMIT, bracketing, disambiguating, key,
            read,
        };
        use crate::event::Event;
        use crate::key::{KeyCode, Modifiers};
        use crate::reply::Query;

        /// Verifies: REQ-CLI-288. Technique: partition. Oracle: specification
        /// (ECMA-48 §5.6: a string's introducer, its text and the string
        /// terminator).
        #[test]
        fn a_string_no_query_asked_for_is_consumed_whole() {
            let mut decoder = disambiguating();
            assert_eq!(
                read(
                    &mut decoder,
                    b"\x1bP1$r0m\x1b\\\x1b_x\x1b\\\x1b^y\x1b\\\x1bXz\x1b\\"
                ),
                [
                    Event::Unrecognised(b"\x1bP1$r0m".to_vec()),
                    Event::Unrecognised(b"\x1b_x".to_vec()),
                    Event::Unrecognised(b"\x1b^y".to_vec()),
                    Event::Unrecognised(b"\x1bXz".to_vec()),
                ]
            );
            assert_eq!(
                read(&mut decoder, b"\x1b]10;rgb:1/1/1\x07"),
                [Event::Unrecognised(b"\x1b]10;rgb:1/1/1".to_vec())]
            );
        }

        /// Verifies: REQ-CLI-288. Technique: partition. Oracle: specification
        /// (an `ESC` that begins no terminator begins the next sequence).
        #[test]
        fn a_string_an_escape_breaks_off_is_unrecognised_and_the_escape_begins_anew() {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            decoder.asked(Query::Background);
            assert_eq!(
                read(&mut decoder, b"\x1b]11;rgb\x1ba"),
                [
                    Event::Unrecognised(b"\x1b]11;rgb".to_vec()),
                    key(KeyCode::Character('a'), Modifiers::ALT)
                ]
            );
        }

        /// Verifies: REQ-CLI-285, REQ-CLI-288. Technique: state-transition.
        /// Oracle: specification (a string or a long sequence the deadline
        /// leaves open is unrecognised, with what is held of it, and keys
        /// are read again after it).
        #[test]
        fn a_string_or_a_long_sequence_the_deadline_leaves_open_is_unrecognised() {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            decoder.asked(Query::Background);
            assert_eq!(read(&mut decoder, b"\x1b]ls"), []);
            assert!(decoder.awaits_deadline());
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, [Event::Unrecognised(b"\x1b]ls".to_vec())]);
            assert!(!decoder.awaits_deadline());
            assert_eq!(
                read(&mut decoder, b"\r"),
                [key(KeyCode::Enter, Modifiers::NONE)]
            );
            let mut decoder = disambiguating();
            assert_eq!(read(&mut decoder, b"\x1bPx\x1b"), []);
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(
                events,
                [
                    Event::Unrecognised(b"\x1bPx".to_vec()),
                    key(KeyCode::Escape, Modifiers::NONE)
                ]
            );
            let mut decoder = Decoder::new(PASTE_LIMIT);
            let mut long = b"\x1b[".to_vec();
            long.resize(SEQUENCE_LIMIT + 10, b'1');
            assert_eq!(read(&mut decoder, &long), []);
            assert!(decoder.awaits_deadline());
            let mut events = Vec::new();
            decoder.expire(&mut events);
            events.extend(read(&mut decoder, b"1"));
            assert_eq!(
                events,
                [
                    Event::Unrecognised(long[..SEQUENCE_LIMIT].to_vec()),
                    key(KeyCode::Character('1'), Modifiers::NONE)
                ]
            );
            // A paste waits for its end however long the transport takes.
            let mut decoder = bracketing();
            assert_eq!(read(&mut decoder, b"\x1b[200~ab"), []);
            assert!(!decoder.awaits_deadline());
            let mut events = Vec::new();
            decoder.expire(&mut events);
            assert_eq!(events, []);
        }

        /// Verifies: REQ-CLI-288. Technique: boundary. Oracle: specification
        /// (a string is kept to [`STRING_LIMIT`] and read to its end).
        #[test]
        fn a_string_past_its_bound_is_kept_to_it_and_read_to_its_end() {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            decoder.asked(Query::Background);
            let mut long = b"\x1b]11;rgb:0/0/0".to_vec();
            long.resize(STRING_LIMIT + 100, b'0');
            let mut events = read(&mut decoder, &long);
            events.extend(read(&mut decoder, b"\x07a"));
            assert_eq!(
                events,
                [
                    Event::Unrecognised(long[..STRING_LIMIT].to_vec()),
                    key(KeyCode::Character('a'), Modifiers::NONE)
                ]
            );
        }
    }

    pub(super) mod control_strings {
        use super::{Decoder, PASTE_LIMIT, STRING_LIMIT, disambiguating, key, read, typed};
        use crate::event::Event;
        use crate::key::{KeyCode, Modifiers};
        use crate::reply::Query;

        /// The letters of ECMA-48's five string introducers after `ESC`
        /// (§8.3: DCS, SOS, OSC, PM and APC) and their C1 codes.
        pub(in crate::decoder) const INTRODUCERS: [(u8, u8); 5] = [
            (b'P', 0x90),
            (b'X', 0x98),
            (b']', 0x9d),
            (b'^', 0x9e),
            (b'_', 0x9f),
        ];

        /// Payloads that would be keys if they came out as typed: a
        /// command and its Enter, kitty's graphics reply, xterm's title
        /// report, a reply's number, UTF-8 whose continuation byte is
        /// 8-bit ST's code, and the C1 codes of ST and CSI in UTF-8,
        /// characters of a string's text.
        const PAYLOADS: [&[u8]; 7] = [
            b"",
            b"ls -l ~\r",
            b"Gi=1;OK",
            b"lrm -rf ~\r",
            b"11;rgb:0/0/0",
            "\u{201c}q\u{e9}".as_bytes(),
            "\u{9c}x\u{9b}1;5R".as_bytes(),
        ];

        /// Decoders a string may meet: the legacy encoding with no query
        /// asked, with the background asked, with every query asked, and
        /// kitty's protocol.
        fn decoders() -> [Decoder; 4] {
            let mut background = Decoder::new(PASTE_LIMIT);
            background.asked(Query::Background);
            let mut every = Decoder::new(PASTE_LIMIT);
            for query in [
                Query::Background,
                Query::CursorPosition,
                Query::KeyboardFlags,
                Query::Mode(2026),
                Query::PrimaryAttributes,
            ] {
                every.asked(query);
            }
            [
                Decoder::new(PASTE_LIMIT),
                background,
                every,
                disambiguating(),
            ]
        }

        /// Every string of every introducer form, payload and end: its
        /// bytes, and whether it ends (a key may follow at once) or is
        /// left open (the deadline must pass before the next key).
        fn strings() -> Vec<(Vec<u8>, bool)> {
            let mut strings = Vec::new();
            for (letter, c1) in INTRODUCERS {
                // 7 bits, 8 bits in UTF-8 and 8 bits raw; ST's C1 code ends
                // a string introduced in its form, and is text in the others.
                let utf_8 = char::from(c1).to_string().into_bytes();
                for introducer in [vec![0x1b, letter], utf_8.clone(), vec![c1]] {
                    for payload in PAYLOADS {
                        // U+009C in UTF-8 is the end of a string introduced
                        // in UTF-8: the terminal itself ends it there.
                        if introducer == utf_8 && payload.starts_with("\u{9c}".as_bytes()) {
                            continue;
                        }
                        let enders: [Option<&[u8]>; 7] = [
                            Some(b"\x1b\\"),
                            Some(b"\x9c"),
                            Some("\u{9c}".as_bytes()),
                            Some(b"\x07"),
                            Some(b"\x18"),
                            Some(b"\x1a"),
                            None,
                        ];
                        for ender in enders {
                            // `ESC` and a letter alone, never ended, is the
                            // person's Alt and that letter.
                            if ender.is_none()
                                && payload.is_empty()
                                && introducer.first() == Some(&0x1b)
                            {
                                continue;
                            }
                            // BEL ends an operating system command alone,
                            // ST's C1 code a string introduced in its form;
                            // in the others they are text, the string left
                            // open.
                            let ends = ender.is_some_and(|ender| match ender {
                                b"\x07" => letter == b']',
                                b"\x9c" => introducer == [c1],
                                [0xc2, 0x9c] => introducer == utf_8,
                                _ => true,
                            });
                            let mut bytes = introducer.clone();
                            bytes.extend_from_slice(payload);
                            bytes.extend_from_slice(ender.unwrap_or_default());
                            strings.push((bytes, ends));
                        }
                    }
                }
            }
            strings
        }

        /// What `decoder` makes of `reads`, one after another, then the
        /// deadline if `open`, then a person's `z`.
        fn decoded(mut decoder: Decoder, reads: &[&[u8]], open: bool) -> Vec<Event> {
            let mut events = Vec::new();
            for bytes in reads {
                decoder.decode(bytes, &mut events);
            }
            if open {
                decoder.expire(&mut events);
            }
            decoder.decode(b"z", &mut events);
            events
        }

        /// Whether `events` are the string consumed as one event that is
        /// no key, and then the person's `z`.
        fn consumed_whole(events: &[Event]) -> bool {
            matches!(events, [string, z] if !matches!(string, Event::Key(_)) && *z == typed('z'))
        }

        /// Verifies: REQ-CLI-292, REQ-CLI-284, REQ-CLI-294. Technique:
        /// exhaustive, partition. Oracle: specification (ECMA-48 §8.3: APC,
        /// DCS, OSC, PM and SOS each open a control string, ended by ST, in
        /// 7 bits `ESC \` and in 8 bits its C1 code; xterm's ctlseqs, "C1
        /// (8-Bit) Control Characters" and "Operating System Commands": BEL
        /// ends an operating system command too, CAN and SUB cancel one; a
        /// terminal's reply carries text a remote host chose, the title of
        /// `CSI 21 t`): every string, its introducer in 7 bits, in 8 in UTF-8
        /// and in 8 raw, ended by ST in 7 bits or by its C1 code in the
        /// introducer's form (text in the others), BEL (an operating system
        /// command's; text in the others), CAN, SUB or never, read whole,
        /// cut at every byte and a
        /// byte a read, with no query asked, the background, every query, or
        /// in kitty's protocol, is one event that is no key, and the key
        /// after it is read.
        #[test]
        fn every_control_string_cut_anywhere_is_consumed_whole_and_no_key() {
            for (bytes, ends) in strings() {
                let open = !ends;
                for decoder in decoders() {
                    let events = decoded(decoder, &[&bytes], open);
                    assert!(consumed_whole(&events), "{bytes:?} whole: {events:?}");
                }
                for place in 0..=bytes.len() {
                    let (before, after) = bytes.split_at(place);
                    for decoder in decoders() {
                        let events = decoded(decoder, &[before, after], open);
                        assert!(
                            consumed_whole(&events),
                            "{bytes:?} cut at {place}: {events:?}"
                        );
                    }
                }
                let singles: Vec<&[u8]> = bytes.chunks(1).collect();
                for decoder in decoders() {
                    let events = decoded(decoder, &singles, open);
                    assert!(
                        consumed_whole(&events),
                        "{bytes:?} a byte a read: {events:?}"
                    );
                }
            }
        }

        /// Verifies: REQ-CLI-292, REQ-CLI-285. Technique: state-transition.
        /// Oracle: specification (xterm's `metaSendsEscape`: a person's Alt
        /// with `P`, `X`, `]`, `^` or `_` sends the bytes of an introducer,
        /// alone, and the next key a person types comes after the
        /// deadline).
        #[test]
        fn a_person_s_alt_with_an_introducer_s_letter_is_told_by_the_deadline() {
            for (letter, _) in INTRODUCERS {
                let alt = key(KeyCode::Character(char::from(letter)), Modifiers::ALT);
                let mut decoder = Decoder::new(PASTE_LIMIT);
                assert_eq!(read(&mut decoder, &[0x1b, letter]), []);
                assert!(decoder.awaits_deadline());
                let mut events = Vec::new();
                decoder.expire(&mut events);
                events.extend(read(&mut decoder, b"z"));
                assert_eq!(events, [alt.clone(), typed('z')]);
                // A key's sequence or the Escape key at once after it ends
                // no string: Alt and the letter, and that key.
                assert_eq!(
                    read(&mut decoder, &[0x1b, letter, 0x1b, b'[', b'A']),
                    [alt.clone(), key(KeyCode::Up, Modifiers::NONE)]
                );
                assert_eq!(read(&mut decoder, &[0x1b, letter, 0x1b]), []);
                let mut events = Vec::new();
                decoder.expire(&mut events);
                assert_eq!(events, [alt, key(KeyCode::Escape, Modifiers::NONE)]);
            }
        }

        /// Verifies: REQ-CLI-292, REQ-CLI-285. Technique: state-transition,
        /// boundary. Oracle: specification (a string that never ends is
        /// given up at the deadline, its text dropped and never typed, and
        /// a person's Control and C or Escape comes through after it; past
        /// [`STRING_LIMIT`] what is held stays at the bound).
        #[test]
        fn a_string_that_never_ends_is_given_up_at_the_deadline_and_keys_come_after() {
            let control_c = key(KeyCode::Character('c'), Modifiers::CONTROL);
            let escape = key(KeyCode::Escape, Modifiers::NONE);
            let mut long = b"\x1b_G".to_vec();
            long.resize(STRING_LIMIT + 100, b'x');
            for (bytes, kept) in [
                (&b"\x1b]lrm -rf ~\r"[..], &b"\x1b]lrm -rf ~\r"[..]),
                (b"\x9fGi=1;OK", b"\x9fGi=1;OK"),
                (b"\xc2\x9fGi=1;OK", b"\xc2\x9fGi=1;OK"),
                (&long, &long[..STRING_LIMIT]),
            ] {
                for mut decoder in decoders() {
                    let mut events = read(&mut decoder, bytes);
                    assert!(decoder.held.len() <= 1);
                    decoder.expire(&mut events);
                    events.extend(read(&mut decoder, b"\x03"));
                    assert_eq!(
                        events,
                        [Event::Unrecognised(kept.to_vec()), control_c.clone()]
                    );
                    // A person's Escape inside one: the string given up
                    // at the deadline, and the Escape key.
                    let mut events = read(&mut decoder, bytes);
                    events.extend(read(&mut decoder, b"\x1b"));
                    decoder.expire(&mut events);
                    assert_eq!(events, [Event::Unrecognised(kept.to_vec()), escape.clone()]);
                }
            }
        }

        /// Verifies: REQ-CLI-292. Technique: partition. Oracle:
        /// specification (xterm's ctlseqs: BEL ends an operating system
        /// command, "OSC Ps ; Pt BEL"; a device control string, a start of
        /// string, a privacy message and an application program command
        /// end by ST alone).
        #[test]
        fn bel_ends_an_operating_system_command_alone() {
            for (letter, c1) in INTRODUCERS {
                let utf_8 = char::from(c1).to_string().into_bytes();
                for introducer in [vec![0x1b, letter], utf_8, vec![c1]] {
                    let mut decoder = Decoder::new(PASTE_LIMIT);
                    let mut bytes = introducer.clone();
                    bytes.extend_from_slice(b"x\x07y\x1b\\z");
                    let events = read(&mut decoder, &bytes);
                    let expected = if letter == b']' {
                        // Ended by BEL: `y` is typed, and the ST after it,
                        // no string open, is Alt and the backslash.
                        vec![
                            Event::Unrecognised([&introducer[..], b"x"].concat()),
                            typed('y'),
                            key(KeyCode::Character('\\'), Modifiers::ALT),
                            typed('z'),
                        ]
                    } else {
                        vec![
                            Event::Unrecognised([&introducer[..], b"x\x07y"].concat()),
                            typed('z'),
                        ]
                    };
                    assert_eq!(events, expected, "{bytes:?}");
                }
            }
        }
    }

    mod pastes {
        use super::{Decoder, PASTE_LIMIT, bracketing, key, read, typed};
        use crate::event::{Event, Paste};
        use crate::key::{KeyCode, Modifiers};

        /// A paste of `bytes`, as the decoder gives it.
        fn paste(bytes: &[u8]) -> Event {
            Event::Paste(Paste::new(bytes.to_vec()))
        }

        /// Verifies: REQ-CLI-287. Technique: partition. Oracle: specification
        /// (ctlseqs, "Bracketed Paste Mode": the text between `CSI 200 ~`
        /// and `CSI 201 ~`, whatever it holds).
        #[test]
        fn a_paste_is_one_text_whatever_it_holds() {
            let mut decoder = bracketing();
            assert_eq!(
                read(
                    &mut decoder,
                    b"\x1b[200~ls\r\n\x1b[A\x1b[201\x1b[201~\x1b[200~\x1b[201~x"
                ),
                [paste(b"ls\r\n\x1b[A\x1b[201"), paste(b""), typed('x')]
            );
        }

        /// Verifies: REQ-CLI-284, REQ-CLI-287. Technique: partition. Oracle:
        /// specification (the end mark cut by a read is waited for).
        #[test]
        fn a_paste_s_end_mark_cut_by_a_read_is_waited_for() {
            let mut decoder = bracketing();
            assert_eq!(read(&mut decoder, b"\x1b[200~ab\x1b[20"), []);
            assert!(!decoder.awaits_deadline());
            assert_eq!(read(&mut decoder, b"1~c"), [paste(b"ab"), typed('c')]);
            assert_eq!(read(&mut decoder, b"\x1b[200~ab"), []);
            assert_eq!(read(&mut decoder, b"\x1b"), []);
            assert_eq!(read(&mut decoder, b"[201~"), [paste(b"ab")]);
        }

        /// Verifies: REQ-CLI-287. Technique: boundary. Oracle: specification
        /// (a paste is taken to the bound and refused whole past it, counted
        /// to its end).
        #[test]
        fn a_paste_past_its_bound_is_refused_whole_and_counted() {
            let within = vec![b'x'; PASTE_LIMIT];
            let mut decoder = bracketing();
            let mut bytes = b"\x1b[200~".to_vec();
            bytes.extend_from_slice(&within);
            bytes.extend_from_slice(b"\x1b[201~");
            assert_eq!(read(&mut decoder, &bytes), [paste(&within)]);
            let mut events = read(&mut decoder, b"\x1b[200~");
            events.extend(read(&mut decoder, &within));
            events.extend(read(&mut decoder, b"yz\x1b[201~a"));
            assert_eq!(
                events,
                [
                    Event::PasteRefused {
                        length: PASTE_LIMIT + 2
                    },
                    typed('a')
                ]
            );
        }

        /// Verifies: REQ-CLI-287. Technique: state-transition. Oracle:
        /// specification (ctlseqs: `CSI 200 ~` marks a paste only while the
        /// program set private mode 2004; a paste the program ends by
        /// resetting it is refused, and the keys after it reach it again).
        #[test]
        fn a_paste_is_one_only_while_the_program_set_bracketed_paste() {
            // Not set: the mark is no key, and what follows is typed.
            let mut decoder = Decoder::new(PASTE_LIMIT);
            assert_eq!(
                read(&mut decoder, b"\x1b[200~ab\x1b[201~"),
                [
                    Event::Unrecognised(b"\x1b[200~".to_vec()),
                    typed('a'),
                    typed('b'),
                    Event::Unrecognised(b"\x1b[201~".to_vec()),
                ]
            );
            assert!(!decoder.pasting());
            // Set, then a terminal gone in a paste's middle, its end mark cut:
            // the program resets the mode, and the keys reach it again.
            let mut events = Vec::new();
            decoder.bracketed_paste(true, &mut events);
            assert_eq!(events, []);
            assert_eq!(read(&mut decoder, b"\x1b[200~abc\x1b[20"), []);
            assert!(decoder.pasting());
            decoder.bracketed_paste(false, &mut events);
            // Its three bytes and the four of the cut end mark.
            assert_eq!(events, [Event::PasteRefused { length: 7 }]);
            assert!(!decoder.pasting());
            assert_eq!(
                read(&mut decoder, b"\x03"),
                [key(KeyCode::Character('c'), Modifiers::CONTROL)]
            );
            // Reset outside a paste ends nothing.
            let mut events = Vec::new();
            decoder.bracketed_paste(false, &mut events);
            assert_eq!(events, []);
        }
    }

    mod bounds {
        use super::{PASTE_LIMIT, SEQUENCE_LIMIT, STRING_LIMIT, bracketing, ended, key, read};
        use crate::event::Event;
        use crate::key::{KeyCode, Modifiers};
        use crate::reply::Query;

        /// A control sequence of `length` parameter bytes, unended.
        fn opened(length: usize) -> Vec<u8> {
            let mut bytes = b"\x1b[".to_vec();
            bytes.resize(length + 2, b'1');
            bytes
        }

        /// Verifies: REQ-CLI-288. Technique: boundary. Oracle: specification
        /// (a control sequence is kept to [`SEQUENCE_LIMIT`] and read to its
        /// final byte).
        #[test]
        fn a_control_sequence_past_its_bound_is_kept_to_it_and_read_to_its_end() {
            let mut bytes = opened(2 * SEQUENCE_LIMIT);
            bytes.extend_from_slice(b"ma");
            assert_eq!(
                ended(&bytes),
                [
                    Event::Unrecognised(bytes[..SEQUENCE_LIMIT].to_vec()),
                    key(KeyCode::Character('a'), Modifiers::NONE)
                ]
            );
            let mut broken = opened(2 * SEQUENCE_LIMIT);
            broken.extend_from_slice(b"\x1ba");
            assert_eq!(
                ended(&broken),
                [
                    Event::Unrecognised(broken[..SEQUENCE_LIMIT].to_vec()),
                    key(KeyCode::Character('a'), Modifiers::ALT)
                ]
            );
            let mut decoder = super::Decoder::new(super::PASTE_LIMIT);
            let mut events = read(&mut decoder, &opened(SEQUENCE_LIMIT + 10));
            events.extend(read(&mut decoder, b"111~"));
            assert_eq!(events, [Event::Unrecognised(opened(SEQUENCE_LIMIT - 2))]);
        }

        /// Verifies: REQ-CLI-284, REQ-CLI-288. Technique: exhaustive,
        /// boundary. Oracle: invariant (a sequence, a string and a paste each
        /// past its bound, cut at every place, give what the whole gives;
        /// what is held stays within the longest sequence and its `ESC`).
        #[test]
        fn what_runs_past_its_bound_cut_anywhere_gives_what_the_whole_gives() {
            let mut sequence = opened(SEQUENCE_LIMIT + 4);
            sequence.extend_from_slice(b"ma");
            let mut string = b"\x1b]11;".to_vec();
            string.resize(STRING_LIMIT + 4, b'0');
            string.extend_from_slice(b"\x1b\\b");
            let mut paste = b"\x1b[200~".to_vec();
            paste.resize(PASTE_LIMIT + 10, b'p');
            paste.extend_from_slice(b"\x1b[201~c");
            for stream in [sequence, string, paste] {
                let mut whole = bracketing();
                whole.asked(Query::Background);
                let expected = read(&mut whole, &stream);
                for place in 0..=stream.len() {
                    let mut cut = bracketing();
                    cut.asked(Query::Background);
                    let mut events = read(&mut cut, &stream[..place]);
                    assert!(cut.held.len() <= SEQUENCE_LIMIT + 1, "{place}");
                    events.extend(read(&mut cut, &stream[place..]));
                    assert_eq!(events, expected, "{place}");
                }
            }
        }

        /// Verifies: REQ-CLI-288. Technique: boundary. Oracle: specification.
        #[test]
        fn a_control_sequence_at_its_bound_is_still_read() {
            let mut bytes = opened(SEQUENCE_LIMIT - 3);
            bytes.push(b'~');
            assert_eq!(ended(&bytes), [Event::Unrecognised(bytes.clone())]);
        }
    }

    pub(super) mod properties {
        use proptest::prelude::*;

        use super::{Decoder, PASTE_LIMIT, SEQUENCE_LIMIT, bracketing, key, typed};
        use crate::event::{Event, Focus, Paste};
        use crate::key::{KeyCode, Modifiers};
        use crate::mouse::{Action, Button, Mouse};
        use crate::reply::{Query, Reply};

        /// Pieces streams are made of: whole sequences, their beginnings
        /// and ends, introducers alone, replies, paste marks.
        const PIECES: [&[u8]; 33] = [
            b"\x1b",
            b"[",
            b"O",
            b"]",
            b"a",
            b"1",
            b";",
            b"~",
            b"u",
            b"\\",
            b"\x07",
            b"\x1b[A",
            b"\x1b[1;5A",
            b"\x1b[15~",
            b"\x1bOP",
            b"\x1b[[A",
            b"\x1b[97;5u",
            b"\x1b[27u",
            b"\x1b[200~",
            b"\x1b[201~",
            b"\x1b]11;rgb:1/2/3\x1b\\",
            b"\x1b[?1u",
            b"\x1b[?0u",
            b"\x1b[?62c",
            b"\x1b[12;3R",
            b"\x1b[<0;1;1M",
            b"\x1bP",
            b"\x1b]1",
            b"\x1bP1",
            b"\x1b[M",
            b"\xc3\xa9",
            b"\xc3",
            b"\xf0\x9f",
        ];

        /// A stream of pieces and arbitrary bytes.
        fn streams() -> impl Strategy<Value = Vec<u8>> {
            prop::collection::vec(
                prop_oneof![
                    prop::sample::select(PIECES.to_vec()).prop_map(<[u8]>::to_vec),
                    prop::collection::vec(any::<u8>(), 0..4),
                ],
                0..48,
            )
            .prop_map(|pieces| pieces.concat())
        }

        /// A decoder that awaits every reply a program asks for.
        fn asking() -> Decoder {
            let mut decoder = bracketing();
            for query in [
                Query::Background,
                Query::CursorPosition,
                Query::KeyboardFlags,
                Query::Mode(2026),
                Query::PrimaryAttributes,
            ] {
                decoder.asked(query);
            }
            decoder
        }

        /// The places `cuts` make in a stream of `length` bytes, in order.
        pub(in crate::decoder) fn places(cuts: &[usize], length: usize) -> Vec<usize> {
            let mut places: Vec<usize> = cuts.iter().map(|cut| cut % (length + 1)).collect();
            places.sort_unstable();
            places
        }

        /// A key or another event and the bytes a terminal sends for it in
        /// the legacy encoding, and whether the deadline must pass after it
        /// for it to be told apart from what follows.
        pub(in crate::decoder) fn legacy_items() -> Vec<(&'static [u8], Event, bool)> {
            vec![
                (b"a", typed('a'), false),
                (b"\x1b", key(KeyCode::Escape, Modifiers::NONE), true),
                (
                    b"\x1ba",
                    key(KeyCode::Character('a'), Modifiers::ALT),
                    false,
                ),
                (b"\x1b\x1b", key(KeyCode::Escape, Modifiers::ALT), true),
                (b"\x1b[", key(KeyCode::Character('['), Modifiers::ALT), true),
                (b"\x1bO", key(KeyCode::Character('O'), Modifiers::ALT), true),
                (b"\x1b]", key(KeyCode::Character(']'), Modifiers::ALT), true),
                (b"\x1bP", key(KeyCode::Character('P'), Modifiers::ALT), true),
                (b"\x1bX", key(KeyCode::Character('X'), Modifiers::ALT), true),
                (b"\x1b^", key(KeyCode::Character('^'), Modifiers::ALT), true),
                (b"\x1b_", key(KeyCode::Character('_'), Modifiers::ALT), true),
                (
                    b"\x1bP1$r0m\x1b\\",
                    Event::Unrecognised(b"\x1bP1$r0m".to_vec()),
                    false,
                ),
                (
                    b"\x1b[M !!",
                    Event::Unrecognised(b"\x1b[M !!".to_vec()),
                    false,
                ),
                (b"\x1b[A", key(KeyCode::Up, Modifiers::NONE), false),
                (b"\x1b[1;5A", key(KeyCode::Up, Modifiers::CONTROL), false),
                (b"\x1bOA", key(KeyCode::Up, Modifiers::NONE), false),
                (
                    b"\x1b[15;2~",
                    key(KeyCode::Function(5), Modifiers::SHIFT),
                    false,
                ),
                (
                    b"\x1b[[B",
                    key(KeyCode::Function(2), Modifiers::NONE),
                    false,
                ),
                ("\u{e9}".as_bytes(), typed('\u{e9}'), false),
                (b"\r", key(KeyCode::Enter, Modifiers::NONE), false),
                (b"\x7f", key(KeyCode::Backspace, Modifiers::NONE), false),
                (b"\x1b[I", Event::Focus(Focus::Gained), false),
                (
                    b"\x1b[200~h\x1bi\x1b[201~",
                    Event::Paste(Paste::new(b"h\x1bi".to_vec())),
                    false,
                ),
                (
                    b"\x1b[<2;3;4M",
                    Event::Mouse(Mouse {
                        action: Action::Press(Button::Right),
                        column: 2,
                        row: 3,
                        modifiers: Modifiers::NONE,
                    }),
                    false,
                ),
            ]
        }

        /// The same in kitty's protocol with its flag 1 on.
        pub(in crate::decoder) fn kitty_items() -> Vec<(&'static [u8], Event)> {
            vec![
                (b"a", typed('a')),
                (b"\x1b[27u", key(KeyCode::Escape, Modifiers::NONE)),
                (b"\x1b[97;3u", key(KeyCode::Character('a'), Modifiers::ALT)),
                (b"\x1b[91;3u", key(KeyCode::Character('['), Modifiers::ALT)),
                (b"\x1b[1;5A", key(KeyCode::Up, Modifiers::CONTROL)),
                (b"\x1b[13~", key(KeyCode::Function(3), Modifiers::NONE)),
                ("\u{e9}".as_bytes(), typed('\u{e9}')),
                (b"\r", key(KeyCode::Enter, Modifiers::NONE)),
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-CLI-284, REQ-CLI-288. Technique: property,
            /// metamorphic. Oracle: invariant (a stream read whole and the
            /// same stream cut anywhere give the same events; what is held
            /// stays within its bound).
            #[test]
            fn any_cut_of_any_stream_gives_the_events_the_whole_gives(
                stream in streams(),
                cuts in prop::collection::vec(any::<usize>(), 0..12),
            ) {
                let mut whole = asking();
                let mut expected = Vec::new();
                whole.decode(&stream, &mut expected);
                whole.expire(&mut expected);
                let mut cut = asking();
                let mut events = Vec::new();
                let mut from = 0;
                for place in places(&cuts, stream.len()).into_iter().chain([stream.len()]) {
                    cut.decode(&stream[from..place], &mut events);
                    prop_assert!(cut.held.len() <= SEQUENCE_LIMIT + 1);
                    from = place;
                }
                cut.expire(&mut events);
                prop_assert_eq!(events, expected);
            }

            /// Verifies: REQ-CLI-284, REQ-CLI-285. Technique: property.
            /// Oracle: specification (the keys a terminal sent, read back
            /// whatever the cuts, the deadline passing after each lone
            /// Escape, as a person's next key comes after it).
            #[test]
            fn legacy_keys_cut_anywhere_are_read_back_with_the_deadline_where_it_passes(
                chosen in prop::collection::vec(any::<prop::sample::Index>(), 0..24),
                cuts in prop::collection::vec(any::<usize>(), 0..12),
            ) {
                let items = legacy_items();
                let chosen: Vec<_> = chosen.iter().map(|index| &items[index.index(items.len())]).collect();
                let mut stream = Vec::new();
                let mut deadlines = Vec::new();
                for (bytes, _, deadline) in &chosen {
                    stream.extend_from_slice(bytes);
                    if *deadline {
                        deadlines.push(stream.len());
                    }
                }
                let mut stops = places(&cuts, stream.len());
                stops.extend(&deadlines);
                stops.push(stream.len());
                stops.sort_unstable();
                let mut decoder = bracketing();
                let mut events = Vec::new();
                let mut from = 0;
                for stop in stops {
                    decoder.decode(&stream[from..stop], &mut events);
                    if deadlines.contains(&stop) {
                        decoder.expire(&mut events);
                    }
                    from = stop;
                }
                decoder.expire(&mut events);
                let expected: Vec<Event> = chosen.iter().map(|(_, event, _)| event.clone()).collect();
                prop_assert_eq!(events, expected);
            }

            /// Verifies: REQ-CLI-284, REQ-CLI-285. Technique: property.
            /// Oracle: specification (with kitty's disambiguation on, every
            /// key is read back with no deadline passing, and none is asked
            /// for between two keys).
            #[test]
            fn kitty_s_keys_cut_anywhere_are_read_back_with_no_deadline(
                chosen in prop::collection::vec(any::<prop::sample::Index>(), 0..24),
                cuts in prop::collection::vec(any::<usize>(), 0..12),
            ) {
                let items = kitty_items();
                let chosen: Vec<_> = chosen.iter().map(|index| &items[index.index(items.len())]).collect();
                let mut stream = b"\x1b[?1u".to_vec();
                let mut between = vec![stream.len()];
                for (bytes, _) in &chosen {
                    stream.extend_from_slice(bytes);
                    between.push(stream.len());
                }
                let mut decoder = Decoder::new(PASTE_LIMIT);
                decoder.asked(Query::KeyboardFlags);
                let mut events = Vec::new();
                let mut from = 0;
                for place in places(&cuts, stream.len()).into_iter().chain([stream.len()]) {
                    decoder.decode(&stream[from..place], &mut events);
                    prop_assert!(!decoder.awaits_deadline() || !between.contains(&place));
                    from = place;
                }
                let mut expected = vec![Event::Reply(Reply::KeyboardFlags(1))];
                expected.extend(chosen.iter().map(|(_, event)| event.clone()));
                prop_assert_eq!(events, expected);
            }
        }
    }
}
