// SPDX-License-Identifier: Apache-2.0

//! What real terminals send, read by the decoder (CONTRIBUTING §7a rule 18):
//! every row the recorder took of every peer -- each key with each
//! combination of the modifiers in each mode, the paste, the mouse, the
//! focus and the replies to the queries -- handed to a decoder read by
//! read, as the program got it, and the deadline passed after it, as the
//! person's next key comes later.
//!
//! The oracle is what the peer did: the key typed, the modifiers held, the
//! text pasted, the button pressed, the query asked. A key reads back as
//! that key, or as the key its bytes stand for where the legacy encoding
//! gives two keys one byte (Control and `[` is ESC); its character is the
//! shifted one only while Shift is held. Every modifier held is read, but
//! for Num Lock, which chooses a keypad key's own key, Shift folded into a
//! shifted character or Control into an Escape, and those the peer did not
//! send: a modifier the decoder does not read is allowed only where the
//! peer sent the very bytes for the same key without that modifier, which
//! no reader can tell apart. A reply answers a query its row asked, and
//! the primary attributes, which every terminal answers, are answered;
//! nothing is unrecognised. A row the peer itself makes no key of is named
//! as the peer's own and stands in the listing as it is read: a terminal
//! pasting its clipboard for Shift and Insert, xterm's Alt setting a
//! character's eighth bit, tmux writing a keypad
//! keysym as a character and `'` for Shift, Alt and Tab, the Linux console
//! composing a character for Alt and a keypad digit and sending F17 for
//! keypad Equal, kitty sending its paste's shortcut as a key. F3 with a
//! modifier in xterm's form, `CSI 1 ; m R`, the form of the cursor position
//! report any program can make the terminal send, is no key (REQ-CLI-294).
//!
//! What every row is read as stands in a listing a peer,
//! `tests/golden/decoded/<peer>.txt`: no oracle of its own, since it is
//! written from what the decoder read, but the change a new decoder or a
//! new recording makes, shown whole in review.

mod common;

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_terminal_input::{
    Action, Button, Decoder, ESCAPE_DEADLINE, Event, Focus, Key, KeyCode, Keypad, Kind, Modifiers,
    Query, Scroll,
};
use atomos_terminal_text::Foreign;
use atomos_testkit::golden;
use atomos_testkit::terminal_peers::PASTED;

use common::recordings::{RECORDED, ROWS};

/// Where the listings of what the decoder read are.
const DECODED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/decoded");

/// The corpus of the fuzz target `drive_terminal_input`.
const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fuzz/corpus/drive_terminal_input"
);

/// The bound of the pastes read: far above the recorded paste.
const PASTE_LIMIT: usize = 1 << 16;

/// One recorded row.
struct Row {
    /// The mode the program had set.
    mode: String,
    /// What was done: a key with its modifiers, a query, an act.
    input: String,
    /// Each read's bytes and the time since the read before it.
    reads: Vec<(Vec<u8>, Duration)>,
}

/// One peer's recording.
struct Recording {
    /// The peer's name.
    peer: String,
    /// What the peer answered when asked for kitty's flags after the
    /// disambiguating mode's push, as its header says: nothing where it
    /// answered nothing.
    confirmed: Vec<u8>,
    /// Its rows.
    rows: Vec<Row>,
}

/// The header line that says what a peer answered after the push.
const CONFIRMED: &str = "# kitty-disambiguate: the flags asked after the push: ";

/// Every peer's recording, in the order of their names.
fn recordings() -> Vec<Recording> {
    let mut paths: Vec<_> = std::fs::read_dir(RECORDED)
        .expect("the recordings")
        .map(|entry| entry.expect("a recording").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "tsv"))
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let text = std::fs::read_to_string(path).expect("a recording's text");
            let rows = ROWS
                .rows(&text)
                .map(|row| {
                    let [mode, input, reads] = row.expect("a recording's row").values;
                    Row {
                        mode: mode.to_owned(),
                        input: input.to_owned(),
                        reads: reads_of(reads),
                    }
                })
                .collect();
            let confirmed = text
                .lines()
                .find_map(|line| line.strip_prefix(CONFIRMED))
                .filter(|hex| *hex != "nothing")
                .map_or_else(Vec::new, hex_bytes);
            let peer = path.file_stem().expect("a peer's name").to_string_lossy();
            Recording {
                peer: peer.into_owned(),
                confirmed,
                rows,
            }
        })
        .collect()
}

/// A row's reads: `-`, or each `hex@microseconds` apart by a space.
fn reads_of(column: &str) -> Vec<(Vec<u8>, Duration)> {
    if column == "-" {
        return Vec::new();
    }
    column
        .split(' ')
        .map(|read| {
            let (hex, after) = read.split_once('@').expect("a read's time");
            let bytes = hex
                .as_bytes()
                .chunks(2)
                .map(|pair| {
                    let pair = std::str::from_utf8(pair).expect("hexadecimal digits");
                    u8::from_str_radix(pair, 16).expect("a byte")
                })
                .collect();
            (
                bytes,
                Duration::from_micros(after.parse().expect("microseconds")),
            )
        })
        .collect()
}

/// The bytes lower-case hexadecimal `hex` writes.
fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hexadecimal digits");
            u8::from_str_radix(pair, 16).expect("a byte")
        })
        .collect()
}

/// The query a row of the queries asked, all of atomos-tui's round for
/// `round`.
fn asked(input: &str) -> Vec<Query> {
    match input {
        "primary-attributes" => vec![Query::PrimaryAttributes],
        "keyboard-flags" => vec![Query::KeyboardFlags],
        "background" => vec![Query::Background],
        "cursor-position" => vec![Query::CursorPosition],
        "round" => vec![
            Query::Mode(2026),
            Query::KeyboardFlags,
            Query::Background,
            Query::PrimaryAttributes,
        ],
        _ => input
            .strip_prefix("mode-")
            .and_then(|mode| mode.parse().ok())
            .map(Query::Mode)
            .into_iter()
            .collect(),
    }
}

/// What `decoder` reads of `row`, read by read, the deadline passed after.
fn read_row(decoder: &mut Decoder, row: &Row) -> Vec<Event> {
    let mut events = Vec::new();
    for (bytes, _) in &row.reads {
        decoder.decode(bytes, &mut events);
    }
    decoder.expire(&mut events);
    events
}

/// The bytes of all `row`'s reads, one after another.
fn sent(row: &Row) -> Vec<u8> {
    row.reads
        .iter()
        .flat_map(|(bytes, _)| bytes.clone())
        .collect()
}

/// What a fresh decoder for `row` reads of it: told its queries and, in
/// the paste's mode, that bracketed paste is set; in kitty's
/// disambiguating mode first handed the peer's answer to the flags' query
/// after the push, `confirmed`, as a program reads it.
fn decoded(row: &Row, confirmed: &[u8]) -> Vec<Event> {
    let mut decoder = Decoder::new(PASTE_LIMIT);
    decoder.bracketed_paste(row.mode == "paste", &mut Vec::new());
    if row.mode == "kitty-disambiguate" {
        decoder.asked(Query::KeyboardFlags);
        let mut answer = Vec::new();
        decoder.decode(confirmed, &mut answer);
        decoder.expire(&mut answer);
    }
    for query in asked(&row.input) {
        decoder.asked(query);
    }
    read_row(&mut decoder, row)
}

/// A key's name in a row: its words, the modifiers held, and the key.
fn pressed(input: &str) -> (Modifiers, &str) {
    let mut words: Vec<&str> = input.split('+').collect();
    let name = words.pop().expect("a key");
    let held = words.iter().fold(Modifiers::NONE, |held, word| {
        held | match *word {
            "shift" => Modifiers::SHIFT,
            "alt" => Modifiers::ALT,
            "control" => Modifiers::CONTROL,
            "num-lock" => num_lock(),
            other => panic!("a modifier no row names: {other}"),
        }
    });
    (held, name)
}

/// Num Lock, which the set names no constant for: the modifiers Up is
/// read with under the modifier parameter 129, one more than Num Lock's
/// bit, held to that bit alone by the set's own word for it.
fn num_lock() -> Modifiers {
    let mut decoder = Decoder::new(PASTE_LIMIT);
    let mut events = Vec::new();
    decoder.decode(b"\x1b[1;129A", &mut events);
    let [Event::Key(key)] = events.as_slice() else {
        panic!("Up with Num Lock read as {events:?}");
    };
    assert_eq!(format!("{:?}", key.modifiers), "NUM_LOCK");
    key.modifiers
}

/// The character a text key types, and with Shift, in the US layout the
/// recorder's machine types in.
fn characters(name: &str) -> Option<(char, char)> {
    Some(match name {
        "space" => (' ', ' '),
        "a" => ('a', 'A'),
        "j" => ('j', 'J'),
        "o" => ('o', 'O'),
        "p" => ('p', 'P'),
        "left-bracket" => ('[', '{'),
        "right-bracket" => (']', '}'),
        "1" => ('1', '!'),
        "minus" => ('-', '_'),
        "semicolon" => (';', ':'),
        "slash" => ('/', '?'),
        "backslash" => ('\\', '|'),
        _ => return None,
    })
}

/// The key of the editing, cursor and function keys' names.
fn named(name: &str) -> Option<KeyCode> {
    Some(match name {
        "escape" => KeyCode::Escape,
        "enter" => KeyCode::Enter,
        "tab" => KeyCode::Tab,
        "backspace" => KeyCode::Backspace,
        "insert" => KeyCode::Insert,
        "delete" => KeyCode::Delete,
        "home" => KeyCode::Home,
        "end" => KeyCode::End,
        "page-up" => KeyCode::PageUp,
        "page-down" => KeyCode::PageDown,
        "up" => KeyCode::Up,
        "down" => KeyCode::Down,
        "left" => KeyCode::Left,
        "right" => KeyCode::Right,
        _ => KeyCode::Function(name.strip_prefix('f')?.parse().ok()?),
    })
}

/// The keys a keypad key's bytes may stand for: its own, its character,
/// and its editing or cursor key with Num Lock off.
fn keypad(name: &str) -> Option<Vec<KeyCode>> {
    let key = name.strip_prefix("keypad-")?;
    let (own, character, editing) = match key {
        "decimal" => (Keypad::Decimal, '.', Some(KeyCode::Delete)),
        "divide" => (Keypad::Divide, '/', None),
        "multiply" => (Keypad::Multiply, '*', None),
        "subtract" => (Keypad::Subtract, '-', None),
        "add" => (Keypad::Add, '+', None),
        "enter" => (Keypad::Enter, '\r', Some(KeyCode::Enter)),
        "equal" => (Keypad::Equal, '=', None),
        digit => {
            let digit: u8 = digit.parse().ok()?;
            let editing = [
                KeyCode::Insert,
                KeyCode::End,
                KeyCode::Down,
                KeyCode::PageDown,
                KeyCode::Left,
                KeyCode::Begin,
                KeyCode::Right,
                KeyCode::Home,
                KeyCode::Up,
                KeyCode::PageUp,
            ];
            (
                Keypad::Digit(digit),
                char::from(b'0' + digit),
                Some(*editing.get(usize::from(digit))?),
            )
        }
    };
    let mut codes = vec![KeyCode::Keypad(own), KeyCode::Character(character)];
    // The Linux console's application keypad, laid out as the VT100's:
    // PF2 to PF4, xterm's F2 to F4, for `/`, `*` and `-`, its comma for
    // `+`.
    codes.extend(match key {
        "divide" => Some(KeyCode::Function(2)),
        "multiply" => Some(KeyCode::Function(3)),
        "subtract" => Some(KeyCode::Function(4)),
        "add" => Some(KeyCode::Keypad(Keypad::Separator)),
        _ => None,
    });
    if let Some(editing) = editing {
        codes.push(editing);
        codes.push(match editing {
            KeyCode::Insert => KeyCode::Keypad(Keypad::Insert),
            KeyCode::Delete => KeyCode::Keypad(Keypad::Delete),
            KeyCode::End => KeyCode::Keypad(Keypad::End),
            KeyCode::Down => KeyCode::Keypad(Keypad::Down),
            KeyCode::PageDown => KeyCode::Keypad(Keypad::PageDown),
            KeyCode::Left => KeyCode::Keypad(Keypad::Left),
            KeyCode::Begin => KeyCode::Keypad(Keypad::Begin),
            KeyCode::Right => KeyCode::Keypad(Keypad::Right),
            KeyCode::Home => KeyCode::Keypad(Keypad::Home),
            KeyCode::Up => KeyCode::Keypad(Keypad::Up),
            KeyCode::PageUp => KeyCode::Keypad(Keypad::PageUp),
            other => other,
        });
    }
    if key == "enter" {
        codes.retain(|code| *code != KeyCode::Character('\r'));
    }
    Some(codes)
}

/// The key the control character that Control and `character` send in the
/// legacy encoding is read as, where it is another key's (the VT220's and
/// xterm's table): NUL for `2`, space and `@`, ESC for `3` and `[`, FS to
/// US for `4` to `7`, `\\`, `]`, `^`, `_`, `/` and `-`, DEL for `8` and `?`.
fn control_alias(character: char) -> Option<KeyCode> {
    Some(match character {
        '2' | ' ' | '@' => KeyCode::Character(' '),
        '3' | '[' => KeyCode::Escape,
        '4' | '\\' => KeyCode::Character('\\'),
        '5' | ']' => KeyCode::Character(']'),
        '6' | '^' => KeyCode::Character('^'),
        '7' | '_' | '/' | '-' => KeyCode::Character('_'),
        '8' | '?' => KeyCode::Backspace,
        _ => return None,
    })
}

/// The characters the key `name` types, plain and shifted: a keypad
/// digit's or operator's too.
fn typed_by(name: &str) -> Option<(char, char)> {
    characters(name).or_else(|| {
        let character = match name.strip_prefix("keypad-")? {
            "divide" => '/',
            "multiply" => '*',
            "subtract" => '-',
            "add" => '+',
            "decimal" => '.',
            "equal" => '=',
            digit => digit.chars().next().filter(char::is_ascii_digit)?,
        };
        Some((character, character))
    })
}

/// Whether `code` is a control character's alias for a character the key
/// `name` types (`control_alias`).
fn aliased(name: &str, code: KeyCode) -> bool {
    typed_by(name).is_some_and(|(plain, shifted)| {
        control_alias(plain) == Some(code) || control_alias(shifted) == Some(code)
    })
}

/// Whether `code` is what the key `name` sends, or what its bytes stand
/// for where the legacy encoding gives two keys one byte: Control with a
/// character its control character (`control_alias`); Control and Enter a
/// line feed, Control and `j`; and the VT220's F13 and up for F1 and up
/// with Shift or Control, and the Linux console's F11 to F20 for F1 to
/// F10 with Shift. A shifted character only while Shift is held.
fn agrees(name: &str, held: Modifiers, code: KeyCode) -> bool {
    let control = held.contains(Modifiers::CONTROL);
    if control && aliased(name, code) {
        return true;
    }
    if let Some((plain, shifted)) = characters(name) {
        return code == KeyCode::Character(plain)
            || (held.contains(Modifiers::SHIFT) && code == KeyCode::Character(shifted));
    }
    if let Some(codes) = keypad(name) {
        return codes.contains(&code);
    }
    match (named(name), code) {
        (Some(KeyCode::Function(pressed)), KeyCode::Function(read)) => {
            read == pressed
                || (read > pressed && (read - pressed) % 12 == 0)
                || (read == pressed + 10 && pressed <= 10)
        }
        (Some(KeyCode::Enter), KeyCode::Character('j')) => held.contains(Modifiers::CONTROL),
        (Some(expected), read) => expected == read,
        (None, _) => panic!("a key no row names: {name}"),
    }
}

/// What is wrong with how the decoder read `row`: nothing where it read
/// what the peer did.
fn finding(row: &Row, events: &[Event], recording: &Recording) -> Option<String> {
    if let Some(event) = events
        .iter()
        .find(|event| matches!(event, Event::Unrecognised(_)))
    {
        return Some(format!("unrecognised: {event:?}"));
    }
    let queries = asked(&row.input);
    if !queries.is_empty() {
        return reply_finding(&queries, events);
    }
    if row.reads.is_empty() {
        return None;
    }
    match (row.mode.as_str(), events) {
        ("paste", [Event::Paste(paste)]) => {
            // A terminal may send the pasted line feed as Enter's carriage
            // return.
            let escaped = |text: &str| Foreign::new(text.as_bytes()).escaped();
            let text = paste.text().escaped();
            let alike = text == escaped(PASTED) || text == escaped(&PASTED.replace('\n', "\r"));
            (!alike).then(|| format!("pasted {text:?}"))
        }
        // A notch of the wheel may be reported as several lines.
        ("mouse-sgr", [Event::Mouse(mouse), more @ ..])
            if more.iter().all(|event| *event == Event::Mouse(*mouse)) =>
        {
            let expected = match row.input.as_str() {
                "press-left" => Action::Press(Button::Left),
                "release-left" => Action::Release(Button::Left),
                "motion-left" => Action::Motion(Some(Button::Left)),
                "wheel-up" => Action::Scroll(Scroll::Up),
                "wheel-down" => Action::Scroll(Scroll::Down),
                other => return Some(format!("a mouse act no row names: {other}")),
            };
            (mouse.action != expected).then(|| format!("the mouse read as {mouse:?}"))
        }
        ("focus", [Event::Focus(focus)]) => {
            let expected = if row.input == "focus-in" {
                Focus::Gained
            } else {
                Focus::Lost
            };
            (*focus != expected).then(|| format!("the focus read as {focus:?}"))
        }
        (_, [Event::Key(key)]) => key_finding(row, key, recording),
        _ => Some(format!("read as {events:?}")),
    }
}

/// What is wrong with the replies `events` to `queries`: a reply to no
/// query asked, anything but a reply, or no primary attributes where they
/// were asked.
fn reply_finding(queries: &[Query], events: &[Event]) -> Option<String> {
    for event in events {
        let Event::Reply(reply) = event else {
            return Some(format!("a reply's row read as {event:?}"));
        };
        if !queries.iter().any(|query| query.answered_by(reply)) {
            return Some(format!("{reply:?} answers nothing asked"));
        }
    }
    let attributes = events.iter().any(
        |event| matches!(event, Event::Reply(reply) if Query::PrimaryAttributes.answered_by(reply)),
    );
    (queries.contains(&Query::PrimaryAttributes) && !attributes)
        .then(|| "the primary attributes went unanswered".to_owned())
}

/// The modifiers a row may hold that a key's bytes may carry: not Num
/// Lock, which the legacy encoding never carries and kitty's carries only
/// for keys that type nothing, and which chooses a keypad key's own key.
const MODIFIERS: [Modifiers; 3] = [Modifiers::SHIFT, Modifiers::ALT, Modifiers::CONTROL];

/// The modifiers in `held` that `read` lacks.
fn lacking(held: Modifiers, read: Modifiers) -> Vec<Modifiers> {
    MODIFIERS
        .into_iter()
        .filter(|modifier| held.contains(*modifier) && !read.contains(*modifier))
        .collect()
}

/// What is wrong with `key` as the read of `row`'s key, in `recording`.
fn key_finding(row: &Row, key: &Key, recording: &Recording) -> Option<String> {
    let (held, name) = pressed(&row.input);
    if key.kind != Kind::Press {
        return Some(format!("a {:?} read", key.kind));
    }
    if !held.contains(key.modifiers) {
        return Some(format!("{:?} read, {held:?} held", key.modifiers));
    }
    if !agrees(name, held, key.code) {
        return Some(format!("{:?} read", key.code));
    }
    // Shift folded into a shifted character, into a keypad key's other key
    // (Shift turns Num Lock round there) or into a higher function key;
    // Control into a control character's alias or a higher function key.
    let further = matches!(
        (named(name), key.code),
        (Some(KeyCode::Function(pressed)), KeyCode::Function(read)) if read != pressed
    );
    let folded = |modifier: &Modifiers| match *modifier {
        Modifiers::SHIFT => {
            further
                || name.starts_with("keypad-")
                || characters(name).is_some_and(|(plain, shifted)| {
                    shifted != plain
                        && (key.code == KeyCode::Character(shifted)
                            || (control_alias(shifted) == Some(key.code)
                                && control_alias(plain) != Some(key.code)))
                })
        }
        Modifiers::CONTROL => further || aliased(name, key.code),
        _ => false,
    };
    // A modifier the peer sends the same key's bytes with and without was
    // not sent.
    let bytes = sent(row);
    let unsent = |modifier: &Modifiers| {
        recording.rows.iter().any(|other| {
            let (other_held, other_name) = pressed(&other.input);
            other.mode == row.mode
                && other_name == name
                && !other_held.contains(*modifier)
                && sent(other) == bytes
        })
    };
    let lost: Vec<Modifiers> = lacking(held, key.modifiers)
        .into_iter()
        .filter(|modifier| !folded(modifier) && !unsent(modifier))
        .collect();
    (!lost.is_empty()).then(|| format!("{:?} read, {held:?} held", key.modifiers))
}

/// Why `row` of `peer` is the peer's own doing, which no reader can mend:
/// nothing where it is not.
fn peer_s_own(peer: &str, row: &Row, events: &[Event]) -> Option<&'static str> {
    let (held, name) = pressed(&row.input);
    let bytes = sent(row);
    let pasted = [PASTED.to_owned(), PASTED.replace('\n', "\r")]
        .iter()
        .any(|text| {
            bytes
                .windows(text.len())
                .any(|window| window == text.as_bytes())
        });
    match (peer, events) {
        // A terminal pastes its clipboard or its selection for Shift and
        // Insert, the keypad's too, and xterm once for the mouse.
        _ if pasted && row.mode != "paste" => Some("a paste of the clipboard"),
        // xterm's Alt sets a character's eighth bit (its default,
        // `eightBitInput`), and the character is written as UTF-8.
        // A C1 control so made is unrecognised.
        ("xterm", [Event::Key(key)])
            if held.contains(Modifiers::ALT)
                && matches!(key.code, KeyCode::Character('\u{a0}'..='\u{ff}')) =>
        {
            Some("Alt as the eighth bit")
        }
        ("xterm", [Event::Unrecognised(bytes)])
            if held.contains(Modifiers::ALT) && matches!(bytes.as_slice(), [0xc2, 0x80..=0x9f]) =>
        {
            Some("Alt as the eighth bit")
        }
        // The Linux console's Alt and keypad digits compose a character by
        // its decimal code, and its keymap gives keypad Equal F17's
        // sequence.
        ("linux-console", _)
            if held.contains(Modifiers::ALT)
                && name
                    .strip_prefix("keypad-")
                    .is_some_and(|key| key.len() == 1) =>
        {
            Some("a character composed by its code")
        }
        ("linux-console", _) if name == "keypad-equal" => Some("F17 by the keymap"),
        // tmux sends `'` for Shift, Alt and Tab.
        ("tmux", [Event::Key(key)]) if name == "tab" && key.code == KeyCode::Character('\'') => {
            Some("an apostrophe for Shift, Alt and Tab")
        }
        // kitty sent its paste's shortcut, Control, Shift and `v`, as a key:
        // its paste is not recorded.
        ("kitty", [Event::Key(key)])
            if row.mode == "paste" && key.code == KeyCode::Character('v') =>
        {
            Some("the paste's shortcut sent as a key")
        }
        // tmux hands on a keypad key's X keysym that foot sent in
        // `modifyOtherKeys`'s form as the character of that code point.
        ("tmux", [Event::Key(key)])
            if name.starts_with("keypad-")
                && matches!(key.code, KeyCode::Character('\u{ff80}'..='\u{ffbd}')) =>
        {
            Some("a keysym written as a character")
        }
        _ => None,
    }
}

/// Why `row`, a key the decoder reads as no key, is not read: F3 with a
/// modifier in xterm's form, `CSI 1 ; m R`, which is also the cursor
/// position report any program can make the terminal send, and so is never
/// a key (REQ-CLI-294); nothing where it is not that.
fn report_s_form(row: &Row, events: &[Event]) -> Option<&'static str> {
    let bytes = sent(row);
    let form = bytes
        .strip_prefix(b"\x1b[1;")
        .and_then(|rest| rest.strip_suffix(b"R"))
        .is_some_and(|modifiers| !modifiers.is_empty() && modifiers.iter().all(u8::is_ascii_digit));
    (form && asked(&row.input).is_empty() && *events == [Event::Unrecognised(bytes)])
        .then_some("F3 with a modifier in a cursor position report's form")
}

/// `events` as a listing writes them, in ASCII.
fn listed(events: &[Event]) -> String {
    let words: Vec<String> = events
        .iter()
        .map(|event| match event {
            Event::Key(key) => format!("{:?} {:?}", key.code, key.modifiers),
            Event::Paste(paste) => format!("paste {:?}", paste.text().escaped()),
            other => format!("{other:?}"),
        })
        .collect();
    if words.is_empty() {
        return "-".to_owned();
    }
    // A listing is ASCII: every other character as Rust escapes it.
    words
        .join(", ")
        .chars()
        .map(|character| {
            if character.is_ascii() {
                character.to_string()
            } else {
                character.escape_unicode().to_string()
            }
        })
        .collect()
}

/// Verifies: REQ-CLI-289, REQ-CLI-286. Technique: exhaustive. Oracle:
/// specification (what each recorded peer did: the key typed, the
/// modifiers held, the text pasted, the query asked; a modifier unread only
/// where the peer sent the same bytes without it).
#[test]
fn every_recorded_peer_s_bytes_are_read_as_what_the_peer_did() {
    let recordings = recordings();
    assert!(!recordings.is_empty(), "no recordings in {RECORDED}");
    let mut findings = Vec::new();
    for recording in &recordings {
        let peer = &recording.peer;
        let mut listing = String::new();
        for row in &recording.rows {
            let events = decoded(row, &recording.confirmed);
            let own = peer_s_own(peer, row, &events).or_else(|| report_s_form(row, &events));
            if let Some(finding) = finding(row, &events, recording).filter(|_| own.is_none()) {
                findings.push(format!("{peer} {} {}: {finding}", row.mode, row.input));
            }
            let _ = writeln!(listing, "{}\t{}\t{}", row.mode, row.input, listed(&events));
        }
        golden::held(Path::new(DECODED).join(format!("{peer}.txt")), listing);
    }
    assert!(
        findings.is_empty(),
        "{} rows not read as what the peer did:\n{}",
        findings.len(),
        findings.join("\n")
    );
}

/// Verifies: REQ-CLI-285. Technique: exhaustive. Oracle: specification
/// (the gaps the recorded peers put between the reads of one key's
/// bytes).
#[test]
fn the_escape_deadline_is_longer_than_any_recorded_gap_inside_a_key() {
    let mut widest = (Duration::ZERO, String::new());
    for recording in &recordings() {
        // A reply's row holds several replies, and a paste is no key: the
        // deadline is for the bytes of one key.
        let keys = recording
            .rows
            .iter()
            .filter(|row| asked(&row.input).is_empty() && row.mode != "paste");
        for row in keys {
            for (_, after) in row.reads.iter().skip(1) {
                if *after > widest.0 {
                    widest = (
                        *after,
                        format!("{} {} {}", recording.peer, row.mode, row.input),
                    );
                }
            }
        }
    }
    assert!(
        widest.0 < ESCAPE_DEADLINE,
        "{} waited {:?} inside one key's bytes, the deadline {ESCAPE_DEADLINE:?}",
        widest.1,
        widest.0
    );
}

/// A seed of the fuzz target: what the program did, `asked`'s bits (the
/// queries asked -- the background, the cursor's place, kitty's flags, DA1
/// -- and bracketed paste set); a paste's bound of
/// 255 bytes, above the recorded paste; pieces of three bytes, so that the
/// target cuts every sequence; and `input`.
fn seed(asked: u8, input: Vec<u8>) -> Vec<u8> {
    let mut seed = vec![asked, u8::MAX, 2];
    seed.extend(input);
    seed
}

/// Verifies: REQ-CLI-289. Technique: exhaustive. Oracle: golden (the fuzz
/// target's seeds are each recorded peer's bytes, as the recordings now
/// hold them).
#[test]
fn the_fuzz_target_s_seeds_are_the_recorded_peers_bytes() {
    for recording in &recordings() {
        let of = |group: &str| -> Vec<u8> {
            recording
                .rows
                .iter()
                .filter(|row| {
                    let replies = !asked(&row.input).is_empty();
                    match group {
                        "replies" => replies,
                        "kitty" => !replies && row.mode == "kitty-disambiguate",
                        "acts" => matches!(row.mode.as_str(), "paste" | "mouse-sgr" | "focus"),
                        _ => {
                            !replies
                                && matches!(
                                    row.mode.as_str(),
                                    "normal" | "cursor-application" | "keypad-application"
                                )
                        }
                    }
                })
                .flat_map(sent)
                .collect()
        };
        let mut kitty = recording.confirmed.clone();
        kitty.extend(of("kitty"));
        let seeds = [
            ("keys", 0, of("keys")),
            ("kitty", 0b0100, kitty),
            ("acts", 0b1_0000, of("acts")),
            ("replies", 0b1111, of("replies")),
        ];
        // A group the peer sent nothing of -- the console, tmux and ssh
        // are not asked for the paste, the mouse and the focus -- has no
        // seed.
        for (group, asked, input) in seeds.into_iter().filter(|(_, _, input)| !input.is_empty()) {
            let path = Path::new(CORPUS).join(format!("{}-{group}", recording.peer));
            golden::held(path, seed(asked, input));
        }
    }
}
