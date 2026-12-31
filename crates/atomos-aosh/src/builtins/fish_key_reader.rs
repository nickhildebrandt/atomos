// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/fish_key_reader.rs`; a builtin alone
//! without the separate program's start, split by concern without `unwrap` or
//! `panic!`, a terminal on standard input asked by std in place of nix, the
//! terminal's modes restored, the message catalogue's look-up cut and its tests
//! added.
//!
//! The `fish_key_reader` builtin (`doc_src/cmds/fish_key_reader.rst`): it
//! reads keys from the terminal on standard input and prints, for each, the
//! `bind` command that binds it. Unlike `xxd` or `od -tx1z` it names the
//! keys, and it reads keys that are otherwise special, such as ctrl-c
//! (interrupt) or ctrl-d (end of file). It turns ICRNL off, so it tells
//! carriage return (ctrl-m) from newline (ctrl-j).
//!
//! With `--continuous` it reads until "exit" or "quit" is typed, or the
//! terminal's interrupt or end-of-file character twice in a row.

use std::fs::File;
use std::io::IsTerminal as _;
use std::ops::ControlFlow;
use std::os::fd::AsRawFd as _;

use libc::{VEOF, VINTR};
use nix::errno::Errno;
use nix::sys::termios::{SetArg, Termios, tcgetattr, tcsetattr};

use super::prelude::*;
use crate::{
    builtins::Error,
    common::{get_program_name, shell_modes},
    error_format, error_text,
    input::{
        CharEvent, ImplicitEvent, InputEventQueue, InputEventQueuer as _, KeyEvent, KeyInputEvent,
        match_key_event_to_key,
    },
    key::{Key, char_to_symbol},
    reader::{check_exit_loop_maybe_warning, set_shell_modes, signal_safe_reader_set_exit_signal},
    tty_handoff::TtyHandoff,
};

/// The command's name, as its messages give it.
const CMD: &wstr = L!("fish_key_reader");

/// What the command line asks of `fish_key_reader`.
#[derive(Default)]
struct Options {
    /// Read keys until asked to end, not one key.
    continuous: bool,
    /// Print the sequence each key was decoded from.
    verbose: bool,
}

/// What a key typed in `--continuous` mode asks of the reading.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// The reading ends.
    Exit,
    /// The reading goes on, after telling that one more ctrl-<letter> ends
    /// it.
    Warn(char),
    /// The reading goes on.
    Go,
}

/// How a reading of keys ended.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    /// As asked: one key read, or the person asked to end, or the Shell
    /// was asked to exit.
    Asked,
    /// The terminal reached its end of file: the Shell is to exit as on
    /// SIGHUP.
    EndOfFile,
}

/// Acts on how a reading ended: an end of file asks the Shell to exit as on
/// SIGHUP, by `set_exit_signal` (the reader's
/// `signal_safe_reader_set_exit_signal`).
fn end_reading(ending: &Ending, set_exit_signal: fn(i32)) {
    if *ending == Ending::EndOfFile {
        set_exit_signal(libc::SIGHUP);
    }
}

/// The terminal's interrupt and end-of-file characters, in that order: each
/// ends a `--continuous` reading when typed twice in a row.
fn exit_characters() -> [u8; 2] {
    let modes = shell_modes();
    [modes.control_chars[VINTR], modes.control_chars[VEOF]]
}

/// The letter that names the control character `byte` as ctrl-<letter>.
fn control_letter(byte: u8) -> char {
    char::from(byte.wrapping_add(0x60))
}

/// Decides what the keys typed in `--continuous` mode ask, the last one
/// last: one of `exit_characters` twice in a row, or "exit" or "quit", ends
/// the reading; one of `exit_characters` once is warned about.
fn verdict(recent: &[KeyEvent], exit_characters: [u8; 2]) -> Verdict {
    let Some((last, before)) = recent.split_last() else {
        return Verdict::Go;
    };
    for byte in exit_characters {
        let key = Key::from_single_byte(byte);
        if match_key_event_to_key(last, &key).is_some() {
            let again = before
                .last()
                .and_then(|previous| match_key_event_to_key(previous, &key))
                .is_some();
            return if again {
                Verdict::Exit
            } else {
                Verdict::Warn(control_letter(byte))
            };
        }
    }
    let Some(tail) = recent
        .len()
        .checked_sub(4)
        .and_then(|start| recent.get(start..))
    else {
        return Verdict::Go;
    };
    let typed = tail.iter().map(|key| key.codepoint);
    if typed.clone().eq("exit".chars()) || typed.eq("quit".chars()) {
        Verdict::Exit
    } else {
        Verdict::Go
    }
}

/// What `fish_key_reader` prints for the key `typed`: with `verbose`, the
/// sequence it was decoded from; the text it inserts, where that is not the
/// key's own character; then a `bind` command for the key, and one for its
/// shifted key and for its key on the base layout, where the terminal names
/// them.
fn explained(typed: &KeyInputEvent, verbose: bool) -> WString {
    let mut text = WString::new();
    if verbose {
        text.push_utfstr(L!("# decoded from: "));
        for (index, character) in typed.seq.chars().enumerate() {
            text.push_utfstr(&char_to_symbol(character, index == 0));
        }
        text.push('\n');
    }
    let event = &typed.key;
    let mut keys = vec![(event.key, "")];
    if event.shifted_codepoint != '\0' {
        let mut shifted = event.key;
        shifted.modifiers.shift = false;
        shifted.codepoint = event.shifted_codepoint;
        keys.push((shifted, "shifted key"));
    }
    // The text the terminal sent with the key, where it sent any.
    if event.associated_text[0] != '\0'
        && let Some(sent) = event.text_to_insert()
    {
        let inserted: WString = sent.collect();
        if inserted.char_count() > 1
            || inserted.as_char_slice().first() != event.codepoint_text().as_ref()
        {
            sprintf!(=> &mut text,
                "# text for insertion (not used for bind matching): %s\n",
                inserted
            );
        }
    }
    if let Some(base_layout_codepoint) = event.base_layout_codepoint() {
        let mut base_layout = event.key;
        base_layout.codepoint = base_layout_codepoint;
        keys.push((base_layout, "physical key"));
    }
    for (key, explanation) in keys {
        sprintf!(=> &mut text,
            "bind %s 'do something'%s%s\n",
            key,
            if explanation.is_empty() { "" } else { " # " },
            explanation,
        );
    }
    text
}

/// Reads keys from `queue` and prints for each what `explained` tells: one
/// key, or with `continuous` keys until the person asks to end, or until
/// the Shell is asked to exit; or until the terminal's end of file, which
/// the caller acts on (`end_reading`).
fn process_input(
    streams: &mut IoStreams,
    continuous: bool,
    verbose: bool,
    mut queue: InputEventQueue,
) -> Ending {
    let mut first_key_seen = false;
    let mut recent = vec![];
    streams.error.appendln("Press a key:\n");

    let mut handoff = TtyHandoff::new(|| {});
    handoff.enable_tty_protocols();

    while (!first_key_seen || continuous) && !check_exit_loop_maybe_warning(None) {
        let typed = match queue.readch() {
            CharEvent::Implicit(ImplicitEvent::Eof) => return Ending::EndOfFile,
            CharEvent::Key(typed) => typed,
            // No query is sent, so a query result, as every other event, is
            // passed over.
            CharEvent::Readline(_)
            | CharEvent::Command(_)
            | CharEvent::Implicit(_)
            | CharEvent::QueryResult(_) => continue,
        };
        streams.out.append(&explained(&typed, verbose));

        if continuous {
            recent.push(typed.key);
            match verdict(&recent, exit_characters()) {
                Verdict::Exit => {
                    streams.error.appendln("\nExiting at your request.");
                    break;
                }
                Verdict::Warn(letter) => {
                    streams
                        .error
                        .appendln(&sprintf!("Press ctrl-%c again to exit", letter));
                }
                Verdict::Go => {}
            }
        }

        first_key_seen = true;
    }
    Ending::Asked
}

/// The modes of `terminal`, to put back once the reading has ended.
fn terminal_modes(streams: &mut IoStreams, terminal: &File) -> Result<Termios, ErrorCode> {
    tcgetattr(terminal).map_err(|error| terminal_refused(streams, error))
}

/// Puts the modes of `terminal` back to `modes`, those it had before the
/// reading.
fn restore_modes(streams: &mut IoStreams, terminal: &File, modes: &Termios) -> BuiltinResult {
    tcsetattr(terminal, SetArg::TCSANOW, modes)
        .map_err(|error| terminal_refused(streams, error))?;
    Ok(SUCCESS)
}

/// Says that the terminal refused to give or take its modes (`error`), and
/// gives the status for it.
fn terminal_refused(streams: &mut IoStreams, error: Errno) -> ErrorCode {
    error_format!("cannot read or set the terminal's modes: %s", error.desc())
        .cmd(CMD)
        .finish(streams);
    STATUS_CMD_ERROR
}

/// Sets the terminal's modes, tells how a `continuous` reading ends, and
/// reads the keys from `queue`; says how the reading ended.
fn setup_and_process_keys(
    streams: &mut IoStreams,
    opts: &Options,
    queue: InputEventQueue,
) -> Ending {
    // The Shell's modes turn ICRNL off; the Shell sets them once it runs a
    // command, this program at once.
    set_shell_modes(streams.stdin_fd(), "fish_key_reader");

    if opts.continuous {
        let [interrupt, end_of_file] = exit_characters();
        streams.error.append(L!("\n"));
        streams
            .error
            .appendln("To terminate this program type \"exit\" or \"quit\" in this window,");
        streams.error.appendln(&sprintf!(
            "or press ctrl-%c or ctrl-%c twice in a row.",
            control_letter(interrupt),
            control_letter(end_of_file)
        ));
        streams.error.appendln(L!("\n"));
    }

    process_input(streams, opts.continuous, opts.verbose, queue)
}

/// Reads the command line: the options to read keys with, or the status
/// `fish_key_reader` ends with at once (help, version, a refusal).
fn parse_flags(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> ControlFlow<BuiltinResult, Options> {
    let short_opts: &wstr = L!("+chvV");
    let long_opts: &[WOption] = &[
        wopt(L!("continuous"), ArgType::NoArgument, 'c'),
        wopt(L!("help"), ArgType::NoArgument, 'h'),
        wopt(L!("version"), ArgType::NoArgument, 'v'),
        wopt(L!("verbose"), ArgType::NoArgument, 'V'),
    ];
    let mut opts = Options::default();
    let mut w = WGetopter::new(short_opts, long_opts, argv);
    while let Some(opt) = w.next_opt() {
        match opt {
            'c' => opts.continuous = true,
            'h' => {
                builtin_print_help(parser, streams, CMD);
                return ControlFlow::Break(Ok(SUCCESS));
            }
            'v' => {
                streams.out.appendln(&version_string(get_program_name()));
                return ControlFlow::Break(Ok(SUCCESS));
            }
            'V' => opts.verbose = true,
            ';' => {
                error_format!(Error::UNEXP_OPT_ARG, w.argv[w.wopt_index - 1])
                    .cmd(CMD)
                    .finish(streams);
                return ControlFlow::Break(Err(STATUS_CMD_ERROR));
            }
            // The reader answers every other option with '?': no option of
            // `fish_key_reader` takes an argument, so it never answers ':'.
            _ => {
                error_format!(Error::UNKNOWN_OPT, w.argv[w.wopt_index - 1])
                    .cmd(CMD)
                    .finish(streams);
                return ControlFlow::Break(Err(STATUS_CMD_ERROR));
            }
        }
    }

    let optind = w.wopt_index;
    let count = argv.len() - optind;
    if count != 0 {
        error_format!("Expected no arguments, got %d", count).finish(streams);
        return ControlFlow::Break(Err(STATUS_CMD_ERROR));
    }

    ControlFlow::Continue(opts)
}

/// Runs `fish_key_reader`: reads keys from the terminal on standard input
/// and prints the `bind` command for each.
///
/// # Errors
///
/// 1 for an unknown option, an option given an argument, any argument, or
/// a standard input that is closed or no terminal.
pub fn fish_key_reader(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let opts = match parse_flags(parser, streams, argv) {
        ControlFlow::Continue(opts) => opts,
        ControlFlow::Break(result) => return result,
    };

    let Some(terminal) = streams.stdin_file.clone().filter(|file| file.is_terminal()) else {
        error_text!("Stdin must be attached to a tty.").finish(streams);
        return Err(STATUS_CMD_ERROR);
    };

    // The modes are set on the terminal the keys are read from, and put
    // back on it once the reading has ended.
    let before = terminal_modes(streams, &terminal)?;
    // No query is sent, so no timeout is needed.
    let queue = InputEventQueue::new(terminal.as_raw_fd(), None);
    let ending = setup_and_process_keys(streams, &opts, queue);
    end_reading(&ending, signal_safe_reader_set_exit_signal);
    restore_modes(streams, &terminal, &before)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Sender, channel};
    use std::thread::{JoinHandle, spawn};
    use std::time::Duration;

    use crate::builtins::tests::{Ran, Shell, ran};

    /// Holds `end`, the writing side of what a reading reads, open until the
    /// test says it is done, or ten seconds at most: a reading that does not
    /// end as the test expects then reads an end of file and ends, so the
    /// test fails instead of hanging. The watcher gives back whether the
    /// bound was reached.
    fn closed_by_deadline<T: Send + 'static>(end: T) -> (Sender<()>, JoinHandle<bool>) {
        /// How long the watcher waits for the test to say it is done
        /// before it drops `end`.
        const BOUND: Duration = Duration::from_secs(10);
        let (done, finished) = channel();
        let watcher = spawn(move || {
            let late = finished.recv_timeout(BOUND).is_err();
            drop(end);
            late
        });
        (done, watcher)
    }

    /// Ends the watcher of `closed_by_deadline` and fails the test where the
    /// bound was reached.
    fn within_deadline(done: &Sender<()>, watcher: JoinHandle<bool>) {
        let _ = done.send(());
        let late = watcher.join().expect("the watcher ends");
        assert!(!late, "the reading did not end within ten seconds");
    }

    /// Lets `fish_key_reader -v` name the program, as the Shell's binary
    /// does when it starts.
    fn program_named() {
        let _ = crate::common::PROGRAM_NAME.set(crate::prelude::L!("aosh"));
    }

    mod keys {
        use std::io::{Write as _, pipe};
        use std::os::fd::AsRawFd as _;
        use std::sync::atomic::{AtomicI32, Ordering};

        use super::{closed_by_deadline, within_deadline};
        use crate::builtins::fish_key_reader::{
            Ending, Verdict, end_reading, process_input, verdict,
        };
        use crate::builtins::tests::Shell;
        use crate::input::{InputEventQueue, KeyEvent};
        use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};

        /// Reads `typed` from a pipe as `fish_key_reader` reads its terminal,
        /// and returns what it wrote to its standard output and error. The
        /// pipe's writing end stays open until the reading has ended, so
        /// the reading sees no end of file, within its deadline.
        fn read(typed: &[u8], continuous: bool, verbose: bool) -> (String, String) {
            let _shell = Shell::new();
            let (reading, mut writing) = pipe().expect("a pipe for the typed keys");
            writing
                .write_all(typed)
                .expect("the typed keys are written");
            let (done, watcher) = closed_by_deadline(writing);
            let mut out = OutputStream::String(StringOutputStream::new());
            let mut errors = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let ending = {
                let mut streams = IoStreams::new(&mut out, &mut errors, &chain);
                let queue = InputEventQueue::new(reading.as_raw_fd(), None);
                process_input(&mut streams, continuous, verbose, queue)
            };
            within_deadline(&done, watcher);
            assert_eq!(ending, Ending::Asked);
            (out.contents().to_string(), errors.contents().to_string())
        }

        /// Verifies: REQ-SHELL-44. Technique: partition. Oracle: specification.
        #[test]
        fn a_plain_key_prints_its_bind_command_and_ends() {
            let (out, errors) = read(b"ab", false, false);
            assert_eq!(out, "bind a 'do something'\n");
            assert_eq!(errors, "Press a key:\n\n");
        }

        // The signal the Shell is asked to exit by, as the reader keeps
        // it; a stand-in, so that no other test sees it.
        static ASKED: AtomicI32 = AtomicI32::new(0);
        fn ask(signal: i32) {
            ASKED.store(signal, Ordering::Relaxed);
        }

        /// Verifies: REQ-SHELL-387. Technique: partition. Oracle: specification.
        #[test]
        fn the_end_of_file_ends_the_reading_and_asks_the_shell_to_exit() {
            let _shell = Shell::new();
            let (reading, writing) = pipe().expect("a pipe for the typed keys");
            drop(writing);
            let mut out = OutputStream::String(StringOutputStream::new());
            let mut errors = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let ending = {
                let mut streams = IoStreams::new(&mut out, &mut errors, &chain);
                let queue = InputEventQueue::new(reading.as_raw_fd(), None);
                process_input(&mut streams, true, false, queue)
            };
            assert_eq!(ending, Ending::EndOfFile);
            assert_eq!(out.contents().to_string(), "");

            end_reading(&Ending::Asked, ask);
            assert_eq!(ASKED.load(Ordering::Relaxed), 0);
            end_reading(&ending, ask);
            assert_eq!(ASKED.load(Ordering::Relaxed), libc::SIGHUP);
        }

        /// Verifies: REQ-SHELL-44. Technique: partition. Oracle: specification.
        #[test]
        fn events_that_are_no_key_are_passed_over() {
            // The terminal's report that its window gained focus.
            let (out, _) = read(b"\x1b[Ia", false, false);
            assert_eq!(out, "bind a 'do something'\n");
        }

        /// Verifies: REQ-SHELL-44. Technique: partition. Oracle: specification.
        #[test]
        fn verbose_reading_names_the_sequence_the_key_was_decoded_from() {
            let (out, _) = read(b"\x1b[61:43;6u", false, true);
            assert_eq!(
                out,
                "# decoded from: \\e\\[61:43\\;6u\n\
                 bind ctrl-shift-= 'do something'\n\
                 bind ctrl-+ 'do something' # shifted key\n"
            );
        }

        /// Verifies: REQ-SHELL-44. Technique: partition. Oracle: specification.
        #[test]
        fn the_base_layout_key_gets_a_bind_command_of_its_own() {
            let (out, _) = read("\x1b[1094::119;5u".as_bytes(), false, false);
            assert_eq!(
                out,
                "bind ctrl-\u{446} 'do something'\n\
                 bind ctrl-w 'do something' # physical key\n"
            );
        }

        /// Verifies: REQ-SHELL-44. Technique: decision-table. Oracle: specification.
        #[test]
        fn text_inserted_is_told_only_where_it_is_not_the_key_itself() {
            for (typed, expected) in [
                (
                    "\x1b[97;1;229u",
                    "# text for insertion (not used for bind matching): \u{e5}\n\
                     bind a 'do something'\n",
                ),
                (
                    "\x1b[97;1;97:98u",
                    "# text for insertion (not used for bind matching): ab\n\
                     bind a 'do something'\n",
                ),
                ("\x1b[97;1;97u", "bind a 'do something'\n"),
            ] {
                let (out, _) = read(typed.as_bytes(), false, false);
                assert_eq!(out, expected, "{typed:?}");
            }
        }

        /// Verifies: REQ-SHELL-45. Technique: partition. Oracle: specification.
        #[test]
        fn continuous_reading_ends_when_exit_or_quit_is_typed() {
            for word in ["exit", "quit"] {
                let typed = format!("ab{word}");
                let (out, errors) = read(typed.as_bytes(), true, false);
                let mut expected = String::new();
                for key in typed.chars() {
                    expected.push_str("bind ");
                    expected.push(key);
                    expected.push_str(" 'do something'\n");
                }
                assert_eq!(out, expected);
                assert_eq!(errors, "Press a key:\n\n\nExiting at your request.\n");
            }
        }

        /// Verifies: REQ-SHELL-45. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_control_character_twice_in_a_row_ends_and_once_is_warned_about() {
            let keys = |typed: &[u8]| {
                typed
                    .iter()
                    .copied()
                    .map(KeyEvent::from_single_byte)
                    .collect::<Vec<_>>()
            };
            let exit_characters = [3, 4];
            for (typed, expected) in [
                (&b""[..], Verdict::Go),
                (b"a", Verdict::Go),
                (b"\x03", Verdict::Warn('c')),
                (b"\x04", Verdict::Warn('d')),
                (b"\x03\x03", Verdict::Exit),
                (b"\x04\x04", Verdict::Exit),
                (b"\x03a\x03", Verdict::Warn('c')),
                (b"\x04\x03", Verdict::Warn('c')),
                (b"xit", Verdict::Go),
                (b"exit", Verdict::Exit),
                (b"aquit", Verdict::Exit),
                (b"exita", Verdict::Go),
                (b"exi", Verdict::Go),
            ] {
                assert_eq!(
                    verdict(&keys(typed), exit_characters),
                    expected,
                    "{typed:?}"
                );
            }
        }
    }

    mod terminal {
        use std::fs::File;
        use std::io::Write as _;

        use libc::{VEOF, VINTR};
        use nix::sys::termios::{LocalFlags, SetArg, cfmakeraw, tcgetattr, tcsetattr};

        use super::{Ran, Shell, closed_by_deadline, program_named, within_deadline};
        use crate::builtins::fish_key_reader::{restore_modes, terminal_modes};
        use crate::builtins::tests::pseudo_terminal;
        use crate::common::shell_modes;
        use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
        use crate::reader::{reader_exit_signal, signal_safe_reader_set_exit_signal};

        /// Runs `fish_key_reader <options>` with a pseudo-terminal as its
        /// standard input, `typed` waiting there, and the Shell's modes raw,
        /// with ctrl-c as the interrupt and ctrl-d as the end-of-file
        /// character. The terminal itself echoes, as the Shell's modes do
        /// not: once the reading has ended, its modes must be its own again.
        /// The terminal stays open until the reading has ended, within its
        /// deadline.
        fn on_a_terminal(options: &str, typed: &[u8]) -> Ran {
            let mut shell = Shell::new();
            program_named();
            let (terminal, side) = pseudo_terminal();
            let mut raw = tcgetattr(&side).expect("the terminal's modes");
            cfmakeraw(&mut raw);
            raw.control_chars[VINTR] = 3;
            raw.control_chars[VEOF] = 4;
            let mut own = raw.clone();
            own.local_flags.insert(LocalFlags::ECHO);
            tcsetattr(&side, SetArg::TCSANOW, &own).expect("the terminal's own modes");
            let path = terminal.path();
            let mut controller = File::from(terminal.controller);
            controller
                .write_all(typed)
                .expect("the typed keys are written");
            let (done, watcher) = closed_by_deadline(controller);
            let before = std::mem::replace(&mut *shell_modes(), raw);
            let ran = shell.ran(&format!(
                "fish_key_reader {options} <{}; echo $status",
                path.display()
            ));
            *shell_modes() = before;
            // A reading that reached its deadline read an end of file, which
            // asks the process to exit: take that back before failing.
            let exit_signal = reader_exit_signal();
            signal_safe_reader_set_exit_signal(0);
            // Read while the other side is still open.
            let after = tcgetattr(&side).expect("the terminal's modes");
            within_deadline(&done, watcher);
            assert_eq!(exit_signal, 0);
            assert_eq!(after.local_flags, own.local_flags, "the modes are restored");
            ran
        }

        /// Verifies: REQ-SHELL-395. Technique: partition. Oracle: specification.
        #[test]
        fn a_terminal_that_refuses_its_modes_is_reported() {
            let _shell = Shell::new();
            let (_terminal, side) = pseudo_terminal();
            let modes = tcgetattr(&side).expect("the terminal's modes");
            let not_a_terminal = File::open("/dev/null").expect("/dev/null");
            let mut out = OutputStream::String(StringOutputStream::new());
            let mut errors = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let (read, restored) = {
                let mut streams = IoStreams::new(&mut out, &mut errors, &chain);
                (
                    terminal_modes(&mut streams, &not_a_terminal).err(),
                    restore_modes(&mut streams, &not_a_terminal, &modes).err(),
                )
            };
            assert_eq!((read, restored), (Some(1), Some(1)));
            let said = errors.contents().to_string();
            assert_eq!(
                said.lines().collect::<Vec<_>>(),
                ["fish_key_reader: cannot read or set the terminal's modes: \
                     Not a typewriter"; 2],
                "{said}"
            );
        }

        /// Verifies: REQ-SHELL-44. Technique: partition. Oracle: specification.
        #[test]
        fn one_key_typed_on_the_terminal_is_explained() {
            let ran = on_a_terminal("", b"a");
            assert_eq!(ran.output, "bind a 'do something'\n0\n");
            assert_eq!(ran.errors, "Press a key:\n\n");
        }

        /// Verifies: REQ-SHELL-388. Technique: partition. Oracle: specification.
        #[test]
        fn the_terminal_has_its_own_modes_again_after_the_reading() {
            // `on_a_terminal` compares the terminal's modes after the reading
            // with its own before.
            let ran = on_a_terminal("", b"z");
            assert_eq!(ran.output, "bind z 'do something'\n0\n");
        }

        /// Verifies: REQ-SHELL-44. Technique: partition. Oracle: specification.
        #[test]
        fn verbose_reading_on_the_terminal_names_the_sequence() {
            let ran = on_a_terminal("-V", b"a");
            assert_eq!(ran.output, "# decoded from: a\nbind a 'do something'\n0\n");
        }

        /// Verifies: REQ-SHELL-386. Technique: partition. Oracle: specification.
        #[test]
        fn continuous_reading_warns_once_and_ends_on_a_repeated_interrupt() {
            let ran = on_a_terminal("--continuous", b"\x03\x03");
            assert_eq!(
                ran.output,
                "bind ctrl-c 'do something'\nbind ctrl-c 'do something'\n0\n"
            );
            assert_eq!(
                ran.errors,
                "\nTo terminate this program type \"exit\" or \"quit\" in this window,\n\
                 or press ctrl-c or ctrl-d twice in a row.\n\n\n\
                 Press a key:\n\n\
                 Press ctrl-c again to exit\n\
                 \nExiting at your request.\n"
            );
        }
    }

    mod refusals {
        use super::{program_named, ran};

        /// Verifies: REQ-SHELL-46. Technique: decision-table. Oracle: specification.
        #[test]
        fn wrong_options_arguments_or_a_standard_input_not_a_terminal_are_refused() {
            for (script, message) in [
                (
                    "fish_key_reader --continuous=invalid",
                    "fish_key_reader: --continuous=invalid: option does not take an argument\n",
                ),
                (
                    "fish_key_reader --invalid-opt",
                    "fish_key_reader: --invalid-opt: unknown option\n",
                ),
                (
                    "fish_key_reader some-unexpected-args",
                    "Expected no arguments, got 1\n",
                ),
                (
                    "echo | fish_key_reader",
                    "Stdin must be attached to a tty.\n",
                ),
                ("fish_key_reader <&-", "Stdin must be attached to a tty.\n"),
            ] {
                let ran = ran(&format!("{script}; echo $status"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    ("1\n", message),
                    "{script}"
                );
            }
        }

        /// Verifies: REQ-SHELL-390. Technique: partition. Oracle: specification.
        #[test]
        fn version_is_printed_without_reading() {
            program_named();
            let ran = ran("echo | fish_key_reader --version; echo $status");
            let lines: Vec<&str> = ran.output.lines().collect();
            assert!(
                lines.first().is_some_and(|line| line.starts_with("aosh ")),
                "{lines:?}"
            );
            // The version line as `aosh --version` writes it (M1's), then
            // the status.
            assert_eq!(
                lines.get(1..),
                Some(&["the atomos Shell, from fish 4.10.0", "0"][..])
            );
        }

        /// Verifies: REQ-SHELL-365, REQ-SHELL-476. Technique: partition. Oracle: specification.
        /// `-h` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_is_printed_without_reading() {
            let ran = ran("echo | fish_key_reader -h; echo $status");
            assert_eq!(
                ran.output,
                format!("{}0\n", crate::builtins::page("fish_key_reader").text)
            );
        }
    }
}
