// SPDX-License-Identifier: Apache-2.0

//! A round its daemon says again on its line (docs/boot/testd.md, `said`):
//! what [`super::Machine::answered`] takes where the console lost lines of
//! a round, or its summary.

use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_test_world::round::{Replay, SAID, Unsaid};

/// What a test says where no round's summary reached the console and the
/// daemon was asked on its line for its first round.
pub(super) const UNSUMMED: &str = "no round's summary reached the console";

/// Round `round` its daemon on `line` says again when asked (`said`), read
/// on the line within `patience` and held to its summary, as
/// [`atomos_test_world::round::again`] reads it.
///
/// # Errors
///
/// As [`atomos_test_world::round::again`]'s: the line ended or failed --
/// `patience` passed among the reasons -- or the round said there is not
/// whole.
pub(super) fn again(line: &UnixStream, round: usize, patience: Duration) -> Result<Replay, Unsaid> {
    let mut line = Uninterrupted::unbounded(line);
    line.set_deadline(Some(Instant::now() + patience));
    atomos_test_world::round::again(&mut line, round)
}

/// Why its daemon, asked on its line for `patience`, did not say its round
/// again whole, as a failing test says it: with what it said there -- and
/// the load the machine met, where `patience` passed first.
pub(super) fn why(unsaid: &Unsaid, patience: Duration) -> String {
    match unsaid {
        Unsaid::Line {
            source,
            heard,
            round,
        } if source.kind() == std::io::ErrorKind::TimedOut => {
            format!(
                "asked again on the line to its daemon for round {round}: {}",
                crate::timed::unanswered(SAID, patience, heard)
            )
        }
        _ => format!(
            "asked again on the line to its daemon: {}:\n{}",
            atomos_error::said(unsaid),
            unsaid.heard()
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, Write as _};
    use std::time::Duration;

    use crate::qemu::Machine;
    use crate::qemu::tests::ended_before_its_line;
    use crate::timeout::Timeout;

    /// A round of a console whose second answer a reset threw away.
    const SHORT: &str = "[    0.000000] Secure boot enabled\r\n\
        [ 2.0] atomos-testd[9]: TESTD ok a:one [a:1]\r\n\
        [ 2.1] atomos-testd[9]: TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\r\n";

    /// The round said again on the daemon's line: its first, numbered.
    const AGAIN: &str = "TESTD round 1\nTESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\n\
        TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";

    /// A machine that said `said`, its daemon's line one end of a pair whose
    /// other a stand-in daemon in `daemon` holds: the machine, and the
    /// daemon's thread.
    fn on_a_line(
        workspace: &std::path::Path,
        said: &str,
        daemon: impl FnOnce(std::os::unix::net::UnixStream) + Send + 'static,
    ) -> (Machine, std::thread::JoinHandle<()>) {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a line");
        let mut machine = ended_before_its_line(workspace, said);
        machine.asked = Some(ours);
        (machine, std::thread::spawn(move || daemon(theirs)))
    }

    /// The first line the stand-in daemon is told on `stream`, empty once
    /// the line ended.
    fn told_first(stream: &std::os::unix::net::UnixStream) -> String {
        let mut line = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut line)
            .expect("a line");
        line
    }

    #[test]
    fn a_round_the_console_lost_lines_of_is_heard_again_whole_on_the_daemon_s_line() {
        // Requirement: no answer of a machine under test is lost on its
        // console. Technique: interface test, a console's round short by one
        // answer and a stand-in daemon saying it again on the line. Oracle:
        // what the console said and the round after it, whole by its
        // summary; and a round the console kept whole, or a machine with no
        // line, never asked.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, daemon) = on_a_line(temporary.path(), SHORT, |mut stream| {
            assert_eq!(told_first(&stream), "said\n");
            stream.write_all(&AGAIN.as_bytes()[..9]).expect("written");
            stream.write_all(&AGAIN.as_bytes()[9..]).expect("written");
            assert_eq!(told_first(&stream), "", "asked once");
        });
        let said = machine.answered(Timeout::Answer.duration());
        assert_eq!(said, format!("{SHORT}\n{AGAIN}"));
        assert!(atomos_test_world::round::last(&said).is_some_and(|tally| tally.whole()));
        drop(machine);
        daemon.join().expect("the daemon");

        let whole = "[    0.000000] Secure boot enabled\nTESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        let (machine, daemon) = on_a_line(temporary.path(), whole, |stream| {
            assert_eq!(told_first(&stream), "", "never asked");
        });
        assert_eq!(machine.answered(Timeout::Answer.duration()), whole);
        drop(machine);
        daemon.join().expect("the daemon");
    }

    #[test]
    fn a_round_is_said_again_on_the_daemon_s_line_when_a_test_asks_for_it() {
        // Technique: interface test, a stand-in daemon saying round 1 again.
        // Oracle: the word told, and the round as written, whole.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, daemon) = on_a_line(temporary.path(), "", |mut stream| {
            assert_eq!(told_first(&stream), "said\n");
            stream.write_all(AGAIN.as_bytes()).expect("written");
        });
        let replay = machine.said_again(1, Timeout::Answer.duration());
        assert_eq!(replay.said, AGAIN);
        assert!(replay.tally.whole(), "{}", replay.tally);
        drop(machine);
        daemon.join().expect("the daemon");
    }

    #[test]
    #[should_panic(
        expected = "asked again on the line to its daemon: its line ended before it \
                               said round 1 again"
    )]
    fn a_round_a_test_asks_for_that_is_not_said_again_fails_the_test() {
        // Technique: fault injection, the stand-in hanging up once asked.
        // Oracle: the panic's words.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, _daemon) = on_a_line(temporary.path(), "", |stream| {
            told_first(&stream);
        });
        let _ = machine.said_again(1, Timeout::Answer.duration());
    }

    #[test]
    #[should_panic(
        expected = "lines were lost on the console: its round's summary counts 2 \
                               answered, 0 failed, 0 elsewhere, 0 unbuilt, and 1 of its 2 lines \
                               reached it: 1 answered, 0 failed, 0 elsewhere, 0 unbuilt; the \
                               machine has no line to be asked again on"
    )]
    fn a_round_the_console_lost_lines_of_on_a_machine_with_no_line_fails_saying_so() {
        // Technique: example-based, the console's round short by one answer
        // and no daemon's line. Oracle: the panic's words, as the
        // specification words a round held to its summary.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let unlined = ended_before_its_line(temporary.path(), SHORT);
        let _ = unlined.answered(Timeout::Answer.duration());
    }

    #[test]
    #[should_panic(
        expected = "asked again on the line to its daemon: it said round 1 again on its \
                               line, and its round's summary counts 2 answered"
    )]
    fn a_round_said_again_short_fails_the_test() {
        // Technique: fault injection, the stand-in saying the round again
        // short of an answer. Oracle: the panic's words.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, _daemon) = on_a_line(temporary.path(), SHORT, |mut stream| {
            told_first(&stream);
            let short = AGAIN.replace("TESTD ok a:two [a:2]\n", "");
            stream.write_all(short.as_bytes()).expect("written");
            told_first(&stream);
        });
        let _ = machine.answered(Timeout::Answer.duration());
    }

    #[test]
    fn a_summary_the_console_lost_is_asked_for_on_the_daemon_s_line() {
        // Technique: interface test, a console with no summary in it.
        // Oracle: the round the stand-in says on the line after what the
        // console said; and the console's text alone where the line ends
        // without a round.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let cut = "[    0.000000] Secure boot enabled\r\n\
            [ 2.0] atomos-testd[9]: TESTD ok a:one [a:1]\r\n";
        let (machine, daemon) = on_a_line(temporary.path(), cut, |mut stream| {
            assert_eq!(told_first(&stream), "said\n");
            stream.write_all(AGAIN.as_bytes()).expect("written");
        });
        assert_eq!(
            machine.answered(Timeout::Answer.duration()),
            format!("{cut}\n{AGAIN}")
        );
        drop(machine);
        daemon.join().expect("the daemon");

        let (machine, daemon) = on_a_line(temporary.path(), cut, |stream| {
            told_first(&stream);
        });
        assert_eq!(
            machine.answered(Timeout::Answer.duration()),
            format!(
                "{cut}\nno round's summary reached the console; asked again on the line to its \
                 daemon: its line ended before it said round 1 again:\n"
            ),
            "the console's text, and why the line gave no round"
        );
        drop(machine);
        daemon.join().expect("the daemon");
    }

    #[test]
    #[should_panic(
        expected = "no round's summary reached the console; asked again on the line \
                               to its daemon: it said round 1 again on its line, and its round's \
                               summary counts 2 answered"
    )]
    fn a_round_said_again_short_where_the_console_lost_its_summary_fails_the_test() {
        // Technique: fault injection, a console with no summary in it and
        // the stand-in saying the round short of an answer. Oracle: the
        // panic's words, as where the console lost the round's lines.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let cut = "[    0.000000] Secure boot enabled\r\n\
            [ 2.0] atomos-testd[9]: TESTD ok a:one [a:1]\r\n";
        let (machine, _daemon) = on_a_line(temporary.path(), cut, |mut stream| {
            told_first(&stream);
            let short = AGAIN.replace("TESTD ok a:two [a:2]\n", "");
            stream.write_all(short.as_bytes()).expect("written");
            told_first(&stream);
        });
        let _ = machine.answered(Timeout::Answer.duration());
    }

    #[test]
    fn a_summary_the_console_cut_short_is_asked_for_by_the_round_it_numbered() {
        // Technique: fault injection, round 3's summary cut in its middle
        // on the console, as a reset cuts a line, and the stand-in saying
        // round 1 again first -- a `said` answered late -- then round 3.
        // Oracle: round 3's lines after the console's, round 1's not among
        // them.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let cut = "[    0.000000] Secure boot enabled\r\n[ 3.0] atomos-testd[9]: TESTD round 3\r\n\
            [ 3.1] atomos-testd[9]: TESTD ok a:one [a:1]\r\n\
            [ 3.2] atomos-testd[9]: TESTD summary 2 answ[ 3.3] kernel: reset\r\n";
        let third = AGAIN.replace("round 1", "round 3");
        let told = third.clone();
        let (machine, daemon) = on_a_line(temporary.path(), cut, move |mut stream| {
            assert_eq!(told_first(&stream), "said\n");
            stream.write_all(AGAIN.as_bytes()).expect("written");
            stream.write_all(told.as_bytes()).expect("written");
        });
        assert_eq!(
            machine.answered(Timeout::Answer.duration()),
            format!("{cut}\n{third}")
        );
        drop(machine);
        daemon.join().expect("the daemon");
    }

    #[test]
    fn a_round_said_again_late_is_not_taken_for_the_round_the_console_lost_lines_of() {
        // Technique: fault injection, a round asked on the line whose
        // console lost an answer, and the stand-in saying round 1 again
        // first -- a `said` asked earlier, answered late -- then round 2.
        // Oracle: round 2's lines after the console's, round 1's not among
        // them.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let second = format!(
            "[    0.000000] Secure boot enabled\r\n[ 3.0] atomos-testd[9]: TESTD round 2\r\n{SHORT}"
        );
        let again = AGAIN.replace("round 1", "round 2");
        let told = again.clone();
        let (machine, daemon) = on_a_line(temporary.path(), &second, move |mut stream| {
            assert_eq!(told_first(&stream), "said\n");
            stream.write_all(AGAIN.as_bytes()).expect("written");
            stream.write_all(told.as_bytes()).expect("written");
        });
        assert_eq!(
            machine.answered(Timeout::Answer.duration()),
            format!("{second}\n{again}")
        );
        drop(machine);
        daemon.join().expect("the daemon");
    }

    #[test]
    #[should_panic(
        expected = "asked again on the line to its daemon: its line ended before it said round 1 again"
    )]
    fn a_daemon_s_line_that_ends_before_the_round_is_said_again_fails_the_test() {
        // Technique: fault injection, the stand-in hanging up once asked.
        // Oracle: the panic's words.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, _daemon) = on_a_line(temporary.path(), SHORT, |stream| {
            told_first(&stream);
        });
        let _ = machine.answered(Timeout::Answer.duration());
    }

    #[test]
    #[should_panic(expected = "asked again on the line to its daemon: ")]
    fn a_daemon_s_line_that_fails_while_the_round_is_said_again_fails_the_test() {
        // Technique: fault injection, the stand-in gone with part of what it
        // was told unread, which the kernel says to the other end as a reset
        // of the connection. Oracle: the panic's words, the system's error
        // among them.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, _daemon) = on_a_line(temporary.path(), SHORT, |stream| {
            let mut part = [0; 2];
            let read = std::io::Read::read(&mut &stream, &mut part).expect("a part");
            assert!(read > 0, "something was told");
        });
        let _ = machine.answered(Timeout::Answer.duration());
    }

    #[test]
    #[should_panic(
        expected = "asked again on the line to its daemon for round 1: no answer to \
                               \"said\" within"
    )]
    fn a_daemon_that_does_not_say_its_round_again_in_time_fails_the_test() {
        // Technique: fault injection, the stand-in silent and holding the
        // line. Oracle: the panic's words.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (machine, _daemon) = on_a_line(temporary.path(), SHORT, |stream| {
            told_first(&stream);
            told_first(&stream);
        });
        let _ = machine.answered(Duration::ZERO);
    }
}
