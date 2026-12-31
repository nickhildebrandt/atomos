// SPDX-License-Identifier: Apache-2.0

//! How a claim reads the journal: by the test daemon, never by `journalctl`
//! in a script.
//!
//! The daemon reads `journalctl` whole -- again, where it says it left a
//! file out, which a rotation between its listing of the journal and its
//! opening of a file makes it do -- and waits for a line that journald has
//! not read yet from a program's stream (`atomos-testd`'s `journal`
//! module). A claim whose command is `journalctl` itself is read so by the
//! daemon; a script reads the journal by the daemon's verbs, which this
//! module writes ([`says`], [`read`], [`cursor`]). A script that ran
//! `journalctl` to read failed on a machine that held what it claimed
//! (effect stage, 2026-12-20 and 2026-12-21): what [`reads_the_journal`]
//! finds, which every claim of every module is held to having none of, and
//! an operator's test refused for (`logged_by:` is how it reads the journal).

/// The test daemon, where a test image has it: what a claim's script runs
/// to read the journal, and the program the image's unit starts.
pub const TESTD: &str = atomos_programs::TESTD.path;

/// How long a script waits for a line a program has just written to reach
/// the journal, in seconds: journald reads it from the program's stream
/// after the program has gone on, or ended -- in the effect stage up to
/// tens of milliseconds after the next command read (2026-12-20) -- and
/// half a minute is that, and a machine loaded many times over.
pub const LATE: u32 = 30;

/// The program a script is never to read the journal with.
const JOURNALCTL: &str = "journalctl";

/// What `journalctl` does besides reading the journal: write what journald
/// holds, move it, or take files away.
const NOT_READING: [&str; 8] = [
    "--sync",
    "--flush",
    "--rotate",
    "--relinquish-var",
    "--smart-relinquish-var",
    "--vacuum-size",
    "--vacuum-time",
    "--vacuum-files",
];

/// What ends a command in a script: a pipe, a list, a group or a
/// substitution closed, a line.
const ENDS: [char; 7] = ['|', ';', '&', ')', '}', '`', '\n'];

/// What else bounds a word in a script without ending its command: a quote,
/// an escape, a redirection, a substitution opened.
const BOUNDS: [char; 6] = ['\'', '"', '\\', '<', '>', '('];

/// Whether `script` -- a shell's script, or a command's words joined by
/// spaces -- runs `journalctl` to read the journal: by its name or by any
/// path, unless a word up to the end of its command writes, moves or
/// takes away what journald holds (`--sync`, `--flush`, `--rotate`,
/// `--relinquish-var`, `--smart-relinquish-var`, `--vacuum-*`), or its words ask for the header of a
/// file named (`--header` with `--file`), which it opens by its name
/// without listing the journal.
#[must_use]
pub fn reads_the_journal(script: &str) -> bool {
    let bound = |c: char| c.is_whitespace() || ENDS.contains(&c) || BOUNDS.contains(&c);
    script.match_indices(JOURNALCTL).any(|(at, _)| {
        let before = script[..at].chars().next_back();
        let after = script[at + JOURNALCTL.len()..].chars().next();
        // A word of its own, or a path's last part: not `read-journalctl`.
        let named =
            before.is_none_or(|before| before == '/' || bound(before)) && after.is_none_or(bound);
        let command = &script[at + JOURNALCTL.len()..];
        let command = &command[..command.find(ENDS).unwrap_or(command.len())];
        let words: Vec<&str> = command
            .split(|c: char| c.is_whitespace() || BOUNDS.contains(&c))
            .filter(|word| !word.is_empty())
            .collect();
        let given = |verb: &str| {
            words.iter().any(|word| {
                *word == verb
                    || word
                        .strip_prefix(verb)
                        .is_some_and(|rest| rest.starts_with('='))
            })
        };
        let reads_no_list =
            NOT_READING.iter().any(|verb| given(verb)) || (given("--header") && given("--file"));
        named && !reads_no_list
    })
}

/// A script's command that holds where `journalctl arguments` prints a
/// line holding every one of `parts`, read again for `within` seconds at
/// most -- quiet where it does, as `grep -q` is, and saying what it read
/// where it never did. `arguments` and each part are as the shell reads
/// them: a text quoted, as the expectations quote a word for a shell, or a
/// variable, `"$mark"`.
#[must_use]
pub fn says(arguments: &str, parts: &[&str], within: u32) -> String {
    let mut said = format!("{TESTD} journal-says --within {within}");
    for part in parts {
        said.push_str(" --contains ");
        said.push_str(part);
    }
    format!("{said} -- {arguments}")
}

/// A script's command that holds where `journalctl arguments` prints
/// `line`, whole, read again for `within` seconds at most: [`says`]'s, for
/// a line that is to be exactly so, written as it is.
#[must_use]
pub fn says_line(arguments: &str, line: &str, within: u32) -> String {
    format!("{TESTD} journal-says --within {within} --line {line} -- {arguments}")
}

/// A script's command that prints what `journalctl arguments` prints, read
/// whole -- and nothing, failing, where it never was: for a substitution,
/// `said=$(...)`, whose assignment then fails. journalctl's words stand
/// after `--`, so that the daemon reads none of them as its own. Run as
/// root, as a claim's script runs, it reads once journald has stored every
/// entry written before; run as a person, it reads what journald has
/// stored, since journald synchronises for root alone (`atomos-testd`'s
/// `journal` module): a script that reads as a person and needs the newest
/// entry synchronises as root first (`journalctl --sync`), as
/// `journal:read_by_whom` does.
#[must_use]
pub fn read(arguments: &str) -> String {
    format!("{TESTD} read-journal -- {arguments}")
}

/// A script's command that prints where the journal ends now, for a read of
/// what came after (`--after-cursor=`).
#[must_use]
pub fn cursor() -> String {
    format!("{TESTD} journal-cursor")
}

/// journalctl's matches of what the processes of `unit` said after the
/// cursor a script took before it started the unit, in its variable
/// `cursor` (`cursor=$(...)`, [`cursor`]): a run's lines, however late
/// journald reads them from its stream, and none of a run before.
///
/// Never the run's invocation (`_SYSTEMD_INVOCATION_ID=`): a program writes
/// its last lines on its stream as it ends, and a stream journald takes up
/// only once the run has ended carries its unit and no invocation, or the
/// next run's ([measurement 0523], decision 0256 §1; the repository's rule
/// C-JOURNAL-1); what a stream taken up while the run lasted carries after
/// it ended was not measured. A program that says its lines by datagram is read by its
/// identifier instead, which comes with the datagram: its unit journald
/// reads from the sender's `/proc`, which a process that has ended no
/// longer has.
///
/// The unit of a stream is sure for a unit run as root, whose stream's
/// header names it; for another user's, journald reads it from the sender's
/// `/proc` at the stream's first line, and 2 and 12 lines of 1000 came
/// without it ([measurement 0431]). No match of journalctl's asks for a line
/// of no unit, and the identifier as an alternative would take another
/// run's lines of the same program and user; the test daemon's
/// `journal::said_since` weighs those lines, and roadmap M0.206 makes a
/// program wait until journald has its lines.
///
/// [measurement 0523]: ../../../../docs/measurements/0523-a-run-s-invocation-once-it-has-ended.md
/// [measurement 0431]: ../../../../docs/measurements/0431-a-short-program-s-lines-and-their-unit.md
#[must_use]
pub fn run_of(unit: &str) -> String {
    format!("_SYSTEMD_UNIT={unit} --after-cursor=\"$cursor\"")
}

/// How long a claim's script that waits on the event it needs is let run
/// past its wait, in seconds: what it asks once the event came -- a ping's
/// or a dig's three seconds, a unit's start, a journal read within
/// [`LATE`] -- is bounded well within it.
const ASKED_AFTER_THE_WAIT: u32 = 60;

/// `script`, which waits `within` seconds at most for the event its claim
/// needs before it asks, run by `sh` under `timeout` for as long and
/// [`ASKED_AFTER_THE_WAIT`] past it: the test daemon gives a command under
/// a `timeout` of its own that long and ten seconds more, where it gives
/// any other one minute (`atomos_test_world::patience::patience_of`), and a
/// longer wait was cut short by it -- the claim failed on a wait it was
/// still in (QA's protection matrix on 6d87c43c1ff, `links:carries/` on
/// Berlin).
#[must_use]
pub(crate) fn waiting(within: u32, script: String) -> Vec<String> {
    vec![
        "timeout".to_owned(),
        (within + ASKED_AFTER_THE_WAIT).to_string(),
        "sh".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

#[cfg(test)]
pub(crate) mod tests {
    use super::reads_the_journal;

    #[test]
    fn a_script_that_runs_journalctl_to_read_is_found_however_it_names_it() {
        for script in [
            "journalctl --boot --unit=unbound.service | grep -qF 'rpz: applied'",
            "said=$(journalctl --quiet --output=cat _SYSTEMD_UNIT=x.service --after-cursor=\"$c\")",
            "/usr/bin/journalctl -b -o cat",
            "echo x | systemd-cat -t claim && journalctl --sync && journalctl --boot | grep x",
            "{ journalctl -b; }",
            "`journalctl -b`",
            "journalctl",
            "n=0; until journalctl --since=@$since | grep -qxF ok; do sleep 1; done",
            "sh -c 'journalctl -b' | grep -q x",
            "sh -c \"journalctl\"",
            "journalctl>said",
            "journalctl<&- -b",
            "journalctl --header",
            "journalctl --header --unit=sshd.service",
            "journalctl --file=\"$file\" -o cat",
            "journalctl --synced-later -b",
        ] {
            assert!(reads_the_journal(script), "{script}");
        }
    }

    #[test]
    fn journalctl_that_writes_moves_or_reads_a_named_header_and_the_daemon_s_verbs_are_not_reads() {
        for script in [
            "systemd-cat -t claim && journalctl --sync",
            "journalctl --rotate; journalctl --vacuum-time=1s",
            "journalctl --relinquish-var && journalctl --flush",
            "journalctl --sync && /usr/bin/journalctl --smart-relinquish-var",
            "journalctl --header --file=\"$file\" | grep -q sealed",
            "journalctl --file \"$file\" --header",
            "sh -c 'journalctl --sync'",
            "sh -c \"journalctl --vacuum-files=1\"",
            "/usr/lib/atomos/atomos-testd read-journal -- --boot",
            "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains x -- --boot",
            "systemctl status systemd-journald",
            "echo journalctl-like",
            "cat /etc/journalctl.conf",
        ] {
            assert!(!reads_the_journal(script), "{script}");
        }
    }

    #[test]
    fn the_verbs_are_written_with_their_words_quoted_as_the_shell_reads_them() {
        assert_eq!(
            super::says(
                "--boot --unit=unbound.service",
                &[
                    &super::super::quoted("rpz: applied"),
                    &super::super::quoted("it's")
                ],
                30
            ),
            "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains 'rpz: applied' \
             --contains 'it'\\''s' -- --boot --unit=unbound.service"
        );
        assert_eq!(
            super::says_line("--boot", "\"$mark\"", 0),
            "/usr/lib/atomos/atomos-testd journal-says --within 0 --line \"$mark\" -- --boot"
        );
        assert_eq!(
            super::read("--boot -o cat"),
            "/usr/lib/atomos/atomos-testd read-journal -- --boot -o cat"
        );
        assert_eq!(
            super::cursor(),
            "/usr/lib/atomos/atomos-testd journal-cursor"
        );
    }

    /// The daemon's own words of `words` -- words that name the daemon's
    /// path, then its own --: those after its path. A test's: it fails
    /// where no word is the daemon's path.
    pub(crate) fn daemon_words(words: &[impl AsRef<str>]) -> Vec<String> {
        let at = words
            .iter()
            .position(|word| word.as_ref() == super::TESTD)
            .unwrap_or_else(|| panic!("no {} among the words", super::TESTD));
        words[at + 1..]
            .iter()
            .map(|word| word.as_ref().to_owned())
            .collect()
    }

    /// The daemon's own words of each command of `script`'s that starts it,
    /// as [`daemon_words`] gives one: from the daemon's path to the end of
    /// the command -- a `;`, `&`, `|`, `)`, closing quote or line's end --
    /// split at spaces, each of `given`'s shell words replaced by the value
    /// the shell would give it. A script's daemon commands here quote no
    /// word they give it.
    pub(crate) fn daemon_words_in(script: &str, given: &[(&str, &str)]) -> Vec<Vec<String>> {
        script
            .match_indices(super::TESTD)
            .map(|(at, _)| {
                let rest = &script[at..];
                let command = rest
                    .find([';', '&', '|', ')', '\'', '\n'])
                    .map_or(rest, |end| &rest[..end]);
                let words: Vec<String> = command
                    .split_whitespace()
                    .map(|word| {
                        given.iter().fold(word.to_owned(), |word, (shell, value)| {
                            word.replace(shell, value)
                        })
                    })
                    .collect();
                daemon_words(&words)
            })
            .collect()
    }

    /// `starts`, the daemon's own words of each, held to this crate's
    /// golden of `place` for the daemon's own tests to read by its tree
    /// (`atomos_testkit_programs::command_line::held_starts`, REQ-ARG-17): this
    /// crate links no program's library (C-DEPS-3).
    pub(crate) fn held_by_the_daemon(place: &str, starts: &[Vec<String>]) {
        atomos_testkit_programs::command_line::held_starts(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
            atomos_programs::TESTD.name,
            place,
            starts,
        );
    }

    /// The daemon's own words of a script's journal command, as the shell
    /// splits them -- quoted alike by systemd and `sh` here.
    fn reached(script: &str) -> Vec<String> {
        let commands = atomos_testkit_programs::command_line::unit_command(script)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let [(_, words)] = commands.as_slice() else {
            panic!("{script} is not one command: {commands:?}");
        };
        daemon_words(words)
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each producer, with
    /// journalctl's words that begin with `-`. Oracle: specification (the
    /// words the producers write; atomos-testd's own tests read the golden
    /// by its tree).
    #[test]
    fn each_command_a_script_reads_the_journal_by_is_held_for_the_daemon_s_tree() {
        let quoted = super::super::quoted("rpz: applied");
        let starts: Vec<Vec<String>> = [
            super::says("--boot --unit=unbound.service", &[&quoted], 30),
            super::says_line("--boot --unit=unbound.service", "kept", 0),
            super::read("--boot --unit=unbound.service"),
            super::cursor(),
        ]
        .iter()
        .map(|script| reached(script))
        .collect();
        held_by_the_daemon("journal", &starts);
    }
}
