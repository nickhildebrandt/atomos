// SPDX-License-Identifier: Apache-2.0

//! What the programs in a sandbox write, read line by line as their bytes.

use atomos_syscall_process::bounded;

/// The lines of an output, as they come, until it ends: each its bytes,
/// which need not be UTF-8, without the white space it ends in.
pub(super) fn lines(output: Option<impl std::io::Read>) -> impl Iterator<Item = Vec<u8>> {
    use std::io::BufRead as _;
    output
        .into_iter()
        .flat_map(|output| std::io::BufReader::new(output).split(b'\n'))
        .map_while(Result::ok)
        .map(|mut line| {
            line.truncate(line.trim_ascii_end().len());
            line
        })
}

/// What the programs in a sandbox write, each line logged as it comes --
/// a debug line of a line a program wrote ([`super::PROGRAM_WROTE`]), the
/// line in its field ([`super::PROGRAM_LINE`]), whose value the display
/// escapes where it enters (`atomos-output`, archreview R26-9) -- and the
/// last of them kept for an error. Both are text, an entry's as every
/// entry's (decision 0256): a malformed byte in
/// them is U+FFFD, the one exception REQ-OUT-2 names, until the error and
/// the entry carry bytes (roadmap M3.260).
pub(super) fn logged(output: Option<impl std::io::Read>) -> std::collections::VecDeque<String> {
    let mut last = std::collections::VecDeque::new();
    for line in lines(output) {
        let line = String::from_utf8_lossy(&line).into_owned();
        atomos_journal::event!(
            Debug,
            fields = &[(super::PROGRAM_LINE, line.as_str())],
            super::PROGRAM_WROTE
        );
        if last.len() == super::LAST {
            last.pop_front();
        }
        last.push_back(line);
    }
    last
}

/// What the log says of a recipe built in the sandbox, once it has
/// ended: each command under `holder` -- the grant it ran under, by its
/// name -- then how the build ended in `took`: the output handed back, its
/// paths counted, or the refusal with every cause under it, what the
/// programs said last among them. What the programs said as they ran was
/// logged line by line then ([`logged`]); this says the outcome.
pub(super) fn recipe_said(
    holder: &dyn std::fmt::Display,
    commands: &[Vec<String>],
    built: &Result<atomos_modulekit::rootfs::Rootfs, super::Error>,
    took: std::time::Duration,
) -> Vec<String> {
    let mut lines: Vec<String> = commands
        .iter()
        .map(|command| {
            format!(
                "in the recipe's sandbox, under {holder}: {}",
                command.join(" ")
            )
        })
        .collect();
    lines.push(match built {
        Ok(output) => format!(
            "the recipe's sandbox handed back its output, {} {}, in {took:.1?}",
            output.len(),
            if output.len() == 1 { "path" } else { "paths" }
        ),
        Err(error) => format!(
            "the recipe's sandbox refused in {took:.1?}: {}",
            atomos_error::said(error)
        ),
    });
    lines
}

/// What `file` holds, read to `largest` bytes at most as a prefix through
/// the one bounded read (`atomos_syscall_process::bounded::prefix`), which
/// reads nothing past them: where it reaches the bound, to its last whole
/// line within it, and what lies beyond is not said; nothing where it
/// cannot be read (`Sandbox::note_what_was_left`).
pub(super) fn read_to_a_bound(file: impl std::io::Read, largest: u64) -> Vec<u8> {
    let Ok(mut read) = bounded::prefix(file, largest) else {
        return Vec::new();
    };
    if u64::try_from(read.len()).is_ok_and(|length| length >= largest) {
        let whole = read
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(0, |at| at + 1);
        read.truncate(whole);
    }
    read
}

/// What a sandbox says, read as it says it: what its programs say, each line
/// to the log and the last of them kept for an error, and what it says itself.
pub(super) struct Said {
    programs: std::thread::JoinHandle<std::collections::VecDeque<String>>,
    own: std::thread::JoinHandle<(Vec<String>, Option<super::AtStep>)>,
}

/// What a sandbox said, once it has ended.
#[derive(Debug, Default)]
pub(super) struct Heard {
    /// The last lines its programs said.
    pub(super) programs: std::collections::VecDeque<String>,
    /// What it said itself that was not a notice: why it failed.
    pub(super) own: Vec<String>,
    /// The step of the set-up a part of it failed at, and what the kernel
    /// answered, where one said so ([`super::probe::record`]): the first,
    /// which is the deepest part's.
    pub(super) failed: Option<super::AtStep>,
}

impl Said {
    /// Start reading what the sandbox's process writes: its programs on its
    /// standard output, itself on its standard error.
    pub(super) fn listen(child: &mut std::process::Child) -> Self {
        let programs = child.stdout.take();
        let own = child.stderr.take();
        Self {
            programs: std::thread::spawn(crate::spent::accounted(move || logged(programs))),
            own: std::thread::spawn(crate::spent::accounted(move || {
                let mut said = Vec::new();
                let mut failed = None;
                for line in lines(own) {
                    let line = String::from_utf8_lossy(&line);
                    if let Some(step) = super::probe::recorded(&line) {
                        failed = failed.or(Some(step));
                    } else if let Some(notice) = super::notice_of(&line) {
                        // What the inside left out of the tree, which a
                        // person watching sees under the step.
                        atomos_journal::event!(
                            Info,
                            &atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT,
                            "{}",
                            String::from_utf8_lossy(&notice)
                        );
                    } else if said.len() < super::LAST {
                        // How the command line says an error, which is said
                        // again here as part of the build's.
                        said.push(line.strip_prefix("error: ").unwrap_or(&line).to_owned());
                    }
                }
                (said, failed)
            })),
        }
    }

    /// Everything said, once the process has ended. A reader that stopped
    /// early kept nothing, and there is nothing else to do about it.
    pub(super) fn heard(self) -> Heard {
        let (own, failed) = self.own.join().unwrap_or_default();
        Heard {
            programs: self.programs.join().unwrap_or_default(),
            own,
            failed,
        }
    }
}

impl Heard {
    /// The set-up failed, `why`: at the step a part of the sandbox said it
    /// failed at, where one did, and at `unsaid` where none did.
    ///
    /// The record is believed only where no program can have written it:
    /// the programs write to the other channel, and a run calls this only
    /// where the set-up failed before a program started, or the sandbox's
    /// own process ended without a word of its own. A record a program
    /// forged otherwise is a line of the set-up's said, never a step.
    pub(super) fn located(&self, unsaid: super::Step, why: String) -> super::Error {
        let (step, errno) = self.failed.unwrap_or((unsaid, None));
        super::Error::SetUp { step, errno, why }
    }

    /// The last the programs said, as the end of an error -- or nothing, for
    /// programs that said nothing.
    pub(super) fn programs(&self) -> String {
        if self.programs.is_empty() {
            return String::new();
        }
        let lines: Vec<&str> = self.programs.iter().map(String::as_str).collect();
        format!(
            "; the last the programs said:\n    {}",
            lines.join("\n    ")
        )
    }

    /// What the sandbox said of why it failed, as part of an error: once
    /// each, though each of its processes passes on the one below's.
    pub(super) fn own(&self) -> String {
        let mut said: Vec<&str> = self
            .own
            .iter()
            .map(String::as_str)
            .filter(|line| !line.is_empty())
            .collect();
        said.dedup();
        if said.is_empty() {
            return String::new();
        }
        format!("; it said: {}", said.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_testkit::heard::{Heard, listen};

    use super::super::{PROGRAM_LINE, PROGRAM_WROTE};

    /// The line each debug line of a line a program wrote heard by `log`
    /// carries, in order.
    fn written(log: &Heard) -> Vec<String> {
        log.debug(PROGRAM_WROTE)
            .into_iter()
            .filter_map(|fields| {
                fields
                    .into_iter()
                    .find(|(name, _)| name == PROGRAM_LINE.word())
                    .map(|(_, line)| line)
            })
            .collect()
    }

    /// Verifies: REQ-OUT-1, REQ-OUT-2. Technique: scenario (a program
    /// writing an operating system command, a clear, malformed UTF-8 and a
    /// line a carriage return and spaces end). Oracle: specification (each
    /// line logged as the debug line of a line a program wrote, the line in
    /// its field, its ending white space aside, a malformed byte U+FFFD, at
    /// the priority of what only whoever looks for a fault needs; the
    /// display escapes them where they enter).
    #[test]
    fn each_line_a_program_writes_is_logged_as_its_text_and_the_last_kept() {
        let log = listen();
        let last = super::logged(Some(&b"\x1b]0;owned\x07\x1b[2J\xff dpkg\r  \nsecond\n"[..]));
        assert_eq!(
            written(&log),
            ["\u{1b}]0;owned\u{7}\u{1b}[2J\u{fffd} dpkg", "second"]
        );
        assert_eq!(log.told().len(), 2, "lines alone, no span");
        assert!(
            log.said()
                .iter()
                .all(|line| matches!(line.priority, Priority::Debug(_)))
        );
        assert_eq!(
            last,
            ["\u{1b}]0;owned\u{7}\u{1b}[2J\u{fffd} dpkg", "second"]
        );
    }

    /// Verifies: REQ-OUT-1. Technique: boundary value (one line more than
    /// are kept). Oracle: specification (the last `LAST` lines, in order).
    #[test]
    fn only_the_last_lines_are_kept_for_an_error() {
        use std::fmt::Write as _;
        let text = (0..=super::super::LAST).fold(String::new(), |mut text, line| {
            let _ = writeln!(text, "line {line}");
            text
        });
        let log = listen();
        let last = super::logged(Some(text.as_bytes()));
        assert_eq!(
            written(&log).len(),
            super::super::LAST + 1,
            "every line logged"
        );
        let expected: Vec<String> = (1..=super::super::LAST)
            .map(|line| format!("line {line}"))
            .collect();
        assert_eq!(last, expected);
    }
}
