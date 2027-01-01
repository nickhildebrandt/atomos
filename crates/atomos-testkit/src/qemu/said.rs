// SPDX-License-Identifier: Apache-2.0

//! What a machine said, by who it was said to: its serial console, the
//! people's, which the kernel, systemd and every program print on where
//! they come -- and its test daemon's transcript, the judge's
//! (docs/boot/testd.md, "Its transcript"), a port the daemon alone writes,
//! numbered records QEMU appends to a file of the machine's own.
//!
//! A judge of the daemon's lines reads the [`Transcript`]: a type of its
//! own, so that the console's text, in which the kernel once printed into
//! a summary (`0 unjudged[   32.244018] clocksource: ...`, 2026-12-29),
//! is never handed to one. [`Said`] holds both, and reads as its console
//! where a text is asked for, for the lines of everything but the daemon.

use atomos_test_world::transcript::{self, Torn};

use super::appended::Appended;

/// The file in a machine's workspace its daemon's transcript is written
/// into ([`atomos_qemu::machine::TRANSCRIPT_PORT`]): every start's records,
/// appended.
pub const TRANSCRIPT: &str = "transcript";

/// What begins every line the test daemon says: a marker that does is
/// looked for in its transcript, never on the console.
pub const DAEMON: &str = "TESTD ";

/// The daemon's lines, as its transcript holds them: each whole record's
/// line, in order, each ended by a line feed -- read by the one reader of
/// the transcript ([`atomos_test_world::transcript::read`]), and never from
/// a console.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Transcript {
    /// The lines.
    lines: String,
}

impl Transcript {
    /// The transcript a daemon that said `text` writes, read back as a
    /// judge reads it: what a test of a judge hands it, and what the
    /// harness's own lines are read as.
    ///
    /// # Panics
    ///
    /// Never: what the one writer writes, the one reader reads whole.
    #[must_use]
    pub fn written(text: &str) -> Self {
        let records: String = transcript::lines(text)
            .zip(1..)
            .map(|(line, number)| transcript::record(number, line))
            .collect();
        let lines = transcript::read(records.as_bytes())
            .and_then(transcript::Transcript::ended)
            .expect("what the transcript's writer writes reads back whole");
        Self { lines }
    }

    /// The part `lines` of a transcript, whole lines read from one.
    pub(super) const fn of(lines: String) -> Self {
        Self { lines }
    }

    /// Its lines, each ended by a line feed.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.lines
    }

    /// What the daemon said before byte `to` of its lines: its first lines,
    /// as far as a line that ends there -- the round a test judges before
    /// it went on to ask more. All of it past its end.
    #[must_use]
    pub fn before(&self, to: usize) -> Self {
        Self {
            lines: self.lines.get(..to).unwrap_or(&self.lines).to_owned(),
        }
    }

    /// What the daemon said after the first `from` bytes of its lines: the
    /// lines it said since a moment a test marked by this transcript's
    /// length then (`len`), of the same machine -- whose transcript only
    /// grows, a record at a time. None past its end.
    #[must_use]
    pub fn since(&self, from: usize) -> Self {
        Self {
            lines: self.lines.get(from..).unwrap_or_default().to_owned(),
        }
    }
}

impl std::ops::Deref for Transcript {
    type Target = str;

    fn deref(&self) -> &str {
        &self.lines
    }
}

impl PartialEq<str> for Transcript {
    fn eq(&self, lines: &str) -> bool {
        self.lines == lines
    }
}

impl PartialEq<&str> for Transcript {
    fn eq(&self, lines: &&str) -> bool {
        self.lines == *lines
    }
}

impl AsRef<Self> for Transcript {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl std::fmt::Display for Transcript {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.lines)
    }
}

/// Everything a machine said so far: its console's text, as it was said --
/// what it reads as, where a text is asked for ([`std::ops::Deref`]) -- and
/// its daemon's transcript, which a judge of the daemon's lines is handed
/// ([`AsRef`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Said {
    /// The console's text.
    console: String,
    /// The daemon's transcript.
    transcript: Transcript,
}

impl Said {
    /// `console` and `transcript`, said by one machine.
    #[must_use]
    pub const fn new(console: String, transcript: Transcript) -> Self {
        Self {
            console,
            transcript,
        }
    }

    /// What its console carried.
    #[must_use]
    pub fn console(&self) -> &str {
        &self.console
    }

    /// What its daemon said, as its transcript holds it.
    #[must_use]
    pub const fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// The same, its console in its words ([`super::plain`]: escape
    /// sequences and carriage returns gone) -- what a judge of the console's
    /// lines reads -- beside the same transcript.
    #[must_use]
    pub fn plain(&self) -> Self {
        Self {
            console: super::plain(&self.console),
            transcript: self.transcript.clone(),
        }
    }

    /// Whether it said every one of `markers`: a marker of the daemon's,
    /// which begins with [`DAEMON`], in its transcript, and any other in
    /// its console's words, escape sequences gone ([`super::plain`]) --
    /// systemd writes `Reached target \e[0;1;39mmulti-user.target\e[0m`,
    /// which a marker of the words never matched as it was said.
    #[must_use]
    pub fn holds_all(&self, markers: &[&str]) -> bool {
        let words = super::plain(&self.console);
        markers.iter().all(|marker| self.holds(&words, marker))
    }

    /// Whether it said any one of `markers`, each looked for where
    /// [`Self::holds_all`] looks for it.
    #[must_use]
    pub fn holds_any(&self, markers: &[&str]) -> bool {
        let words = super::plain(&self.console);
        markers.iter().any(|marker| self.holds(&words, marker))
    }

    /// Whether `marker` is said: in the transcript where it is the daemon's,
    /// else in the console's `words`.
    fn holds(&self, words: &str, marker: &str) -> bool {
        if marker.starts_with(DAEMON) {
            self.transcript.contains(marker)
        } else {
            words.contains(marker)
        }
    }
}

impl std::ops::Deref for Said {
    type Target = str;

    fn deref(&self) -> &str {
        &self.console
    }
}

impl AsRef<Transcript> for Said {
    fn as_ref(&self) -> &Transcript {
        &self.transcript
    }
}

impl std::fmt::Display for Said {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.console)
    }
}

/// What the daemon has said since the machine started, read from what
/// QEMU appended of its transcript's port, `appended` ([`Appended::own`]):
/// every whole record, as QEMU has written them; where QEMU has `ended`,
/// every record, and none of them cut.
///
/// # Panics
///
/// Where the transcript is torn ([`Torn`]), or QEMU ended in the middle of
/// a record: naming the file and the record, as a judge that read on would
/// judge what the daemon did not say.
#[must_use]
pub(super) fn read(appended: &Appended, ended: bool) -> Transcript {
    Transcript::of(
        transcript::read(&appended.own())
            .and_then(|read| {
                if ended {
                    read.ended()
                } else {
                    Ok(read.said().to_owned())
                }
            })
            .unwrap_or_else(|torn| panic!("{}", torn_in(appended, &torn))),
    )
}

/// The lines of each start of the daemon's in `appended`, whole records
/// alone, in order ([`atomos_test_world::transcript::Transcript::starts`]):
/// what a judge of the daemon's rounds reads start by start.
///
/// # Panics
///
/// Where the transcript is torn, as [`read`] does.
pub(super) fn starts(appended: &Appended) -> Vec<String> {
    match transcript::read(&appended.own()) {
        Ok(read) => read.starts().into_iter().map(str::to_owned).collect(),
        Err(torn) => panic!("{}", torn_in(appended, &torn)),
    }
}

/// What a judge that met `torn` in the transcript `appended` fails saying.
fn torn_in(appended: &Appended, torn: &Torn) -> String {
    format!(
        "{}, the test daemon's transcript from byte {}: {torn}; the daemon's lines are \
         judged as it wrote them or not at all (docs/boot/testd.md, \"Its transcript\")",
        appended.named(),
        appended.from
    )
}

#[cfg(test)]
mod tests {
    use super::{Said, Transcript, read, starts};
    use crate::qemu::appended::Appended;

    /// The summary of the red of 2026-12-29, whole.
    const SUMMARY: &str =
        "TESTD summary 305 answered, 0 failed, 14 elsewhere, 0 unbuilt, 0 unjudged";

    #[test]
    fn a_kernel_line_inside_the_console_s_summary_leaves_the_summary_read_whole() {
        // The breaker: the console of the red, the kernel's line printed
        // into the summary's. Oracle: the transcript, which no other writer
        // shares, holds the summary whole, and a wait for it ends on it.
        let console = format!(
            "{SUMMARY}[   32.244018] clocksource: Long readout interval, skipping watchdog check\n"
        );
        let said = Said::new(console, Transcript::written(&format!("{SUMMARY}\n")));
        assert!(said.holds_all(&["TESTD summary", "clocksource: Long readout"]));
        assert_eq!(
            said.transcript().lines().collect::<Vec<_>>(),
            [SUMMARY],
            "the summary, ended where the daemon ended it"
        );
        assert!(said.contains("clocksource"), "the console, as it was said");
        assert_eq!(said.to_string(), said.console());
        let coloured = Said::new(
            "Reached target \u{1b}[0;1;39mmulti-user.target\u{1b}[0m\r\n".to_owned(),
            said.transcript().clone(),
        );
        assert_eq!(
            coloured.plain(),
            Said::new(
                "Reached target multi-user.target\n".to_owned(),
                said.transcript().clone()
            ),
            "its console in its words, beside the same transcript"
        );
    }

    #[test]
    fn a_marker_of_the_daemon_s_is_looked_for_in_its_transcript_alone() {
        // Technique: equivalence partitioning of where a marker stands: the
        // console alone, the transcript alone, both.
        let said = Said::new(
            "TESTD summary 1 answered\nReached target \u{1b}[0;1;39mmulti-user.target\u{1b}[0m\n"
                .to_owned(),
            Transcript::written("TESTD round 1\n"),
        );
        assert!(!said.holds_all(&["TESTD summary"]), "on the console alone");
        assert!(said.holds_all(&["TESTD round 1", "Reached target multi-user.target"]));
        assert!(said.holds_any(&["TESTD summary", "TESTD round"]));
        assert!(!said.holds_any(&["TESTD summary", "Kernel panic"]));
        assert_eq!(
            AsRef::<Transcript>::as_ref(&said).as_str(),
            "TESTD round 1\n"
        );
        assert_eq!(said.transcript().as_ref().to_string(), "TESTD round 1\n");
        let two = Transcript::written("TESTD round 1\nTESTD round 2\n");
        assert_eq!(two.since("TESTD round 1\n".len()), "TESTD round 2\n");
        assert_eq!(two.since(two.len()), Transcript::default());
        assert_eq!(
            two.since(two.len() + 1),
            Transcript::default(),
            "none past its end"
        );
        assert_eq!(two.before("TESTD round 1\n".len()), "TESTD round 1\n");
        assert_eq!(two.before(two.len() + 1), two, "all of it past its end");
    }

    #[test]
    fn a_machine_reads_its_own_start_s_records_and_none_of_an_earlier_start_s() {
        // A workspace's earlier machine left its records, the last cut as
        // its QEMU was killed; this one reads from where it started.
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join(super::TRANSCRIPT);
        std::fs::write(&file, "1 13 TESTD round 1\n2 70 TESTD sum").expect("written");
        let written = Appended::from_now(Some(file.clone()));
        assert_eq!(read(&written, false), Transcript::default());
        let mut appended = std::fs::read(&file).expect("read");
        appended.extend_from_slice(b"1 13 TESTD round 1\n1 2");
        std::fs::write(&file, appended).expect("written");
        assert_eq!(
            read(&written, false).as_str(),
            "TESTD round 1\n",
            "a record begun waits"
        );
        let cut = std::panic::catch_unwind(|| read(&written, true)).expect_err("cut");
        let said = cut.downcast_ref::<String>().expect("a message");
        assert!(
            said.contains("the transcript ends inside the record that begins at byte 19")
                && said.contains("from byte 33")
                && said.ends_with("(docs/boot/testd.md, \"Its transcript\")"),
            "{said}"
        );
        assert_eq!(
            read(&Appended::from_now(Some(at.path().join("none"))), true),
            Transcript::default(),
            "a machine whose daemon never wrote"
        );
    }

    /// Verifies: the daemon's lines are read start by start, a start where
    /// a record numbered 1 begins, whole records alone; a torn transcript
    /// fails as it does for every judge. Technique: two starts and a record
    /// begun; records lost. Oracle: docs/boot/testd.md, "Its transcript".
    #[test]
    fn the_daemon_s_lines_are_read_start_by_start() {
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join(super::TRANSCRIPT);
        let written: String = [(1, "a"), (2, "b"), (1, "c")]
            .into_iter()
            .map(|(number, line)| atomos_test_world::transcript::record(number, line))
            .collect();
        std::fs::write(&file, format!("{written}1 2")).expect("written");
        let appended = Appended {
            file: Some(file.clone()),
            from: 0,
        };
        assert_eq!(starts(&appended), ["a\nb\n", "c\n"]);
        std::fs::write(&file, "1 1 a\n3 1 b\n").expect("written");
        let torn = std::panic::catch_unwind(|| starts(&appended)).expect_err("torn");
        let said = torn.downcast_ref::<String>().expect("a message");
        assert!(
            said.contains("follows record 1: the records between them are lost"),
            "{said}"
        );
    }

    #[test]
    #[should_panic(expected = "follows record 1: the records between them are lost")]
    fn a_record_lost_from_the_transcript_fails_its_judge_with_its_own_words() {
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join(super::TRANSCRIPT);
        std::fs::write(&file, "1 1 a\n3 1 b\n").expect("written");
        let _ = read(
            &Appended {
                file: Some(file),
                from: 0,
            },
            false,
        );
    }
}
