// SPDX-License-Identifier: Apache-2.0

//! How the breaking run says one claim came out of being broken
//! (`docs/boot/testd.md`, "Breaking what it asked"; Q-230): broken, asked,
//! mended and asked again -- and what it was answered each time it was
//! asked, so that a run that passed shows afterwards that each breaker
//! turned its claim red for the claim's own reason.
//!
//! ```text
//! TESTD broken failed system:hostname/live [hostname:4]<TAB>nothing in /etc/hostname matched "gw"<TAB>asked=TESTD failed system:hostname/live [hostname:4]\tnothing in /etc/hostname matched \"gw\"<TAB>mended=TESTD ok system:hostname/live [hostname:4]<TAB>took=212
//! ```
//!
//! (each `<TAB>` a tab)
//!
//! The word after `TESTD broken ` is how it came out ([`Came`]), then the
//! claim's id and its origin in brackets; after a tab, where there is
//! anything to say, why -- the answer while it was broken, where it failed
//! as it should -- and then, each after a tab where it was asked, the
//! answer it was given while broken (`asked=`) and once mended (`mended=`),
//! each the answer's own line ([`crate::answer`]); and last, after a tab,
//! how long breaking, asking, mending and asking again took, in whole
//! milliseconds (`took=`), which the daemon's run and the prober's both
//! say, so that a slow breaking run shows which claim took its time. Why and each answer are
//! cut to [`ANSWER`] octets, their beginning and their end kept and how
//! many octets between them left out said, and escaped as
//! a field of the claims file is ([`crate::escape`]), so that no tab or line
//! break in what a machine said takes the line apart. The daemon writes it,
//! the prober's breaking run in `atomos test` writes it for what the prober
//! asks, and `atomos test` and the test kit read it, by this one definition
//! (§5d rule 28).

/// What every line of the breaking run's about one claim begins with.
pub const PREFIX: &str = "TESTD broken ";

/// The word before the answer it was given while broken.
const ASKED: &str = "asked=";

/// The word before the answer it was given once mended.
const MENDED: &str = "mended=";

/// The word before how long it took, in whole milliseconds.
const TOOK: &str = "took=";

/// How many octets of why and of an answer's line a breaking run's line
/// carries at most, before they are escaped: the beginning of a reason
/// says what was asked, its end what came of it -- a command claim's why is
/// its command first and what it printed last -- and what lies between at
/// length does not fit a line kept for every claim of a run that passed.
pub const ANSWER: usize = 1024;

/// How a claim came out of being broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Came {
    /// It failed while broken and held again once mended: as it should.
    Failed,
    /// It held while broken, which proves nothing.
    Held,
    /// It failed while broken, but not as the fault its breaker planted
    /// makes it fail: it shows nothing of its breaker, and the claim stays
    /// unproven (M3.226).
    Unproven,
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong.
    Unmended,
    /// Nothing broke it.
    None,
    /// It did not hold as the breaking boot answered it, before anything
    /// was broken: a red of its own, which the reds of the claims broken
    /// after it may follow from.
    Unheld,
}

impl Came {
    /// Every way a claim comes out.
    pub const ALL: [Self; 6] = [
        Self::Failed,
        Self::Held,
        Self::Unproven,
        Self::Unmended,
        Self::None,
        Self::Unheld,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Held => "held",
            Self::Unproven => "unproven",
            Self::Unmended => "unmended",
            Self::None => "none",
            Self::Unheld => "unheld",
        }
    }
}

/// One claim of the breaking run, as it came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    /// How it came out.
    pub came: Came,
    /// The claim's id.
    pub id: String,
    /// Where in the configuration it came from.
    pub origin: String,
    /// Why; empty where there is nothing to say.
    pub why: String,
    /// The answer's line it was given while broken, where it was asked.
    pub asked: Option<String>,
    /// The answer's line it was given once mended, where it was asked.
    pub mended: Option<String>,
    /// How long breaking it, asking it, mending it and asking it again
    /// took, in whole milliseconds, where the line says it: every line the
    /// daemon's breaking run and the prober's write does.
    pub took: Option<u64>,
}

impl Broken {
    /// The line that says it, without its line feed: why and each answer
    /// after a tab, each cut to [`ANSWER`] octets and escaped, and how long
    /// it took last; nothing after the origin where there is none. Read and
    /// written again, the line is the same.
    #[must_use]
    pub fn written(&self) -> String {
        let mut line = format!("{PREFIX}{} {} [{}]", self.came.word(), self.id, self.origin);
        let answers = [(ASKED, &self.asked), (MENDED, &self.mended)];
        if self.why.is_empty()
            && answers.iter().all(|(_, answer)| answer.is_none())
            && self.took.is_none()
        {
            return line;
        }
        line.push('\t');
        line.push_str(&crate::escape(&cut(&self.why, ANSWER)));
        for (word, answer) in answers {
            if let Some(answer) = answer {
                line.push('\t');
                line.push_str(word);
                line.push_str(&crate::escape(&cut(answer, ANSWER)));
            }
        }
        if let Some(took) = self.took {
            line.push('\t');
            line.push_str(TOOK);
            line.push_str(&took.to_string());
        }
        line
    }

    /// The claim `line` says came out of being broken, where it says one:
    /// [`PREFIX`], a word of [`Came`], an id and an origin in brackets, and
    /// after a tab why, each answer and how long it took in decimal digits
    /// -- once each, in their order. None for any other line, the breaking
    /// run's summary among them.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = line.strip_prefix(PREFIX)?;
        let (word, rest) = rest.split_once(' ')?;
        let came = Came::ALL.into_iter().find(|came| came.word() == word)?;
        let (claim, after) = rest.split_once('\t').unwrap_or((rest, ""));
        let (id, origin) = claim.split_once(" [")?;
        let origin = origin.strip_suffix(']')?;
        if id.is_empty() || id.contains(' ') {
            return None;
        }
        let mut fields = after.split('\t');
        let mut broken = Self {
            came,
            id: id.to_owned(),
            origin: origin.to_owned(),
            why: crate::unescape(fields.next().unwrap_or_default()),
            asked: None,
            mended: None,
            took: None,
        };
        let mut words = [ASKED, MENDED, TOOK].into_iter();
        for field in fields {
            let word = words.find(|word| field.starts_with(word))?;
            let value = &field[word.len()..];
            match word {
                ASKED => broken.asked = Some(crate::unescape(value)),
                MENDED => broken.mended = Some(crate::unescape(value)),
                _ => broken.took = Some(crate::answer::decimal(value)?),
            }
        }
        Some(broken)
    }
}

/// What a run's evidence keeps the breaking run's lines in ([`kept`]):
/// `breakers.log` in its directory, `<machine>.breakers.log` beside a
/// machine's daemon's log.
pub const BREAKERS: &str = "breakers.log";

/// How many octets of a breaking run's line its evidence keeps at most
/// ([`kept`]): why and both answers, each [`ANSWER`] octets at most and
/// twice that escaped, and room for the claim's id and origin.
pub const KEPT: usize = 8 * ANSWER;

/// The lines of the breaking run in `said` -- each claim's, and its
/// summary -- as a run's evidence keeps them, passed or failed: each
/// ended by a line feed and cut to [`KEPT`] octets as why and each answer
/// are cut to theirs ([`Broken::written`]), every other line left out.
#[must_use]
pub fn kept(said: &str) -> String {
    said.lines()
        .filter(|line| line.starts_with(PREFIX))
        .fold(String::new(), |mut kept, line| {
            kept.push_str(&cut(line, KEPT));
            kept.push('\n');
            kept
        })
}

/// `text` whole where it is at most `bound` octets, else its first octets
/// and its last, each cut where a character ends, and between them how
/// many it left out -- the three at most `bound` octets, so that what was
/// cut is whole when cut again.
fn cut(text: &str, bound: usize) -> String {
    if text.len() <= bound {
        return text.to_owned();
    }
    // The longest saying of what was left out is of all of it.
    let said = format!(" [{} octets left out] ", text.len()).len();
    let room = bound.saturating_sub(said);
    let mut end = room / 2;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut start = text.len() - (room - room / 2);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "{} [{} octets left out] {}",
        &text[..end],
        start - end,
        &text[start..]
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ANSWER, Broken, Came, KEPT, PREFIX, kept};

    fn claim(came: Came) -> Broken {
        Broken {
            came,
            id: "system:hostname/live".to_owned(),
            origin: "hostname:4".to_owned(),
            why: String::new(),
            asked: None,
            mended: None,
            took: None,
        }
    }

    /// Verifies: REQ-TEST-850. Technique: partition. Oracle: specification (the line's grammar, each way a claim comes out, with and without its answers).
    #[test]
    fn each_way_a_claim_comes_out_is_read_from_its_line_with_both_answers() {
        for came in Came::ALL {
            let bare = claim(came);
            assert_eq!(
                bare.written(),
                format!(
                    "TESTD broken {} system:hostname/live [hostname:4]",
                    came.word()
                )
            );
            assert_eq!(Broken::read(&bare.written()), Some(bare.clone()));
            let answered = Broken {
                why: "nothing in /etc/hostname matched \"gw\"".to_owned(),
                asked: Some(
                    "TESTD failed system:hostname/live [hostname:4]\tnothing matched".to_owned(),
                ),
                mended: Some("TESTD ok system:hostname/live [hostname:4]".to_owned()),
                ..bare
            };
            let line = answered.written();
            assert_eq!(line.matches('\t').count(), 3, "{line}");
            assert_eq!(Broken::read(&line), Some(answered));
        }
        // Only the answer once mended: the breaker refused, nothing asked
        // while broken.
        let mended = Broken {
            mended: Some("TESTD ok a:b [c:1]".to_owned()),
            ..claim(Came::Unmended)
        };
        assert_eq!(
            mended.written(),
            "TESTD broken unmended system:hostname/live [hostname:4]\t\tmended=TESTD ok a:b [c:1]"
        );
        assert_eq!(Broken::read(&mended.written()), Some(mended));
        // How long it took, last, after every answer it was given -- and
        // where nothing else is said, after an empty why: what breaking
        // nothing took.
        let timed = Broken {
            why: "broken".to_owned(),
            mended: Some("TESTD ok a:b [c:1]".to_owned()),
            took: Some(212),
            ..claim(Came::Failed)
        };
        assert_eq!(
            timed.written(),
            "TESTD broken failed system:hostname/live [hostname:4]\tbroken\tmended=TESTD ok a:b \
             [c:1]\ttook=212"
        );
        assert_eq!(Broken::read(&timed.written()), Some(timed));
        let untouched = Broken {
            took: Some(0),
            ..claim(Came::None)
        };
        assert_eq!(
            untouched.written(),
            "TESTD broken none system:hostname/live [hostname:4]\t\ttook=0"
        );
        assert_eq!(Broken::read(&untouched.written()), Some(untouched));
    }

    /// Verifies: REQ-TEST-850. Technique: scenario. Oracle: specification (a command claim's why -- its command first, what it printed last -- keeps its last words: the backup's moment claim, 2,481 octets on the line of 2026-12-26, and one four times as long).
    #[test]
    fn a_long_command_claim_s_why_keeps_what_its_command_printed_last() {
        for command in [2_300, 9_200] {
            let why = format!(
                "timeout 450 sh -c {}: exited with exit status: 1: the check refused it: the \
                 hub sent data/srv as of 20261226T193047Z as a snapshot of another moment",
                "x".repeat(command)
            );
            let line = Broken {
                why,
                ..claim(Came::Failed)
            }
            .written();
            let read = Broken::read(&line).expect("a line");
            assert!(read.why.starts_with("timeout 450 sh -c x"), "{}", read.why);
            assert!(
                read.why.ends_with("as a snapshot of another moment"),
                "{}",
                read.why
            );
            assert!(read.why.len() <= ANSWER, "{}", read.why.len());
        }
    }

    /// Verifies: REQ-TEST-850. Technique: partition. Oracle: specification (what is no breaking run's line about a claim).
    #[test]
    fn what_is_no_line_about_a_claim_is_read_as_none() {
        for none in [
            "TESTD broken summary 61 failed as they should, 2 did not, 30 without a breaker",
            "TESTD broken failed a:b [c:1",
            "TESTD broken broke a:b [c:1]",
            "TESTD broken failed  [c:1]",
            "TESTD broken failed a b [c:1]",
            "TESTD broken failed a:b [c:1]x",
            "TESTD broken failed a:b [c:1]\twhy\tmended=x\tasked=y",
            "TESTD broken failed a:b [c:1]\twhy\tasked=x\tasked=y",
            "TESTD broken failed a:b [c:1]\twhy\tfound=x",
            "TESTD broken failed a:b [c:1]\twhy\ttook=212\tmended=x",
            "TESTD broken failed a:b [c:1]\twhy\ttook=",
            "TESTD broken failed a:b [c:1]\twhy\ttook=2.5",
            "TESTD broken failed a:b [c:1]\twhy\ttook=-1",
            "TESTD broken failed a:b [c:1]\twhy\ttook=1\ttook=2",
            "[ 1.0] TESTD broken failed a:b [c:1]",
            "TESTD ok a:b [c:1]",
        ] {
            assert_eq!(Broken::read(none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-TEST-850. Technique: boundary. Oracle: specification (whole up to its bound, then cut where a character ends and said how much).
    #[test]
    fn an_answer_is_carried_whole_up_to_its_bound_and_cut_saying_how_much_past_it() {
        let carried = |answer: &str| {
            let line = Broken {
                why: answer.to_owned(),
                asked: Some(answer.to_owned()),
                mended: Some(answer.to_owned()),
                ..claim(Came::Failed)
            }
            .written();
            let read = Broken::read(&line).expect("a line");
            assert_eq!(
                read.written(),
                line,
                "cut once, the same when written again"
            );
            assert_eq!(
                (read.asked.as_ref(), read.mended.as_ref()),
                (Some(&read.why), Some(&read.why))
            );
            read.why
        };
        let whole = "x".repeat(ANSWER);
        assert_eq!(carried(&whole), whole);
        // Cut with room to say how much: its beginning and its end kept,
        // what is said within the bound.
        let past = format!("a{}z", "x".repeat(ANSWER - 1));
        let said = carried(&past);
        assert!(said.starts_with("ax") && said.ends_with("xz"), "{said}");
        assert!(said.contains(" octets left out] "), "{said}");
        assert!(said.len() <= ANSWER, "{}", said.len());
        // A character across either cut is left out whole: the cuts fall at
        // 500 octets from either end, each within the two octets of U+00E9.
        let across = format!(
            "{}\u{e9}{}",
            "x".repeat(ANSWER / 2 - 13),
            "y".repeat(ANSWER)
        );
        let said = carried(&across);
        assert!(!said.contains('\u{e9}') && said.ends_with('y'), "{said}");
        let across = format!(
            "{}\u{e9}{}",
            "x".repeat(ANSWER),
            "y".repeat(ANSWER / 2 - 13)
        );
        let said = carried(&across);
        assert!(said.starts_with('x') && !said.contains('\u{e9}'), "{said}");
        // Escaped after it is cut: a tab is two octets on the line.
        let tabs = "\t".repeat(ANSWER);
        assert_eq!(carried(&tabs), tabs);
    }

    /// Verifies: REQ-TEST-850. Technique: partition, boundary. Oracle: specification (the breaking run's lines alone, each cut to its bound).
    #[test]
    fn a_run_s_evidence_keeps_its_breaking_lines_alone_each_cut_to_its_bound() {
        let line = Broken {
            why: "nothing matched".to_owned(),
            asked: Some("TESTD failed a:b [c:1]\tnothing matched".to_owned()),
            mended: Some("TESTD ok a:b [c:1]".to_owned()),
            ..claim(Came::Failed)
        }
        .written();
        // Longer than any it writes: a claim's id at length, as a daemon
        // that was not ours might say it.
        let long = format!("{PREFIX}held {}w [c:1]", "w".repeat(KEPT));
        let summary =
            "TESTD broken summary 1 failed as they should, 1 did not, 0 without a breaker";
        let said = format!(
            "TESTD booted one\n{line}\nTESTD ok a:b [c:1]\n{long}\n{summary}\nTESTD broke x:y\n"
        );
        let evidence = kept(&said);
        let lines: Vec<&str> = evidence.lines().collect();
        assert_eq!(lines.len(), 3, "{evidence}");
        assert_eq!(lines[0], line);
        assert_eq!(
            Broken::read(lines[0])
                .and_then(|broken| broken.mended)
                .as_deref(),
            Some("TESTD ok a:b [c:1]")
        );
        assert!(
            lines[1].starts_with(&format!("{PREFIX}held ww"))
                && lines[1].contains(" octets left out] ")
                && lines[1].ends_with("ww [c:1]"),
            "{}",
            lines[1]
        );
        assert!(lines[1].len() <= KEPT);
        // Whole, however long, where it is a line the daemon wrote: why and
        // each answer are cut before.
        let longest = Broken {
            why: "\n".repeat(2 * ANSWER),
            asked: Some("\t".repeat(2 * ANSWER)),
            mended: Some("\\".repeat(2 * ANSWER)),
            took: Some(u64::MAX),
            ..claim(Came::Failed)
        }
        .written();
        assert_eq!(kept(&longest), format!("{longest}\n"));
        assert_eq!(lines[2], summary);
        assert!(evidence.ends_with('\n'));
        assert_eq!(
            kept("TESTD ok a:b [c:1]\n"),
            "",
            "no breaking run, nothing kept"
        );
    }

    fn a_line() -> impl Strategy<Value = Broken> {
        let text = "(?s).{0,40}";
        (
            prop::sample::select(Came::ALL.to_vec()),
            "[a-z]{1,8}:[^ \\p{Cc}]{0,16}",
            "[^\\]\\p{Cc}]{0,24}",
            text,
            proptest::option::of(text),
            proptest::option::of(text),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(came, id, origin, why, asked, mended, took)| Broken {
                came,
                id,
                origin,
                why,
                asked,
                mended,
                took,
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-850. Technique: property. Oracle: inverse (written, then read; one line whatever the answers hold).
        #[test]
        fn every_line_is_one_line_that_reads_back_as_itself(broken in a_line()) {
            let line = broken.written();
            prop_assert!(!line.contains('\n') && !line.contains('\r'));
            prop_assert_eq!(Broken::read(&line), Some(broken));
        }

        /// Verifies: REQ-TEST-850. Technique: property, boundary. Oracle: inverse (read and written again, the line is the same, however long what it carried).
        #[test]
        fn a_line_cut_to_its_bounds_is_the_same_once_read_and_written_again(
            broken in a_line(),
            long in "(?s).{0,1100}",
        ) {
            let line = Broken { why: long.repeat(2), asked: Some(long), ..broken }.written();
            let again = Broken::read(&line).map(|read| read.written());
            prop_assert_eq!(again.as_deref(), Some(line.as_str()));
            prop_assert!(kept(&line).len() <= KEPT + 1);
        }
    }
}
