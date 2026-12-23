// SPDX-License-Identifier: Apache-2.0

//! What the daemons say of each claim they ask, a line each on the console,
//! and what `atomos test` hears of it: the words of an answer and of a
//! claim broken, said by the daemon that says them and read by the run that
//! reads them, by one definition.
//!
//! ## The line
//!
//! `TESTD <word> <id> [<origin>]`, and after a tab what there is to say
//! about it -- the prober's after `TESTD probed `, the breaking run's after
//! `TESTD broken ` ([`Speaker`]). The id, the origin and what is said are
//! escaped as the claims file's fields are ([`crate::escape`]), so that a
//! line is one line whatever a command printed; white space at the end of
//! what is said is not said. A console interleaves what the kernel and the
//! journal say, so a line is heard wherever on a line it begins. The
//! origin is a field and a line of the configuration (`hostname:17`) and
//! holds no ` [`; the id is what comes before the last one.

use crate::{escape, unescape};

/// Who says a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaker {
    /// The daemon on the machine under test, of the claims it answers.
    Machine,
    /// The prober, of the claims asked from the networks.
    Prober,
    /// The daemon's breaking run (Q-230), of each claim it broke, asked,
    /// mended and asked again.
    Breaker,
}

impl Speaker {
    /// What each of its lines begins with.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Machine => "TESTD ",
            Self::Prober => "TESTD probed ",
            Self::Breaker => "TESTD broken ",
        }
    }
}

/// What a line says of a claim: an [`Answer`], or how it came out of being
/// [`Broken`].
pub trait Verdict: Sized {
    /// The word its line says it with.
    fn word(&self) -> &'static str;

    /// What is said beside the word, or nothing.
    fn detail(&self) -> &str;

    /// The verdict `word` says, with `detail` beside it, where it says one.
    fn read(word: &str, detail: String) -> Option<Self>;
}

/// What came of asking a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The machine agrees.
    Ok,
    /// It agrees, and this is what was measured while it was asked: said
    /// beside the answer, which is `ok`. Heard back as [`Answer::Ok`] where
    /// nothing was measured.
    Measured(String),
    /// It does not, and this is what it said instead.
    Failed(String),
    /// Not a question for this machine, and this is whose it is: never a
    /// pass, since a checker that takes what it cannot see as correct
    /// says a green line and nothing else.
    Elsewhere(String),
    /// About something not built yet, which the claim says, and it does not
    /// hold: neither a pass nor a failure.
    Unbuilt(String),
}

impl Answer {
    /// Whether the machine agrees.
    #[must_use]
    pub fn holds(&self) -> bool {
        matches!(self, Self::Ok | Self::Measured(_))
    }
}

impl Verdict for Answer {
    fn word(&self) -> &'static str {
        match self {
            Self::Ok | Self::Measured(_) => "ok",
            Self::Failed(_) => "failed",
            Self::Elsewhere(_) => "elsewhere",
            Self::Unbuilt(_) => "unbuilt",
        }
    }

    fn detail(&self) -> &str {
        match self {
            Self::Ok => "",
            Self::Measured(why) | Self::Failed(why) | Self::Elsewhere(why) | Self::Unbuilt(why) => {
                why
            }
        }
    }

    fn read(word: &str, detail: String) -> Option<Self> {
        Some(match word {
            "ok" if detail.is_empty() => Self::Ok,
            "ok" => Self::Measured(detail),
            "failed" => Self::Failed(detail),
            "elsewhere" => Self::Elsewhere(detail),
            "unbuilt" => Self::Unbuilt(detail),
            _ => return None,
        })
    }
}

/// How a claim came out of being broken (Q-230): broken, asked, mended and
/// asked again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Broken {
    /// It failed while broken and held again once mended: as it should.
    Failed,
    /// It held while broken, which proves nothing, and why.
    Held(String),
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong, and why.
    Unmended(String),
    /// Nothing broke it, and why.
    None(String),
}

impl Verdict for Broken {
    fn word(&self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Held(_) => "held",
            Self::Unmended(_) => "unmended",
            Self::None(_) => "none",
        }
    }

    fn detail(&self) -> &str {
        match self {
            Self::Failed => "",
            Self::Held(why) | Self::Unmended(why) | Self::None(why) => why,
        }
    }

    fn read(word: &str, detail: String) -> Option<Self> {
        Some(match word {
            "failed" => Self::Failed,
            "held" => Self::Held(detail),
            "unmended" => Self::Unmended(detail),
            "none" => Self::None(detail),
            _ => return None,
        })
    }
}

/// A claim, and what a line says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told<V> {
    /// The claim's id.
    pub id: String,
    /// Its origin, as the claims file has it.
    pub origin: String,
    /// What is said of it.
    pub verdict: V,
}

/// The line `speaker` says `verdict` of the claim `id` from `origin` with,
/// without its newline.
#[must_use]
pub fn told<V: Verdict>(speaker: Speaker, id: &str, origin: &str, verdict: &V) -> String {
    let detail = verdict.detail().trim_end();
    let separator = if detail.is_empty() { "" } else { "\t" };
    format!(
        "{}{} {} [{}]{separator}{}",
        speaker.prefix(),
        verdict.word(),
        escape(id),
        escape(origin),
        escape(detail)
    )
}

/// What `line` says of a claim, where it is one of `speaker`'s lines that
/// says a verdict of one, wherever on the line it begins.
#[must_use]
pub fn heard<V: Verdict>(line: &str, speaker: Speaker) -> Option<Told<V>> {
    let prefix = speaker.prefix();
    let rest = &line[line.find(prefix)? + prefix.len()..];
    let (word, rest) = rest.split_once(' ')?;
    let (claim, detail) = rest.split_once('\t').unwrap_or((rest, ""));
    let (id, origin) = claim.trim_end().rsplit_once(" [")?;
    let origin = origin.strip_suffix(']')?;
    let verdict = V::read(word, unescape(detail.trim_end()))?;
    Some(Told {
        id: unescape(id),
        origin: unescape(origin),
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Answer, Broken, Speaker, Told, Verdict, heard, told};

    #[test]
    fn the_lines_of_the_specification_are_heard_as_they_are_said() {
        // Example-based, from the specification; oracle: the lines
        // `docs/boot/testd.md` shows, read from it.
        let specification = include_str!("../../../docs/boot/testd.md");
        let said = |line: &str| {
            specification
                .lines()
                .find(|shown| shown.starts_with(line))
                .unwrap_or_else(|| panic!("the specification shows {line:?}"))
                .to_owned()
        };
        let line = said("TESTD failed dns:reaches/9.9.9.9 ");
        assert_eq!(
            heard::<Answer>(&line, Speaker::Machine),
            Some(Told {
                id: "dns:reaches/9.9.9.9".to_owned(),
                origin: "dns.upstream:12".to_owned(),
                verdict: Answer::Failed("nothing in the output matched \"198.41.0.4\"".to_owned()),
            })
        );
        let line = said("TESTD ok system:hostname/live ");
        let ok = heard::<Answer>(&line, Speaker::Machine).map(|told| told.verdict);
        assert_eq!(ok, Some(Answer::Ok));
        let line = said("TESTD broken none ");
        let none = heard::<Broken>(&line, Speaker::Breaker).map(|told| told.verdict);
        assert!(
            matches!(&none, Some(Broken::None(why)) if why.starts_with("no breaker for")),
            "{none:?}"
        );
        // Every answer line shown is said back as it is shown.
        for shown in specification.lines().filter(|line| {
            [
                "TESTD ok ",
                "TESTD failed ",
                "TESTD elsewhere ",
                "TESTD unbuilt ",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        }) {
            let heard: Told<Answer> = heard(shown, Speaker::Machine).expect("an answer");
            assert_eq!(
                told(Speaker::Machine, &heard.id, &heard.origin, &heard.verdict),
                shown
            );
        }
    }

    #[test]
    fn the_word_and_the_detail_are_what_the_report_prints() {
        // Technique: equivalence partitioning, a value from each answer;
        // oracle: the words and details of the specification's answer table.
        assert_eq!((Answer::Ok.word(), Answer::Ok.detail()), ("ok", ""));
        let measured = Answer::Measured("38 ns".to_owned());
        assert_eq!((measured.word(), measured.detail()), ("ok", "38 ns"));
        assert!(measured.holds() && Answer::Ok.holds());
        assert!(!Answer::Failed(String::new()).holds());
        let failed = Answer::Failed("why".to_owned());
        assert_eq!((failed.word(), failed.detail()), ("failed", "why"));
        let elsewhere = Answer::Elsewhere("who".to_owned());
        assert_eq!((elsewhere.word(), elsewhere.detail()), ("elsewhere", "who"));
        assert!(!elsewhere.holds());
        let unbuilt = Answer::Unbuilt("not yet".to_owned());
        assert_eq!((unbuilt.word(), unbuilt.detail()), ("unbuilt", "not yet"));
        assert!(!unbuilt.holds());
    }

    #[test]
    fn a_line_is_heard_wherever_it_begins_and_by_its_speaker_alone() {
        // Partition of the speakers and of what stands before a line; oracle:
        // the specification's prefixes (docs/boot/testd.md, "What it says").
        let line = "[  12.5] testd[310]: TESTD probed failed port:x [ssh.port:4]\tnot asked\r";
        let heard_by = |speaker| heard::<Answer>(line, speaker);
        assert_eq!(
            heard_by(Speaker::Prober),
            Some(Told {
                id: "port:x".to_owned(),
                origin: "ssh.port:4".to_owned(),
                verdict: Answer::Failed("not asked".to_owned()),
            })
        );
        // The machine's prefix is in the prober's line, and `probed` is no
        // word of an answer.
        assert_eq!(heard_by(Speaker::Machine), None);
        assert_eq!(heard_by(Speaker::Breaker), None);
        // Neither is the breaking run's word an answer's, nor an answer's
        // other than `failed` one of a broken claim's.
        assert_eq!(
            heard::<Answer>("TESTD broken held a [b]", Speaker::Machine),
            None
        );
        assert_eq!(
            heard::<Broken>("TESTD broken ok a [b]", Speaker::Breaker),
            None
        );
        // A line without its claim's origin, or without a claim, says none.
        for none in [
            "TESTD ok a",
            "TESTD ok a [b",
            "TESTD summary 4 answered",
            "TESTD ok",
        ] {
            assert_eq!(heard::<Answer>(none, Speaker::Machine), None, "{none:?}");
        }
    }

    #[test]
    fn what_is_said_is_one_line_however_many_a_command_printed() {
        // Boundary: line breaks, tabs and backslashes in what is said, in
        // the id and in the origin; oracle: the line is one line, and heard
        // back as said.
        let answer = Answer::Failed("first\nsecond\tthird\\".to_owned());
        let line = told(Speaker::Machine, "a\tb", "c\nd:1", &answer);
        assert_eq!(line.lines().count(), 1, "{line}");
        assert_eq!(
            heard(&line, Speaker::Machine),
            Some(Told {
                id: "a\tb".to_owned(),
                origin: "c\nd:1".to_owned(),
                verdict: answer,
            })
        );
        // What is measured is said beside `ok`; nothing measured is `ok`.
        let measured = Answer::Measured("3.1 ms".to_owned());
        assert_eq!(
            told(Speaker::Machine, "a", "b:-", &measured),
            "TESTD ok a [b:-]\t3.1 ms"
        );
        assert!(measured.holds() && Answer::Ok.holds());
        assert!(!Answer::Elsewhere(String::new()).holds());
        let nothing = told(
            Speaker::Machine,
            "a",
            "b:-",
            &Answer::Measured(" ".to_owned()),
        );
        let heard = heard::<Answer>(&nothing, Speaker::Machine).map(|told| told.verdict);
        assert_eq!(heard, Some(Answer::Ok));
    }

    #[test]
    fn a_broken_claim_is_said_with_its_word_and_why() {
        // Partition of the four outcomes; oracle: the words of
        // docs/boot/testd.md, "Breaking what it asked".
        for (broken, line) in [
            (Broken::Failed, "TESTD broken failed a [b:1]"),
            (
                Broken::Held("it held".to_owned()),
                "TESTD broken held a [b:1]\tit held",
            ),
            (
                Broken::Unmended("no".to_owned()),
                "TESTD broken unmended a [b:1]\tno",
            ),
            (
                Broken::None("none".to_owned()),
                "TESTD broken none a [b:1]\tnone",
            ),
        ] {
            assert_eq!(told(Speaker::Breaker, "a", "b:1", &broken), line);
            assert_eq!(
                heard::<Broken>(line, Speaker::Breaker).map(|told| told.verdict),
                Some(broken.clone())
            );
            assert_eq!(broken.word(), line.split(' ').nth(2).unwrap_or_default());
        }
    }

    /// What is said beside a word, as it is heard back: without the white
    /// space at its end.
    fn trimmed(text: &str) -> String {
        text.trim_end().to_owned()
    }

    fn answer() -> impl Strategy<Value = Answer> {
        prop_oneof![
            Just(Answer::Ok),
            ".*".prop_map(Answer::Measured),
            ".*".prop_map(Answer::Failed),
            ".*".prop_map(Answer::Elsewhere),
            ".*".prop_map(Answer::Unbuilt),
        ]
    }

    fn broken() -> impl Strategy<Value = Broken> {
        prop_oneof![
            Just(Broken::Failed),
            ".*".prop_map(Broken::Held),
            ".*".prop_map(Broken::Unmended),
            ".*".prop_map(Broken::None),
        ]
    }

    /// An origin as the claims file writes one: a field and a line, or `-`.
    fn origin() -> impl Strategy<Value = String> {
        "[a-z._\\[\\]0-9]{1,12}:([0-9]{1,4}|-)"
    }

    proptest! {
        #[test]
        fn every_answer_said_is_heard_back_as_said(
            id in ".*",
            origin in origin(),
            answer in answer(),
            speaker in prop_oneof![Just(Speaker::Machine), Just(Speaker::Prober)],
            before in "[^T]{0,8}",
        ) {
            // Property; oracle: the round trip, what is said trimmed at its
            // end, and nothing measured is `ok`.
            let line = format!("{before}{}", told(speaker, &id, &origin, &answer));
            let Some(expected) = Answer::read(answer.word(), trimmed(answer.detail())) else {
                return Err(TestCaseError::fail("every answer's word is read"));
            };
            prop_assert_eq!(
                heard(&line, speaker),
                Some(Told { id, origin, verdict: expected })
            );
        }

        #[test]
        fn every_broken_claim_said_is_heard_back_as_said(
            id in ".*",
            origin in origin(),
            broken in broken(),
        ) {
            // Property over every verdict of a breaking; oracle: the round
            // trip, the verdict's detail as said, its white space at the end
            // taken off.
            let line = told(Speaker::Breaker, &id, &origin, &broken);
            let Some(expected) = Broken::read(broken.word(), trimmed(broken.detail())) else {
                return Err(TestCaseError::fail("every outcome's word is read"));
            };
            prop_assert_eq!(
                heard(&line, Speaker::Breaker),
                Some(Told { id, origin, verdict: expected })
            );
        }

        #[test]
        fn whatever_a_console_holds_is_heard_or_passed_over(line in ".*") {
            // Property: no panic, and what is heard was said by its speaker.
            for speaker in [Speaker::Machine, Speaker::Prober, Speaker::Breaker] {
                if heard::<Answer>(&line, speaker).is_some() {
                    prop_assert!(line.contains(speaker.prefix()));
                }
            }
        }
    }
}
