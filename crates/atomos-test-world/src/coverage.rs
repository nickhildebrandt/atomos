// SPDX-License-Identifier: Apache-2.0

//! A coverage run's answer (decision 0277 §9, roadmap M3.155;
//! `docs/boot/testd.md`, "A service's coverage"): what the test daemon says
//! of one service of the machine's own once `atomos test --coverage` asked
//! it on its line, `coverage <unit>` -- the service stopped, what its
//! runtime wrote of the code that ran read and converted -- and where the
//! runtime is told to write it.
//!
//! ```text
//! TESTD coverage greeter.service + SF:/srv/greeter/server.js
//! TESTD coverage greeter.service + DA:3,1
//! TESTD coverage greeter.service + end_of_record
//! TESTD coverage greeter.service recorded 3 47
//! TESTD coverage stubborn.service unrecorded<TAB>the service does not exit on SIGTERM
//! ```
//!
//! (each `<TAB>` a tab)
//! An answer is either the service's coverage as an LCOV tracefile, a line
//! of it after each `+`, and then how many lines and bytes it said, or no
//! coverage and why. Each line of the tracefile and each reason is escaped as
//! a field of the claims file is ([`atomos_tsv::escape`]), so that no path or
//! function's name breaks the line. Its count lets a reader tell an answer
//! whole from one a line of which is missing or not the one written -- a
//! line the daemon's writer left out, say (`TESTD unsent`) -- what a
//! tracefile cannot afford as an answer to one claim can, where a path cut
//! short would still read as a path.
//!
//! Each line is one the daemon said on its own line, read whole as its
//! record carried it ([`crate::transcript`]), framed as a line of the
//! daemon's is, `TESTD coverage` and the unit ([`crate::said::Coverage`]).
//! The daemon that writes it and `atomos test`, which reads it, hold it by
//! this one definition (§5d rule 28).

/// The word a coverage run asks a service's coverage by, on the daemon's
/// line, and that begins each line of its answer after
/// [`crate::answer::PREFIX`] ([`crate::said::Coverage`]).
pub const WORD: &str = "coverage";

/// The state directory below which each service's runtime writes its
/// coverage in a coverage run: `StateDirectory=atomos-coverage/<service>`,
/// which systemd makes the service's own, whoever it runs as.
pub const STATE: &str = "atomos-coverage";

/// What begins each line of a tracefile in an answer, after the unit.
const LINE: &str = "+ ";

/// What says how many lines and bytes the tracefile had, after the unit.
const RECORDED: &str = "recorded ";

/// What says no coverage was recorded, after the unit, before a tab and
/// why.
const UNRECORDED: &str = "unrecorded\t";

/// Where a coverage run's service `service` -- by its name, its unit
/// `<service>.service` -- has its coverage written: the directory
/// [`STATE`] gives it below `/var/lib`.
#[must_use]
pub fn directory(service: &str) -> String {
    format!("/var/lib/{STATE}/{service}")
}

/// What a coverage run asks of one service: its unit, and the places on
/// the machine the project's files lie at -- each a file or a tree a
/// `files:` entry copies -- the only scripts whose coverage is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The service's unit, `<name>.service`.
    pub unit: String,
    /// Each place, an absolute path.
    pub places: Vec<String>,
}

impl Ask {
    /// Whether the script at `path` is one of the project's files: at one
    /// of its places, or below one.
    #[must_use]
    pub fn holds(&self, path: &str) -> bool {
        self.places.iter().any(|place| {
            path.strip_prefix(place.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }
}

/// The line that asks the daemon for the coverage of the service whose
/// unit is `unit`, of its scripts at `places`: `coverage <unit>`, and after
/// a tab each place, escaped as a field of the claims file is.
#[must_use]
pub fn asked(unit: &str, places: &[String]) -> String {
    let mut line = format!("{WORD} {unit}");
    for place in places {
        line.push('\t');
        line.push_str(&atomos_tsv::escape(place));
    }
    line
}

/// The ask `line` makes, where it is one: `coverage `, a unit of no white
/// space, and each place after a tab, an absolute path.
#[must_use]
pub fn read_ask(line: &str) -> Option<Ask> {
    let rest = line.strip_prefix(WORD)?.strip_prefix(' ')?;
    let mut fields = rest.split('\t');
    let unit = fields.next()?;
    if unit.is_empty() || unit.contains(char::is_whitespace) {
        return None;
    }
    let places = fields
        .map(|field| {
            let place = atomos_tsv::unescape(field).ok()?.into_owned();
            place.starts_with('/').then_some(place)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Ask {
        unit: unit.to_owned(),
        places,
    })
}

/// The lines that answer `unit` with its coverage, the LCOV tracefile
/// `tracefile`: a line each of the tracefile's, and how many lines and
/// bytes it has, each line with its end -- as it is read.
#[must_use]
pub fn recorded(unit: &str, tracefile: &str) -> Vec<String> {
    let mut length = Length::default();
    let mut lines: Vec<String> = tracefile
        .split_terminator('\n')
        .map(|line| {
            length.add(line);
            framed(unit, format!("{LINE}{}", atomos_tsv::escape(line)))
        })
        .collect();
    lines.push(framed(
        unit,
        format!("{RECORDED}{} {}", length.lines, length.bytes),
    ));
    lines
}

/// The line that answers `unit` with no coverage, and `why`.
#[must_use]
pub fn unrecorded(unit: &str, why: &str) -> String {
    framed(unit, format!("{UNRECORDED}{}", atomos_tsv::escape(why)))
}

/// The line of `unit`'s answer that says `line` of it.
fn framed(unit: &str, line: String) -> String {
    crate::said::Coverage {
        unit: unit.to_owned(),
        framed: line,
    }
    .written()
}

/// What a whole answer for one unit says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// Its coverage, the tracefile whole, a line's end after each line.
    Recorded(String),
    /// No coverage, and why.
    Unrecorded(String),
    /// A tracefile that came short, long or cut: how long the daemon said
    /// it was -- none where another writer cut the count -- and how long
    /// what was heard is.
    Garbled {
        /// The length the daemon said.
        said: Option<Length>,
        /// The length heard.
        heard: Length,
    },
}

/// How long a tracefile is: its lines, and its bytes, each line's end
/// among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Length {
    /// Its lines.
    pub lines: usize,
    /// Its bytes.
    pub bytes: usize,
}

impl Length {
    /// `line` added, and its end.
    fn add(&mut self, line: &str) {
        self.lines += 1;
        self.bytes += line.len() + 1;
    }

    /// The length a count says, `<lines> <bytes>`, where it says one.
    fn said(count: &str) -> Option<Self> {
        let (lines, bytes) = count.split_once(' ')?;
        let number = |text: &str| {
            (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| text.parse().ok())
                .flatten()
        };
        Some(Self {
            lines: number(lines)?,
            bytes: number(bytes)?,
        })
    }
}

/// One line of an answer, read.
enum Said {
    Line(String),
    Recorded(String),
    Unrecorded(String),
}

/// The answer for `unit` in `answered`, what the daemon said on its line
/// since it was asked: its lines read in order up to the first that ends
/// it, every other line passed over -- or none, where nothing has ended it
/// yet.
#[must_use]
pub fn read(answered: &str, unit: &str) -> Option<Answered> {
    let mut tracefile = String::new();
    let mut heard = Length::default();
    for line in answered.split('\n') {
        match said(line, unit) {
            None => {}
            Some(Said::Line(text)) => {
                heard.add(&text);
                tracefile.push_str(&text);
                tracefile.push('\n');
            }
            Some(Said::Recorded(count)) => {
                return Some(match Length::said(&count) {
                    Some(said) if said == heard => Answered::Recorded(tracefile),
                    said => Answered::Garbled { said, heard },
                });
            }
            Some(Said::Unrecorded(why)) => return Some(Answered::Unrecorded(why)),
        }
    }
    None
}

/// `line` the daemon said, read as a line of the answer for `unit`, where
/// it is one.
fn said(line: &str, unit: &str) -> Option<Said> {
    let crate::said::Coverage {
        unit: framing,
        framed,
    } = crate::said::Coverage::read(line)?;
    (framing == unit).then_some(())?;
    if let Some(text) = framed.strip_prefix(LINE) {
        atomos_tsv::unescape(text)
            .ok()
            .map(|text| Said::Line(text.into_owned()))
    } else if let Some(count) = framed.strip_prefix(RECORDED) {
        Some(Said::Recorded(count.to_owned()))
    } else {
        framed
            .strip_prefix(UNRECORDED)
            // A reason whose escape does not read is said as written, never
            // taken for an answer not given yet.
            .map(|why| {
                Said::Unrecorded(atomos_tsv::unescape(why).map_or_else(
                    |unknown| {
                        format!(
                            "{why} (as written: its escape {} is none of the one escape's four)",
                            unknown.written()
                        )
                    },
                    std::borrow::Cow::into_owned,
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Answered, Ask, Length, asked, directory, read, read_ask, recorded, unrecorded};

    /// The lines the specification shows, read from it.
    fn documented() -> String {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### A service's coverage")
            .skip_while(|line| !line.starts_with("TESTD coverage"))
            .take_while(|line| line.starts_with("TESTD coverage"))
            .map(|line| line.replace("<TAB>", "\t") + "\n")
            .collect()
    }

    #[test]
    fn the_answers_the_specification_shows_are_read_as_what_it_says() {
        // Technique: example from the specification, both kinds of answer.
        // Oracle: docs/boot/testd.md, "A service's coverage".
        let shown = documented();
        assert_eq!(
            read(&shown, "greeter.service"),
            Some(Answered::Recorded(
                "SF:/srv/greeter/server.js\nDA:3,1\nend_of_record\n".to_owned()
            ))
        );
        assert_eq!(
            read(&shown, "stubborn.service"),
            Some(Answered::Unrecorded(
                "the service does not exit on SIGTERM".to_owned()
            ))
        );
        assert_eq!(
            asked("greeter.service", &["/srv/greeter".to_owned()]),
            "coverage greeter.service\t/srv/greeter"
        );
        assert_eq!(directory("greeter"), "/var/lib/atomos-coverage/greeter");
    }

    #[test]
    fn an_answer_is_read_among_the_daemon_s_other_lines() {
        // Technique: equivalence partitions of the daemon's lines: its
        // round's, another unit's answer between, another answer between.
        // Oracle: the tracefile written, read back the same.
        let mut said = String::from("TESTD round 2\n");
        let lines = recorded("a.service", "SF:/srv/a\tb.js\nDA:1,0\nend_of_record\n");
        said.push_str(&lines[0]);
        said.push('\n');
        said.push_str(&unrecorded("b.service", "Python is not measured yet"));
        said.push('\n');
        said.push_str("TESTD ok system:hostname/live [hostname:4]\n");
        for line in &lines[1..] {
            said.push_str(line);
            said.push('\n');
        }
        assert_eq!(
            read(&said, "a.service"),
            Some(Answered::Recorded(
                "SF:/srv/a\tb.js\nDA:1,0\nend_of_record\n".to_owned()
            ))
        );
        assert_eq!(
            read(&said, "b.service"),
            Some(Answered::Unrecorded(
                "Python is not measured yet".to_owned()
            ))
        );
        assert_eq!(read(&said, "c.service"), None, "never asked");
        // A reason whose escape does not read: the answer, said as written.
        let garbled = unrecorded("d.service", "none").replace("none", "n\\qone");
        assert_eq!(
            read(&garbled, "d.service"),
            Some(Answered::Unrecorded(
                "n\\qone (as written: its escape \\q is none of the one escape's four)".to_owned()
            ))
        );
        assert_eq!(read(&said[..40], "a.service"), None, "not ended yet");
        // A line is the answer's where it begins with its words: the same
        // words after the journal's, as a console showed them, are none.
        let journal = format!(
            "[ 30.2] atomos-testd[1]: {}\n",
            lines.join("\n[ 30.2] atomos-testd[1]: ")
        );
        assert_eq!(read(&journal, "a.service"), None);
    }

    /// The count of 3 lines and 27 bytes, which a whole answer matches.
    const SAID: Option<Length> = Some(Length {
        lines: 3,
        bytes: 27,
    });

    #[test]
    fn a_tracefile_that_lost_gained_or_cut_a_line_is_garbled_never_taken() {
        // Technique: equivalence partitions of the count against what was
        // heard: a line short, a line long, a line whose end is not the
        // one written, a count cut, a count of no numbers.
        // Oracle: the count the writer gives, 3 lines of 27 bytes, which
        // only a whole answer matches.
        let lines = recorded("a.service", "SF:/a\nDA:1,1\nend_of_record\n");
        assert_eq!(
            lines.last().map(String::as_str),
            Some("TESTD coverage a.service recorded 3 27")
        );
        let without = |skipped: usize| {
            lines
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != skipped)
                .flat_map(|(_, line)| [line.as_str(), "\n"])
                .collect::<String>()
        };
        assert_eq!(
            read(&without(1), "a.service"),
            Some(Answered::Garbled {
                said: SAID,
                heard: Length {
                    lines: 2,
                    bytes: 20
                },
            })
        );
        let doubled = format!("{}\n{}", lines[0], without(usize::MAX));
        assert_eq!(
            read(&doubled, "a.service"),
            Some(Answered::Garbled {
                said: SAID,
                heard: Length {
                    lines: 4,
                    bytes: 33
                },
            })
        );
        // A line whose end is not the one written: `DA:1,1` heard as
        // `DA:1,` with other words after it, its `1` on a line of its own.
        let ended_otherwise = format!(
            "{}\n{}other words\n1\n{}\n{}\n",
            lines[0],
            &lines[1][..lines[1].len() - 1],
            lines[2],
            lines[3]
        );
        assert_eq!(
            read(&ended_otherwise, "a.service"),
            Some(Answered::Garbled {
                said: SAID,
                heard: Length {
                    lines: 3,
                    bytes: 37
                },
            }),
            "{ended_otherwise}"
        );
        for count in ["3x", "3", "3 x", "3 +26", " 26"] {
            let cut = format!("{}\nTESTD coverage a.service recorded {count}\n", lines[0]);
            assert_eq!(
                read(&cut, "a.service"),
                Some(Answered::Garbled {
                    said: None,
                    heard: Length { lines: 1, bytes: 6 },
                }),
                "{count}"
            );
        }
    }

    #[test]
    fn an_ask_names_its_unit_and_the_places_of_the_project_s_files_and_nothing_else_is_one() {
        // Technique: equivalence partitions of an ask: no place, places with
        // a tab and a space in them, and lines that are none -- no unit, a
        // unit with white space, a place not absolute, another word.
        // Oracle: docs/boot/testd.md, "Asked on its line", and the places'
        // own words: a file, or a tree and what lies below it.
        let places = ["/srv/a b".to_owned(), "/srv/t\tab/x.js".to_owned()];
        let ask = read_ask(&asked("web.service", &places)).expect("an ask");
        assert_eq!(
            ask,
            Ask {
                unit: "web.service".to_owned(),
                places: places.to_vec(),
            }
        );
        assert_eq!(
            read_ask("coverage web.service"),
            Some(Ask {
                unit: "web.service".to_owned(),
                places: Vec::new(),
            })
        );
        for line in [
            "coverage",
            "coverage ",
            "coverage a b.service",
            "coverage a.service\tsrv",
            "coverages a.service",
            "ask a.service",
            // An escape none of the one escape's four: no place guessed.
            "coverage a.service\t/srv/\\q",
        ] {
            assert_eq!(read_ask(line), None, "{line:?}");
        }
        assert!(ask.holds("/srv/a b"));
        assert!(ask.holds("/srv/a b/c/d.js"));
        assert!(ask.holds("/srv/t\tab/x.js"));
        assert!(!ask.holds("/srv/a bc.js"));
        assert!(!ask.holds("/srv/t\tab/x.json"));
        assert!(!ask.holds("/usr/share/nodejs/x.js"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_tracefile_said_is_heard_whole(
            texts in proptest::collection::vec("[^\n]{0,24}", 0..12),
            why in "[^\n]{0,40}",
        ) {
            // Technique: property, any lines -- tabs, backslashes and
            // carriage returns among them. Oracle: what was written, read
            // back as itself.
            let tracefile: String = texts.iter().flat_map(|text| [text.as_str(), "\n"]).collect();
            let said = recorded("p.service", &tracefile).join("\n");
            prop_assert_eq!(read(&said, "p.service"), Some(Answered::Recorded(tracefile)));
            let said = unrecorded("p.service", &why);
            prop_assert_eq!(read(&said, "p.service"), Some(Answered::Unrecorded(why)));
        }

        #[test]
        fn any_ask_is_read_as_written(places in proptest::collection::vec("/[^\n]{0,24}", 0..6)) {
            // Technique: property, any places -- tabs, backslashes and
            // spaces among them. Oracle: what was asked, read back as
            // itself.
            let ask = read_ask(&asked("p.service", &places));
            prop_assert_eq!(ask, Some(Ask { unit: "p.service".to_owned(), places }));
        }
    }
}
