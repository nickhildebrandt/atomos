// SPDX-License-Identifier: Apache-2.0

//! How many entries one line of a program's source may say: at most
//! [`BURST`] within [`INTERVAL`], the rest left out and counted (decision
//! 0256). Once a line has said its share, the first entry it says beyond
//! it is said in its place as
//! [`SHARE_REACHED`](crate::message::journal::SHARE_REACHED): from now
//! until the interval ends, what the line says is left out and counted. The
//! count is said as
//! [`ENTRIES_LEFT_OUT`](crate::message::journal::ENTRIES_LEFT_OUT) with the
//! next entry the program says, from any line, once the interval is over,
//! or when the program ends in order and says what its journal holds
//! ([`crate::flush`]), whichever comes first -- where its ending calls
//! `flush`, which only the compositor's does until every program's one
//! ending is built (decision 0256, amended 2026-12-28).
//!
//! The limit is the line's, not the program's: a program caught in a loop
//! that says the same failure a thousand times a second fills its share and
//! no more, and every other line of the same program goes on being heard.
//! The line is the place that says a thing, not a helper the thing passes
//! through: its place is taken where the entry is made, by
//! `#[track_caller]`, and travels with it ([`crate::entry`]).
//! journald's own limit, 10,000 entries in 30 seconds a service (the
//! journal module), is the program's whole, and drops whatever comes after
//! it, from any line; the line's limit is a tenth of it, so that one loop
//! never exhausts journald's on its own. journald counts what it dropped
//! itself, apart from this count, and says it as its own entry
//! ("Suppressed N messages"). An audit record -- a secret or a
//! credential handed out or kept, a record of who was given what -- is no
//! line's share and passes whole ([`crate::entry::Entry::audited`]): a
//! client that asks often must not turn what it was given into a count.
//!
//! A library's line -- GLib's, said through the program's
//! journal -- is a line of its own, told by the file, line and function the
//! library names ([`Place::Library`]): one warning a toolkit repeats in a
//! loop fills its own share, not every other message of the library's.
//! A message whose library names no place of it -- GLib's older `g_log`,
//! which GLib's and GTK's failed checks (`g_return_if_fail`) say through --
//! is told by its head, its text up to the first `:`: such a check says
//! its function there, so that each check has its share, and no looping
//! one silences the others.
//!
//! What a program cannot say: one that is killed -- `SIGKILL`, a signal it
//! does not handle, the out-of-memory killer, a panic that aborts -- runs
//! nothing more, and the count of an interval still running is lost with
//! it; the [`SHARE_REACHED`](crate::message::journal::SHARE_REACHED) entry
//! said when the line began to be left out is all the journal holds of it.
//! Nor does the journal wake by itself when an interval ends: a thread of
//! its own would be a system call no confined helper's list was made for
//! (decision 0139), which its filter answers by ending the helper; the
//! count waits for the program's next entry or its end.

use std::collections::HashMap;
use std::panic::Location;
use std::time::{Duration, Instant};

use crate::entry::{LibraryPlace, Place};

/// How many entries one line says within [`INTERVAL`] before the rest are
/// left out.
pub const BURST: u32 = 1_000;

/// How long a line's count runs before it starts again.
pub const INTERVAL: Duration = Duration::from_secs(30);

/// How long a message's head is, at most, where it tells a line of a
/// library's that names no place.
pub const LONGEST_HEAD: usize = 128;

/// A line, as the limit keeps it beyond the entry that said it: the
/// program's own by its place in the source, a library's by what the
/// library named of it, or where it named nothing, by the message's head.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Line {
    /// A line of the program's own source.
    Source(&'static Location<'static>),
    /// A line of a library's ([`Place::Library`]).
    Library {
        /// Its file.
        file: Option<String>,
        /// Its line.
        line: Option<u32>,
        /// Its function.
        function: Option<String>,
        /// Where the library named neither its file nor its function: the
        /// message's head ([`head`]).
        head: Option<String>,
    },
}

impl Line {
    /// The line that said `message` at `place`.
    #[must_use]
    pub fn of(place: &Place<'_>, message: &str) -> Self {
        match *place {
            Place::Source(location) => Self::Source(location),
            Place::Library(LibraryPlace {
                file,
                line,
                function,
            }) => Self::Library {
                file: file.map(str::to_owned),
                line,
                function: function.map(str::to_owned),
                head: (file.is_none() && function.is_none()).then(|| head(message).to_owned()),
            },
        }
    }

    /// Its place, as an entry says it.
    #[must_use]
    pub fn place(&self) -> Place<'_> {
        match self {
            Self::Source(location) => Place::Source(location),
            Self::Library {
                file,
                line,
                function,
                ..
            } => Place::Library(LibraryPlace {
                file: file.as_deref(),
                line: *line,
                function: function.as_deref(),
            }),
        }
    }

    /// The order counts are said in: by file, line, column, function and
    /// head.
    fn order(&self) -> (&str, u32, u32, &str, &str) {
        match self {
            Self::Source(location) => (location.file(), location.line(), location.column(), "", ""),
            Self::Library {
                file,
                line,
                function,
                head,
            } => (
                file.as_deref().unwrap_or_default(),
                line.unwrap_or_default(),
                0,
                function.as_deref().unwrap_or_default(),
                head.as_deref().unwrap_or_default(),
            ),
        }
    }
}

/// The line as a person reads it: its place, and where that is no place,
/// the head of what it said.
impl std::fmt::Display for Line {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Library {
                head: Some(head), ..
            } => write!(formatter, "{} (\"{head}\")", self.place()),
            _ => write!(formatter, "{}", self.place()),
        }
    }
}

/// The head of `message` that tells a line of a library's that names no
/// place: its text up to the first `:` or the end of its first line, at most
/// [`LONGEST_HEAD`] bytes, cut on a character. A failed check of GLib's says
/// its function there (`gtk_widget_get_parent: assertion ... failed`).
#[must_use]
pub fn head(message: &str) -> &str {
    let end = message.find([':', '\n']).unwrap_or(message.len());
    let mut end = end.min(LONGEST_HEAD);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    &message[..end]
}

/// A line's entries in the interval that runs.
#[derive(Debug, Clone, Copy)]
struct Count {
    /// When the interval started.
    since: Instant,
    /// How many the line said in it.
    said: u32,
    /// How many it left out in it and are not yet said as a count.
    left_out: u32,
    /// Whether it was said that the line reached its share.
    reached: bool,
}

/// What becomes of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It is said: its line has not said its share.
    Said,
    /// Its line has said its share, and this is the first entry beyond
    /// it in the interval: in its place it is said that the line's entries
    /// are left out for as long as the interval still runs.
    Reached {
        /// How long the interval still runs.
        remaining: Duration,
    },
    /// It is left out, and counted.
    LeftOut,
}

/// What became of the lines of one program.
#[derive(Debug, Default)]
pub struct Limiter {
    /// Each line's count.
    lines: HashMap<Line, Count>,
}

/// A line's entries left out, to be said as their count: of an interval
/// that is over, or of one that runs where the program ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// The line that said them.
    pub line: Line,
    /// How many.
    pub count: u32,
    /// How long the interval they were left out in ran: the whole of it,
    /// or as much of it as had passed where the program ends.
    pub within: Duration,
}

impl Limiter {
    /// What becomes of an entry `line` says at `now`; and, to be said
    /// before it, the count of every line whose interval is over with
    /// entries left out, in the order of their places.
    pub fn admit(&mut self, line: Line, now: Instant) -> (Verdict, Vec<LeftOut>) {
        let mut ended = Vec::new();
        self.lines.retain(|line, count| {
            if now.duration_since(count.since) < INTERVAL {
                return true;
            }
            if count.left_out > 0 {
                ended.push(LeftOut {
                    line: line.clone(),
                    count: count.left_out,
                    within: INTERVAL,
                });
            }
            false
        });
        in_order(&mut ended);
        let count = self.lines.entry(line).or_insert(Count {
            since: now,
            said: 0,
            left_out: 0,
            reached: false,
        });
        let verdict = if count.said < BURST {
            count.said += 1;
            Verdict::Said
        } else if count.reached {
            count.left_out += 1;
            Verdict::LeftOut
        } else {
            count.reached = true;
            count.left_out += 1;
            Verdict::Reached {
                remaining: INTERVAL.saturating_sub(now.duration_since(count.since)),
            }
        };
        (verdict, ended)
    }

    /// The count of every line with entries left out in the interval that
    /// runs at `now`, as much of it as passed, in the order of their places:
    /// what the program says as it ends. Each line's share stays as it is
    /// for the rest of its interval, its count started again from none.
    pub fn flush(&mut self, now: Instant) -> Vec<LeftOut> {
        let mut held: Vec<LeftOut> = self
            .lines
            .iter_mut()
            .filter(|(_, count)| count.left_out > 0)
            .map(|(line, count)| LeftOut {
                line: line.clone(),
                count: std::mem::take(&mut count.left_out),
                within: now.duration_since(count.since).min(INTERVAL),
            })
            .collect();
        in_order(&mut held);
        held
    }

    /// How many entries the line at `file` and `line` said in the interval
    /// that runs, at any column: what a test of a `say` reads to know its
    /// entry was counted at its caller's line.
    #[cfg(test)]
    pub(crate) fn said_at(&self, file: &str, line: u32) -> u32 {
        self.lines
            .iter()
            .filter(|(said, _)| {
                matches!(said, Line::Source(at) if at.file() == file && at.line() == line)
            })
            .map(|(_, count)| count.said)
            .sum()
    }
}

/// `counts` in the order of their lines' places.
fn in_order(counts: &mut [LeftOut]) {
    counts.sort_unstable_by(|one, other| one.line.order().cmp(&other.line.order()));
}

#[cfg(test)]
mod tests {
    use std::panic::Location;
    use std::time::{Duration, Instant};

    use super::{BURST, INTERVAL, LONGEST_HEAD, LeftOut, Limiter, Line, Verdict, head};
    use crate::entry::{LibraryPlace, Place};

    #[track_caller]
    fn here() -> Line {
        Line::Source(Location::caller())
    }

    /// Technique: state transition -- said, its share reached, left out,
    /// its interval over. Oracle: decision 0256 §3, amended 2026-12-28.
    #[test]
    fn a_line_says_its_burst_then_that_it_reached_it_then_is_counted_until_its_interval_ends() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let looping = here();
        for _ in 0..BURST {
            assert_eq!(
                limiter.admit(looping.clone(), start),
                (Verdict::Said, Vec::new())
            );
        }
        // The first beyond the share says so, with how long is left.
        assert_eq!(
            limiter.admit(looping.clone(), start + INTERVAL / 30),
            (
                Verdict::Reached {
                    remaining: INTERVAL / 30 * 29
                },
                Vec::new()
            )
        );
        for _ in 0..6 {
            assert_eq!(
                limiter.admit(looping.clone(), start + INTERVAL / 30),
                (Verdict::LeftOut, Vec::new())
            );
        }
        // Another line is heard while the first is left out.
        let other = here();
        assert_eq!(
            limiter.admit(other.clone(), start + INTERVAL / 15),
            (Verdict::Said, Vec::new())
        );
        // Once the interval is over, the next entry from any line comes after
        // the count of what was left out, and the line starts again.
        let (verdict, ended) = limiter.admit(other.clone(), start + INTERVAL);
        assert_eq!(verdict, Verdict::Said);
        assert_eq!(
            ended,
            [LeftOut {
                line: looping.clone(),
                count: 7,
                within: INTERVAL
            }]
        );
        assert_eq!(
            limiter.admit(looping.clone(), start + INTERVAL),
            (Verdict::Said, Vec::new())
        );
    }

    #[test]
    fn an_interval_with_nothing_left_out_ends_without_a_word() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let line = here();
        assert_eq!(
            limiter.admit(line.clone(), start),
            (Verdict::Said, Vec::new())
        );
        assert_eq!(
            limiter.admit(line.clone(), start + INTERVAL * 2),
            (Verdict::Said, Vec::new())
        );
        assert_eq!(limiter.flush(start + INTERVAL * 2), []);
    }

    #[test]
    fn counts_that_end_together_are_said_in_the_order_of_their_places() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let first = here();
        let second = here();
        for line in [second.clone(), first.clone()] {
            for _ in 0..=BURST {
                let _ = limiter.admit(line.clone(), start);
            }
        }
        let (_, ended) = limiter.admit(here(), start + INTERVAL);
        let lines: Vec<Line> = ended.into_iter().map(|left_out| left_out.line).collect();
        assert_eq!(lines, [first, second]);
    }

    /// An ending inside the interval: the count of every line held, for as
    /// long as the interval ran, in the order of the places; the share stays
    /// spent, and what comes after is counted from none (boundary: the
    /// first entry past the share, and a flush with nothing held).
    #[test]
    fn a_flush_inside_the_interval_says_every_count_held_and_the_share_stays_spent() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let (first, second) = (here(), here());
        for line in [second.clone(), first.clone()] {
            for _ in 0..BURST + 3 {
                let _ = limiter.admit(line.clone(), start);
            }
        }
        let quiet = here();
        let _ = limiter.admit(quiet.clone(), start);
        let held = limiter.flush(start + INTERVAL / 3);
        assert_eq!(
            held,
            [
                LeftOut {
                    line: first.clone(),
                    count: 3,
                    within: INTERVAL / 3
                },
                LeftOut {
                    line: second,
                    count: 3,
                    within: INTERVAL / 3
                }
            ]
        );
        assert_eq!(limiter.flush(start + INTERVAL / 2), []);
        // Still beyond its share, and not said to have reached it again.
        assert_eq!(
            limiter.admit(first.clone(), start + INTERVAL / 2),
            (Verdict::LeftOut, Vec::new())
        );
        let (_, ended) = limiter.admit(quiet, start + INTERVAL);
        assert_eq!(
            ended,
            [LeftOut {
                line: first,
                count: 1,
                within: INTERVAL
            }]
        );
    }

    /// A library's lines (partition: the same file, line and function; a
    /// line of the same file apart; a place named by nothing, told by the
    /// message's head -- the same check twice, another check apart), each
    /// told by what the library names of it, and the program's own line
    /// beside them (oracle: decision 0256 §3, a share a line).
    #[test]
    fn a_library_s_line_is_told_by_what_the_library_names_of_it() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let warned = Place::Library(LibraryPlace {
            file: Some("../gtk/gtkwidget.c"),
            line: Some(4021),
            function: Some("gtk_widget_measure"),
        });
        // The same place, made again from another message's fields.
        let file = String::from("../gtk/gtkwidget.c");
        let again = Place::Library(LibraryPlace {
            file: Some(&file),
            line: Some(4021),
            function: Some("gtk_widget_measure"),
        });
        let beside = Place::Library(LibraryPlace {
            file: Some("../gtk/gtkwidget.c"),
            line: Some(4022),
            function: Some("gtk_widget_measure"),
        });
        let unnamed = Place::Library(LibraryPlace::default());
        let measured = "Trying to measure GtkBox";
        let failed = "gtk_widget_get_parent: assertion 'GTK_IS_WIDGET (widget)' failed";
        for _ in 0..BURST {
            assert_eq!(
                limiter.admit(Line::of(&warned, measured), start).0,
                Verdict::Said
            );
        }
        assert_ne!(
            limiter.admit(Line::of(&again, "another text"), start).0,
            Verdict::Said
        );
        assert_eq!(
            limiter.admit(Line::of(&beside, measured), start).0,
            Verdict::Said
        );
        assert_eq!(limiter.admit(here(), start).0, Verdict::Said);
        for _ in 0..BURST {
            assert_eq!(
                limiter.admit(Line::of(&unnamed, failed), start).0,
                Verdict::Said
            );
        }
        assert_ne!(
            limiter.admit(Line::of(&unnamed, failed), start).0,
            Verdict::Said
        );
        // Another failed check, which names no place either, has its own.
        let other = "g_object_ref: assertion 'G_IS_OBJECT (object)' failed";
        assert_eq!(
            limiter.admit(Line::of(&unnamed, other), start).0,
            Verdict::Said
        );
        let (_, ended) = limiter.admit(here(), start + INTERVAL);
        assert_eq!(
            ended,
            [
                LeftOut {
                    line: Line::of(&unnamed, failed),
                    count: 1,
                    within: INTERVAL,
                },
                LeftOut {
                    line: Line::of(&warned, measured),
                    count: 1,
                    within: INTERVAL,
                },
            ]
        );
        assert_eq!(ended[1].line.place(), warned);
        assert_eq!(ended[0].line.place(), unnamed);
        assert_eq!(ended[1].line.to_string(), "../gtk/gtkwidget.c:4021");
        assert_eq!(
            ended[0].line.to_string(),
            "a place its library did not name (\"gtk_widget_get_parent\")"
        );
    }

    /// A message's head (partition: up to a `:`, up to the end of its first
    /// line, the whole of a short one; boundary: longer than
    /// [`LONGEST_HEAD`], cut on a character).
    #[test]
    fn a_message_s_head_is_its_text_up_to_its_first_colon_or_line_s_end() {
        assert_eq!(head("g_object_ref: assertion failed"), "g_object_ref");
        assert_eq!(head("two\nlines: here"), "two");
        assert_eq!(head("short"), "short");
        let long = "\u{e9}".repeat(LONGEST_HEAD);
        let cut = head(&long);
        assert!(cut.len() <= LONGEST_HEAD && cut.len() >= LONGEST_HEAD - 1);
        assert!(long.starts_with(cut));
        let odd = format!("a{long}");
        assert_eq!(head(&odd).len(), LONGEST_HEAD - 1);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_entry_of_a_line_is_said_or_counted_once(
            // 20 ms apart on average: past the share within an interval, and
            // across intervals once a run is longer than one.
            gaps in proptest::collection::vec(0u64..40, 1..3_000),
            ends_early in proptest::bool::ANY,
        ) {
            let mut limiter = Limiter::default();
            let line = here();
            let mut now = Instant::now();
            let (mut said, mut counted) = (0u64, 0u64);
            for gap in &gaps {
                now += Duration::from_millis(*gap);
                let (verdict, ended) = limiter.admit(line.clone(), now);
                said += u64::from(verdict == Verdict::Said);
                counted += ended.iter().map(|left_out| u64::from(left_out.count)).sum::<u64>();
            }
            let held = if ends_early {
                limiter.flush(now)
            } else {
                limiter.admit(here(), now + INTERVAL).1
            };
            counted += held.iter().map(|left_out| u64::from(left_out.count)).sum::<u64>();
            proptest::prop_assert_eq!(said + counted, gaps.len() as u64);
        }
    }
}
