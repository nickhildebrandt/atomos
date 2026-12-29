// SPDX-License-Identifier: Apache-2.0

//! The forges' answers of the requests that brought each commit a port's
//! reading asked, kept in the watch's state between its daily runs (the
//! coordinator's ruling of 2026-12-29 on portwatch's review, 2): an answer
//! is taken again for [`KEPT_DAYS`] days, so that a port at an old point
//! does not ask the forge of every commit after it every day, and asked
//! anew after them, so that a label added later is still seen. A commit
//! the forge does not answer is asked again at the next run, and makes its
//! source unread -- the run failed (decision 0147) -- only once it has gone
//! unanswered for [`PATIENCE_DAYS`] days; until then its change is
//! classified by its message alone.
//!
//! The file, `answers.tsv`, holds a line for each commit the last run
//! asked: the day, `answered` or `unanswered`, the repository, the commit,
//! and the requests as GitLab's interface writes them (read back by
//! [`super::feeds::gitlab_requests`]), `-` where unanswered.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::ToSpan;
use jiff::civil::Date;
use serde::Serialize;

use super::feeds::{Request, gitlab_requests, is_commit};
use super::items::Malformed;
use super::upstreams::{Unread, Upstreams};

/// The days an answer is taken again before it is asked anew.
pub const KEPT_DAYS: i64 = 30;

/// The days a commit may go unanswered before its source is unread.
pub const PATIENCE_DAYS: i64 = 7;

/// The answers file's head.
const HEAD: &str = "\
# The forges' answers of the requests that brought each commit the upstream
# watch asked, kept for 30 days; a commit unanswered fails the run after 7.
# columns: day\tanswered|unanswered\trepository\tcommit\trequests (GitLab's form)
";

/// What the forge said of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It answered on `day` with `requests`.
    Answered {
        /// The day it answered.
        day: Date,
        /// The requests that brought the commit.
        requests: Vec<Request>,
    },
    /// It has not answered since `since`.
    Unanswered {
        /// The first day it did not answer.
        since: Date,
    },
}

/// The answers, by repository and commit.
pub type Answers = BTreeMap<(String, String), Answer>;

/// What the requests of a commit are, asked on a day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The requests, answered now or kept.
    Requests(Vec<Request>),
    /// The forge did not answer, and the commit's patience is not out: its
    /// change is classified by its message alone.
    Waiting,
    /// The forge has not answered for [`PATIENCE_DAYS`] days or more.
    Unread(Unread),
}

/// The requests that brought `commit` of the repository at `url`, on
/// `today`: kept in `previous` and fresh, or asked of `upstreams`; what is
/// to be kept of it written into `kept`. An answer past its days that the
/// forge does not answer again is taken still, unanswered from the day it
/// ran out.
pub fn ask(
    previous: &Answers,
    kept: &mut Answers,
    upstreams: &dyn Upstreams,
    (url, commit): (&str, &str),
    today: Date,
) -> Asked {
    let place = (url.to_owned(), commit.to_owned());
    let held = previous.get(&place);
    if let Some(answer @ Answer::Answered { day, requests }) = held
        && today < after(*day, KEPT_DAYS)
    {
        let requests = requests.clone();
        kept.insert(place, answer.clone());
        return Asked::Requests(requests);
    }
    match upstreams.requests(url, commit) {
        Ok(requests) => {
            kept.insert(
                place,
                Answer::Answered {
                    day: today,
                    requests: requests.clone(),
                },
            );
            Asked::Requests(requests)
        }
        Err(unread) => {
            let (since, taken) = match held {
                Some(Answer::Answered { day, requests }) => {
                    (after(*day, KEPT_DAYS), Some(requests.clone()))
                }
                Some(Answer::Unanswered { since }) => (*since, None),
                None => (today, None),
            };
            kept.insert(
                place,
                held.cloned().unwrap_or(Answer::Unanswered { since: today }),
            );
            if today >= after(since, PATIENCE_DAYS) {
                Asked::Unread(Unread::new(
                    url,
                    format!(
                        "the requests of {commit} unanswered since {since}: {}",
                        unread.why
                    ),
                ))
            } else {
                taken.map_or(Asked::Waiting, Asked::Requests)
            }
        }
    }
}

/// `day` and `days` after it.
fn after(day: Date, days: i64) -> Date {
    day.saturating_add(days.days())
}

/// A request as GitLab's interface writes it, the fields kept.
#[derive(Serialize)]
struct Written<'a> {
    iid: u64,
    labels: &'a [String],
}

/// The answers file's text.
#[must_use]
pub fn written(answers: &Answers) -> String {
    let mut text = HEAD.to_owned();
    for ((url, commit), answer) in answers {
        let (day, word, requests) = match answer {
            Answer::Answered { day, requests } => {
                let listed: Vec<Written<'_>> = requests
                    .iter()
                    .map(|request| Written {
                        iid: request.number,
                        labels: &request.labels,
                    })
                    .collect();
                let json = atomos_json::to_string(&listed).unwrap_or_else(|_| "[]".to_owned());
                (day, "answered", json)
            }
            Answer::Unanswered { since } => (since, "unanswered", "-".to_owned()),
        };
        let _ = writeln!(text, "{day}\t{word}\t{url}\t{commit}\t{requests}");
    }
    text
}

/// The answers of an answers file's `text`.
///
/// # Errors
///
/// [`Malformed`]: the first line, neither blank nor a comment, out of the
/// file's form.
pub fn read(text: &str) -> Result<Answers, Malformed> {
    let mut answers = Answers::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let malformed = Malformed {
            line: number + 1,
            what: "a day, answered or unanswered, a repository, a commit and its requests",
        };
        let fields: Vec<&str> = line.split('\t').collect();
        let [day, word, url, commit, requests] = fields.as_slice() else {
            return Err(malformed);
        };
        let day: Date = day.parse().map_err(|_| malformed.clone())?;
        if url.is_empty() || url.chars().any(char::is_control) || !is_commit(commit) {
            return Err(malformed);
        }
        let answer = match (*word, *requests) {
            ("unanswered", "-") => Answer::Unanswered { since: day },
            ("answered", json) => Answer::Answered {
                day,
                requests: gitlab_requests(json.as_bytes()).map_err(|_| malformed.clone())?,
            },
            _ => return Err(malformed),
        };
        answers.insert(((*url).to_owned(), (*commit).to_owned()), answer);
    }
    Ok(answers)
}

#[cfg(test)]
mod tests {
    //! The answers' life, by its days: the oracle is the coordinator's
    //! ruling of 2026-12-29 (kept 30 days; unanswered, the run fails after
    //! 7).

    use std::cell::Cell;

    use jiff::civil::{Date, date};
    use proptest::prelude::*;

    use super::{Answer, Answers, Asked, ask, read, written};
    use crate::watch::feeds::{Commit, Entry, Request, Tag};
    use crate::watch::upstreams::{Files, Unread, Upstreams};

    const URL: &str = "https://git.example/GNOME/app";

    fn commit() -> String {
        "1".repeat(40)
    }

    /// A forge that answers or not, counting what it is asked.
    struct Forge {
        answers: bool,
        asked: Cell<usize>,
    }

    impl Forge {
        fn new(answers: bool) -> Self {
            Self {
                answers,
                asked: Cell::new(0),
            }
        }
    }

    fn unread(what: &str) -> Unread {
        Unread {
            what: what.to_owned(),
            why: "not served".to_owned(),
        }
    }

    impl Upstreams for Forge {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            Err(unread(name))
        }

        fn release(&self, name: &str, _version: &str, _checksum: &str) -> Result<Files, Unread> {
            Err(unread(name))
        }

        fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
            Err(unread(url))
        }

        fn commits(&self, url: &str, _since: &str) -> Result<Vec<Commit>, Unread> {
            Err(unread(url))
        }

        fn tree(&self, url: &str, _revision: &str, _units: &[String]) -> Result<Files, Unread> {
            Err(unread(url))
        }

        fn history(
            &self,
            url: &str,
            _since: &str,
            _tips: &[String],
        ) -> Result<Vec<crate::watch::feeds::Change>, Unread> {
            Err(unread(url))
        }

        fn requests(&self, url: &str, _commit: &str) -> Result<Vec<Request>, Unread> {
            self.asked.set(self.asked.get() + 1);
            if self.answers {
                Ok(vec![labelled()])
            } else {
                Err(unread(url))
            }
        }

        fn answers_at(&self, url: &str) -> Result<String, Unread> {
            Ok(url.to_owned())
        }
    }

    fn labelled() -> Request {
        Request {
            number: 4123,
            labels: vec!["1. Security".to_owned(), "a\ttab \"quoted\"".to_owned()],
        }
    }

    fn asked(previous: &Answers, forge: &Forge, today: Date) -> (Asked, Answers) {
        let mut kept = Answers::new();
        let asked = ask(previous, &mut kept, forge, (URL, &commit()), today);
        (asked, kept)
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: boundary -- an answer taken again on its 29th day and
    /// asked anew on its 30th; a commit unanswered waiting on its 6th day
    /// and its source unread on its 7th; an answer past its days that the
    /// forge does not answer again taken still until 7 days after it ran
    /// out. Oracle: the coordinator's ruling of 2026-12-29 (2 (a)).
    #[test]
    fn an_answer_is_kept_thirty_days_and_a_silence_waited_seven() {
        let day = date(2099, 1, 1);
        let forge = Forge::new(true);
        let (first, kept) = asked(&Answers::new(), &forge, day);
        assert_eq!(first, Asked::Requests(vec![labelled()]));
        assert_eq!(forge.asked.get(), 1);
        let (again, _) = asked(&kept, &forge, date(2099, 1, 30));
        assert_eq!(again, Asked::Requests(vec![labelled()]));
        assert_eq!(forge.asked.get(), 1, "kept, not asked");
        let (_, renewed) = asked(&kept, &forge, date(2099, 1, 31));
        assert_eq!(forge.asked.get(), 2, "past its days, asked anew");
        assert_eq!(
            renewed.values().next(),
            Some(&Answer::Answered {
                day: date(2099, 1, 31),
                requests: vec![labelled()]
            })
        );
        let silent = Forge::new(false);
        let (waiting, kept) = asked(&Answers::new(), &silent, day);
        assert_eq!(waiting, Asked::Waiting);
        assert_eq!(
            kept.values().next(),
            Some(&Answer::Unanswered { since: day })
        );
        let (still, _) = asked(&kept, &silent, date(2099, 1, 7));
        assert_eq!(still, Asked::Waiting);
        let (out, kept_out) = asked(&kept, &silent, date(2099, 1, 8));
        assert!(
            matches!(&out, Asked::Unread(unread) if unread.why.contains("unanswered since 2099-01-01")),
            "{out:?}"
        );
        assert_eq!(kept_out, kept, "the first silent day kept");
        let answered = Answers::from([(
            (URL.to_owned(), commit()),
            Answer::Answered {
                day,
                requests: vec![labelled()],
            },
        )]);
        let (taken, _) = asked(&answered, &silent, date(2099, 2, 6));
        assert_eq!(taken, Asked::Requests(vec![labelled()]));
        let (stale, _) = asked(&answered, &silent, date(2099, 2, 7));
        assert!(matches!(stale, Asked::Unread(_)), "{stale:?}");
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: syntax -- a file as the watch writes it read back the
    /// same, a label with a tab and quotes among it; a line short of a
    /// field, of another word, of no commit, of a repository with a
    /// control character, and of requests out of GitLab's form, each
    /// refused at its line. Oracle: the file's head.
    #[test]
    fn the_answers_file_reads_back_and_refuses_a_line_out_of_form() {
        let answers = Answers::from([
            (
                (URL.to_owned(), commit()),
                Answer::Answered {
                    day: date(2099, 1, 1),
                    requests: vec![labelled()],
                },
            ),
            (
                (URL.to_owned(), "2".repeat(40)),
                Answer::Unanswered {
                    since: date(2099, 1, 2),
                },
            ),
        ]);
        assert_eq!(read(&written(&answers)), Ok(answers));
        let one = "1".repeat(40);
        for line in [
            format!("2099-01-01\tanswered\t{URL}\t{one}"),
            format!("2099-01-01\tasked\t{URL}\t{one}\t[]"),
            format!("2099-01-01\tanswered\t{URL}\tabc\t[]"),
            format!("2099-01-01\tanswered\ta\u{1}b\t{one}\t[]"),
            format!("2099-01-01\tanswered\t{URL}\t{one}\t{{}}"),
            format!("2099-01-01\tunanswered\t{URL}\t{one}\t[]"),
            format!("2099-13-01\tanswered\t{URL}\t{one}\t[]"),
        ] {
            let refused = read(&format!("# head\n\n{line}\n"));
            assert_eq!(
                refused.map_err(|malformed| malformed.line),
                Err(3),
                "{line}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-279.
        /// Technique: property -- any answers written read back the same.
        #[test]
        fn any_answers_read_back_as_written(
            rows in proptest::collection::vec(
                (
                    "[a-z:/.]{1,20}",
                    "[0-9a-f]{40}",
                    0_i16..3000,
                    proptest::option::of(proptest::collection::vec((0_u64..1_000_000, proptest::collection::vec("\\PC{0,12}", 0..3)), 0..3)),
                ),
                0..6,
            ),
        ) {
            let answers: Answers = rows
                .into_iter()
                .map(|(url, commit, offset, requests)| {
                    let day = date(2099, 1, 1).saturating_add(jiff::Span::new().days(i64::from(offset)));
                    let answer = match requests {
                        Some(requests) => Answer::Answered {
                            day,
                            requests: requests
                                .into_iter()
                                .map(|(number, labels)| Request { number, labels })
                                .collect(),
                        },
                        None => Answer::Unanswered { since: day },
                    };
                    ((url, commit), answer)
                })
                .collect();
            prop_assert_eq!(read(&written(&answers)), Ok(answers));
        }
    }
}
