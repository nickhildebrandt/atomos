// SPDX-License-Identifier: Apache-2.0

//! The claims a release's tested run answered: `claims`, a table of two
//! columns read and written by the one form of every table of ours
//! (atomos-tsv, CONTRIBUTING §5d): its first row the stage-3 run that
//! answered them, `run` and the run's name, then a row a claim, its id and
//! the verdict the run gave it -- in the order of their ids, each once:
//!
//! ```text
//! run<TAB>stage3-run-1
//! desktop:lock/idle<TAB>ok
//! desktop:lock/lid<TAB>failed
//! ```
//!
//! The release VM's build writes it from the records of the run that
//! tested it (`atomos_ci::claims::answered`) beside its list, and its
//! statement records the file's SHA-256 (`Statement::claims`); the lane
//! carries it into the request with the build's other files, and the
//! owner's signing command takes it only where it is the file the
//! statement records (`exchange::requested`). An id is a claim's as the
//! claims files name it (`desktop:lock/idle`), written as it is, with no
//! tab and no line's end in it;
//! a verdict the word the test daemon's answer says it by
//! (`atomos_test_world::answer::Verdict`, docs/boot/testd.md): `ok` alone
//! is a claim that held ([`HELD`]); every other word is one that did not.
//!
//! ```
//! use atomos_release_record::claims::{Claims, Malformed};
//!
//! let claims =
//!     Claims::read(b"run\tstage3-run-1\ndesktop:lock/idle\tok\ndesktop:lock/lid\tfailed\n")
//!         .expect("one list of claims");
//! assert_eq!(claims.run(), "stage3-run-1");
//! assert!(claims.held("desktop:lock/idle"));
//! assert!(!claims.held("desktop:lock/lid"));
//! assert_eq!(claims.verdict("desktop:lock/lid"), Some("failed"));
//! assert_eq!(claims.verdict("desktop:lock/super-l"), None);
//! assert_eq!(
//!     Claims::read(b"run\tr\ndesktop:lock/lid\tok\ndesktop:lock/idle\tok\n"),
//!     Err(Malformed::Order { line: 3 })
//! );
//! ```

use std::collections::BTreeMap;

use atomos_tsv::{Form, Misfit, Unwritable};

use crate::sums::valid_name;

/// The file of a build, and of the request that carries it, that holds them.
pub const CLAIMS: &str = "claims";

/// The word the first row names the run by.
pub const RUN: &str = "run";

/// The verdict of a claim that held: the word of
/// `atomos_test_world::answer::Verdict::Ok`, held equal to it by a test of
/// atomos-ci, which reads both.
pub const HELD: &str = "ok";

/// The table's form: a claim's id and its verdict.
const FORM: Form<2> = Form::new(["claim", "verdict"]);

atomos_error::error! {
    /// Why a list of claims is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The first row is not `run` and a run's name: a name that is no file's
        /// name of a list's, or no row at all.
        #[error("the claims do not begin with the run that answered them, `run` and its name")]
        Run,
        /// A line is no row of the table's form.
        #[error("the claims' line {line} {misfit}")]
        Line {
            /// The line, from one.
            line: usize,
            /// Why it is no row.
            misfit: Misfit,
        },
        /// A verdict that is no word of lower-case letters.
        #[error("the claims' line {line} says a verdict that is no word of lower-case letters")]
        Verdict {
            /// The line, from one.
            line: usize,
        },
        /// A claim's id after one that sorts after it, or after itself.
        #[error("the claims are not each once in the order of their ids, at line {line}")]
        Order {
            /// The line, from one.
            line: usize,
        },
        /// They are not UTF-8.
        #[error("the claims are no text")]
        Untext,
    }
}

/// The claims a run answered, each id with its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    run: String,
    answered: BTreeMap<String, String>,
}

impl Claims {
    /// The claims of the run `run`, none answered yet.
    #[must_use]
    pub fn of(run: &str) -> Self {
        Self {
            run: run.to_owned(),
            answered: BTreeMap::new(),
        }
    }

    /// `bytes`, read as the table of claims: its rows by the one form, a
    /// table's prose -- a blank line, one that begins with `#` -- passed
    /// over, as every reader of a table of ours does.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first place the form does not hold.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let text = std::str::from_utf8(bytes).map_err(|_| Malformed::Untext)?;
        let mut rows = FORM.rows(text);
        let Some(Ok(run)) = rows.next() else {
            return Err(Malformed::Run);
        };
        let [word, name] = run.values;
        if word != RUN || !valid_name(name) {
            return Err(Malformed::Run);
        }
        let mut claims = Self::of(name);
        let mut last: Option<String> = None;
        for row in rows {
            let row = row.map_err(|refused| Malformed::Line {
                line: refused.line,
                misfit: refused.misfit,
            })?;
            let [id, verdict] = row.values;
            if !is_verdict(verdict) {
                return Err(Malformed::Verdict { line: row.line });
            }
            if last.as_deref().is_some_and(|last| last >= id) {
                return Err(Malformed::Order { line: row.line });
            }
            last = Some(id.to_owned());
            claims.answered.insert(id.to_owned(), verdict.to_owned());
        }
        Ok(claims)
    }

    /// The run that answered them.
    #[must_use]
    pub fn run(&self) -> &str {
        &self.run
    }

    /// The verdict the run gave the claim `id`, where it answered it.
    #[must_use]
    pub fn verdict(&self, id: &str) -> Option<&str> {
        self.answered.get(id).map(String::as_str)
    }

    /// Whether the claim `id` held: answered, and [`HELD`].
    #[must_use]
    pub fn held(&self, id: &str) -> bool {
        self.verdict(id) == Some(HELD)
    }

    /// The table written by its one form, every row ended: what
    /// [`Claims::read`] reads back as the same claims.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: an id that no row holds -- empty, white space alone,
    /// or beginning with `#` -- or a verdict with a tab or a line's end.
    pub fn written(&self) -> Result<Vec<u8>, Unwritable> {
        let mut text = FORM.write([RUN, &self.run])?;
        text.push('\n');
        for (id, verdict) in &self.answered {
            text.push_str(&FORM.write([id, verdict])?);
            text.push('\n');
        }
        Ok(text.into_bytes())
    }

    /// These claims and `id` answered `verdict`, in place of any verdict
    /// it had.
    #[must_use]
    pub fn with(mut self, id: &str, verdict: &str) -> Self {
        self.answered.insert(id.to_owned(), verdict.to_owned());
        self
    }
}

/// Whether `verdict` is a verdict's word: lower-case letters.
fn is_verdict(verdict: &str) -> bool {
    !verdict.is_empty() && verdict.bytes().all(|byte| byte.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use atomos_tsv::{Misfit, Unwritable};
    use proptest::prelude::{prop, prop_assert_eq};
    use proptest::proptest;

    use super::{Claims, HELD, Malformed};

    /// Verifies: REQ-SIGN-231. Technique: partition -- the run's row: none,
    /// another word, a name that is none, one column; a row of each kind
    /// that is no claim and its verdict: one column, an empty id, a
    /// verdict of capitals, a third column, an empty verdict; bytes that
    /// are no text. Oracle: the module's form,
    /// atomos-tsv's refusals.
    #[test]
    fn a_list_that_is_no_run_s_claims_is_refused_by_its_place() {
        for (text, refused) in [
            (&b""[..], Malformed::Run),
            (b"\n# prose alone\n", Malformed::Run),
            (b"a\tok\n", Malformed::Run),
            (b"run\t.hidden\n", Malformed::Run),
            (b"run stage3-run-1\n", Malformed::Run),
            (
                b"run\tr\ndesktop:lock/idle ok\n",
                Malformed::Line {
                    line: 2,
                    misfit: Misfit::Missing("verdict"),
                },
            ),
            (
                b"run\tr\n\tok\n",
                Malformed::Line {
                    line: 2,
                    misfit: Misfit::Empty("claim"),
                },
            ),
            (b"run\tr\na\tOK\n", Malformed::Verdict { line: 2 }),
            (
                b"run\tr\na\tok\tlate\n",
                Malformed::Line {
                    line: 2,
                    misfit: Misfit::Extra {
                        count: 2,
                        extra: "late".to_owned(),
                    },
                },
            ),
            (
                b"run\tr\na\t\n",
                Malformed::Line {
                    line: 2,
                    misfit: Misfit::Empty("verdict"),
                },
            ),
            (b"\xff\tok\n", Malformed::Untext),
        ] {
            assert_eq!(
                Claims::read(text),
                Err(refused.clone()),
                "{:?}",
                String::from_utf8_lossy(text)
            );
        }
        let none = Claims::read(b"run\tstage3-run-1\n").expect("a run that answered none");
        assert_eq!(none, Claims::of("stage3-run-1"));
    }

    /// Verifies: REQ-SIGN-231. Technique: partition -- ids in order, out
    /// of it, and twice. Oracle: the module's form, each id once in order.
    #[test]
    fn claims_are_each_once_in_the_order_of_their_ids() {
        assert!(Claims::read(b"run\tr\na\tok\nb\tfailed\n").is_ok());
        assert_eq!(
            Claims::read(b"run\tr\nb\tok\na\tok\n"),
            Err(Malformed::Order { line: 3 })
        );
        assert_eq!(
            Claims::read(b"run\tr\na\tok\na\tfailed\n"),
            Err(Malformed::Order { line: 3 })
        );
    }

    /// Verifies: REQ-SIGN-231. Technique: partition -- a claim held, one
    /// answered otherwise, one not answered. Oracle: the test daemon's
    /// verdicts, `ok` alone a pass (docs/boot/testd.md).
    #[test]
    fn a_claim_holds_only_where_its_run_answered_it_ok() {
        let claims =
            Claims::read(b"run\tr\na\tok\nb\tfailed\nc\tunjudged\n").expect("one list of claims");
        assert_eq!(claims.run(), "r");
        assert!(claims.held("a"));
        assert!(!claims.held("b"));
        assert!(!claims.held("c"));
        assert!(!claims.held("d"));
        assert_eq!(claims.verdict("c"), Some("unjudged"));
        assert_eq!(HELD, "ok");
        let changed = claims.with("b", HELD).with("d", "failed");
        assert!(changed.held("b"));
        assert_eq!(changed.verdict("d"), Some("failed"));
    }

    /// Verifies: REQ-SIGN-231. Technique: partition -- an id holding a
    /// backslash, one holding a tab or a line's end, one beginning with
    /// `#`. Oracle: atomos-tsv's form, which every table of ours reads its
    /// columns by: an id written is read back as it was, and one no row
    /// holds is refused as its form says, nothing written.
    #[test]
    fn an_id_is_written_as_it_is_and_one_no_row_holds_is_refused() {
        let claims = Claims::of("r").with("area:a\\b", HELD);
        let written = claims.written().expect("written");
        assert_eq!(written, b"run\tr\narea:a\\b\tok\n");
        assert_eq!(Claims::read(&written), Ok(claims));
        for id in ["area:a\tb", "area:a\nb"] {
            assert_eq!(
                Claims::of("r").with(id, HELD).written(),
                Err(Unwritable::Separator("claim")),
                "{id:?}"
            );
        }
        assert_eq!(
            Claims::of("r").with("#area:a", HELD).written(),
            Err(Unwritable::Prose("claim"))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SIGN-231. Technique: property, round trip.
        /// Oracle: the form read back -- what is written is read as the
        /// same claims, byte for byte the same when written again.
        #[test]
        fn a_list_written_is_read_back_as_the_same_claims(
            run in "[a-z0-9][a-z0-9._+~-]{0,15}",
            answered in prop::collection::btree_map("[!-\"$-~][ -~]{0,23}", "[a-z]{1,9}", 0..8)
        ) {
            let claims = answered
                .iter()
                .fold(Claims::of(&run), |claims, (id, verdict)| claims.with(id, verdict));
            let written = claims.written().expect("written");
            let read = Claims::read(&written).expect("read back");
            prop_assert_eq!(&read, &claims);
            prop_assert_eq!(read.written().expect("written again"), written);
        }
    }
}
