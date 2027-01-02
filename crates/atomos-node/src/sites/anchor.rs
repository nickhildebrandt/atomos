// SPDX-License-Identifier: Apache-2.0

//! The member's state held to its anchor in the TPM, at every start
//! (decision 0081 as amended 2026-12-31; the brief's item 4): the one
//! anti-rollback protocol of `atomos_ledger::anchor`, its counter
//! `NvIndex::MemberAnchor` held by the one holder of every anchor
//! (`atomos_tpm::anchor`, coretech-r82), defined where the machine is laid
//! (`atomos_tpm::nv::seat`; on test images today, a line of the machine's
//! one TPM list by 48-sitescertificates, roadmap M5.30) and never at a
//! start.
//!
//! **What it guards.** etcd's data and the record of the count the member
//! asks of its counter ([`RECORD`]) lie in one dataset, so that a copy of
//! the one is a copy of the other: a state put back from before a start,
//! a disk written back, a dataset lost whole, is behind its counter, and
//! refused -- it may have voted for, or acknowledged, entries
//! it no longer holds, and Raft's safety rests on every voter keeping them
//! (sitesagreement-report.md §1: "a voter that lost its state never votes
//! again until readmitted").
//!
//! **A start is one step, written ahead** ([`started`]): the step a start
//! before left half done is completed -- its count recorded and kept, the
//! counter not yet raised: a power cut, never a rollback (the coldstart
//! study's K23) --; then this start's count, one above the counter's, is
//! recorded and kept, synced with its directory, and only then the
//! counter raised to it. So the counter is never ahead of the state it
//! guards, and a state behind it was put back.
//!
//! **What it binds** is how often the state was kept past a start, not its
//! content: a writer of the dataset who keeps the record can put back an
//! older etcd beside it, and a copy taken and put back between two starts
//! is not seen -- the record's count is the same (anchor.rs: "it is a
//! second reading of the same `Anchor`", roadmap M4.78, binds the content).
//! etcd's data lost alone, the record kept, is the start's to refuse: a
//! member the group lists as started is never taken again on an empty log
//! (`super::start::Unstarted::Lost`).

use std::io::Write as _;
use std::path::Path;

use atomos_ledger::anchor::{Behind, Reading, asked, behind, recorded};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_tpm::anchor::{Holder, Unanchored};

/// Below the member's data, the record of the count the member asks of its
/// counter: the count in decimal and a line feed.
pub const RECORD: &str = "anchored";

/// The most of the record read: a count of twenty digits and its line
/// feed.
const LONGEST: u64 = 21;

atomos_error::error! {
    /// Why the member does not start.
    #[derive(Debug)]
    pub enum Refused {
        /// Its state is behind its counter.
        #[error(
            "the member's state is behind its TPM counter (it records {anchored}, the counter reads \
             {reading}): put back, cut, or its data lost -- it never votes again until it is \
             readmitted as a new member ({behind})"
        )]
        Behind {
            /// The count its state records, or none.
            anchored: String,
            /// The counter as read.
            reading: String,
            /// The protocol's refusal.
            behind: Behind,
        },
        /// The record is no count.
        #[error("{path}: no count of the member's anchor ({why})")]
        Record {
            /// Its path.
            path: String,
            /// Why.
            why: String,
        },
        /// The counter is at the most a TPM counts.
        #[error("the member's counter is at the most a TPM counts: no start counts past it")]
        Exhausted,
        /// The TPM refused, or was not read.
        #[error("the member's anchor in the TPM was not read or not counted")]
        Tpm(#[source] Unanchored),
    }
}

/// The count the record in `state` holds, none where it is not there.
///
/// # Errors
///
/// [`Refused::Record`] where it is there and holds no count, or is not
/// read.
pub fn kept(state: &Path) -> Result<Option<u64>, Refused> {
    let path = state.join(RECORD);
    let unread = |why: String| Refused::Record {
        path: path.display().to_string(),
        why,
    };
    let text = match std::fs::File::open(&path) {
        Ok(file) => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(file, LONGEST), &mut text)
                .map_err(|error| unread(atomos_error::said(&error)))?;
            text
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unread(atomos_error::said(&error))),
    };
    text.strip_suffix('\n')
        .and_then(|count| count.parse::<u64>().ok())
        .filter(|count| count.to_string().len() + 1 == text.len())
        .map(Some)
        .ok_or_else(|| unread("it is no count and a line feed".to_owned()))
}

/// `count` recorded in `state`, synced with its directory before this
/// returns.
///
/// # Errors
///
/// [`Refused::Record`] where it was not.
fn record(state: &Path, count: u64) -> Result<(), Refused> {
    let path = state.join(RECORD);
    replace(
        &path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| writeln!(file, "{count}"),
    )
    .map_err(|error| Refused::Record {
        path: path.display().to_string(),
        why: atomos_error::said(&error),
    })
}

/// The reading as a sentence says it.
fn said(reading: Reading) -> String {
    match reading {
        Reading::Counted(count) => count.to_string(),
        Reading::Begun(count) => format!("{count}, as it was begun"),
        Reading::Undefined => "never counted".to_owned(),
    }
}

/// One start of the member whose state is in `state`, its counter held by
/// `holder`: refused where the state is behind the counter; otherwise the
/// step a start before left half done completed, this start's count
/// recorded and kept, and the counter raised to it. The count this start
/// recorded.
///
/// # Errors
///
/// [`Refused::Behind`] where the state is behind its counter; what the
/// record and the TPM refused.
pub fn started<H: Holder>(holder: &mut H, state: &Path) -> Result<u64, Refused> {
    let anchored = kept(state)?;
    let reading = holder.read().map_err(|error| Refused::Tpm(error.into()))?;
    if behind(anchored, reading) {
        return Err(Refused::Behind {
            anchored: anchored.map_or_else(|| "nothing".to_owned(), |count| count.to_string()),
            reading: said(reading),
            behind: Behind,
        });
    }
    // The step a start before left half done: a power cut between its
    // record and its raise.
    holder
        .asked(asked(anchored, Some(reading)))
        .map_err(Refused::Tpm)?;
    let reading = holder.read().map_err(|error| Refused::Tpm(error.into()))?;
    let count = recorded(Some(reading)).ok_or(Refused::Exhausted)?;
    record(state, count)?;
    holder
        .asked(asked(Some(count), Some(reading)))
        .map_err(Refused::Tpm)?;
    Ok(count)
}

/// `atomos-node sites-member anchor`: one start of the member whose state
/// is in `state`, its counter held by `holder` -- on a machine
/// `atomos_tpm::anchor::OnDevice`, the TPM opened for each act --, said to
/// `journal`. Whether the member may start.
pub fn anchored<H: Holder>(
    mut holder: H,
    state: &Path,
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    use atomos_journal::Priority;
    match started(&mut holder, state).map_err(|error| atomos_error::said(&error)) {
        Ok(count) => {
            crate::program::say(
                journal,
                Priority::Info,
                format!("the member's state is anchored at {count}: it starts"),
            );
            true
        }
        Err(why) => {
            crate::program::say(journal, Priority::Error, why);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_ledger::anchor::{Asked, BEGUN, Reading};
    use atomos_tpm::anchor::Unanchored;

    use super::{Holder, RECORD, Refused, anchored, kept, started};

    /// A TPM's counter as the one holder answers: never counted, begun at
    /// a count above every count the TPM had, raised one count at a time.
    #[derive(Debug, Default)]
    struct Counter {
        count: Option<u64>,
        begun: Option<u64>,
        fails: bool,
    }

    /// What a TPM whose owner another system holds answers: the storage
    /// parent not taken, nothing read.
    fn elsewhere() -> atomos_tpm::Error {
        atomos_tpm::Error::OwnerElsewhere {
            handle: 0x8100_0001,
        }
    }

    impl Holder for Counter {
        fn read(&mut self) -> Result<Reading, atomos_tpm::Error> {
            if self.fails {
                return Err(elsewhere());
            }
            Ok(match (self.count, self.begun) {
                (None, _) => Reading::Undefined,
                (Some(count), Some(begun)) if count == begun => Reading::Begun(count),
                (Some(count), _) => Reading::Counted(count),
            })
        }

        fn asked(&mut self, asked: Asked) -> Result<(), Unanchored> {
            match asked {
                Asked::Nothing => {}
                Asked::Begin => {
                    self.count = Some(40);
                    self.begun = Some(40);
                }
                Asked::Raise(target) => self.count = Some(target),
            }
            Ok(())
        }
    }

    fn state() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-node-sites-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn recorded(state: &Path) -> Option<u64> {
        kept(state).expect("read")
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- a member's
    /// first start, its starts after, a power cut between a start's record
    /// and its raise. Oracle: `atomos_ledger::anchor`'s protocol: the
    /// counter never ahead of the state, the state one above it at most.
    #[test]
    fn every_start_is_kept_before_it_is_counted_and_a_cut_one_is_completed() {
        let state = state();
        let mut tpm = Counter::default();
        // The first start: the begin asked, and the counter begun.
        assert_eq!(started(&mut tpm, state.path()).expect("started"), BEGUN);
        assert_eq!((tpm.count, recorded(state.path())), (Some(40), Some(BEGUN)));
        // Each start after: one count above, recorded, then counted.
        assert_eq!(started(&mut tpm, state.path()).expect("started"), 41);
        assert_eq!(started(&mut tpm, state.path()).expect("started"), 42);
        assert_eq!((tpm.count, recorded(state.path())), (Some(42), Some(42)));
        // A power cut after a start's record, before its raise (K23): the
        // next start completes it, and counts its own.
        std::fs::write(state.path().join(RECORD), "43\n").expect("written");
        assert_eq!(started(&mut tpm, state.path()).expect("started"), 44);
        assert_eq!((tpm.count, recorded(state.path())), (Some(44), Some(44)));
    }

    /// Verifies: REQ-CLUSTER-322. Technique: fault injection, the
    /// breakers -- a state put back from before a start, the intent
    /// record removed, the data lost, a record that is no count, a TPM
    /// that does not answer. Oracle: `atomos_ledger::anchor::behind`.
    #[test]
    fn a_state_behind_its_counter_never_starts_and_is_said() {
        let state = state();
        let mut tpm = Counter {
            count: Some(44),
            begun: Some(40),
            fails: false,
        };
        // Put back from before the last start.
        std::fs::write(state.path().join(RECORD), "42\n").expect("written");
        let refused = started(&mut tpm, state.path()).expect_err("behind");
        assert!(matches!(refused, Refused::Behind { .. }));
        assert_eq!(
            refused.to_string(),
            "the member's state is behind its TPM counter (it records 42, the counter reads 44): \
             put back, cut, or its data lost -- it never votes again until it is readmitted as a \
             new member (the log is behind its anchor's counter -- put back, cut, or the TPM \
             cleared -- and is anchored again only by a pass that begins it anew)"
        );
        assert_eq!(tpm.count, Some(44), "nothing counted");
        // The intent record removed, or the data lost: no record under a
        // counted counter.
        std::fs::remove_file(state.path().join(RECORD)).expect("removed");
        assert!(
            started(&mut tpm, state.path())
                .expect_err("behind")
                .to_string()
                .contains("it records nothing, the counter reads 44")
        );
        // A begun counter under a record of the begin is no refusal; one
        // put back from before the begin is.
        let mut begun = Counter {
            count: Some(40),
            begun: Some(40),
            fails: false,
        };
        std::fs::write(state.path().join(RECORD), "0\n").expect("written");
        assert_eq!(started(&mut begun, state.path()).expect("started"), 41);
        // A record that is no count is said, never read as one.
        for text in ["", "41", "41\n\n", "x\n", "+41\n", "041\n"] {
            std::fs::write(state.path().join(RECORD), text).expect("written");
            assert!(
                matches!(started(&mut tpm, state.path()), Err(Refused::Record { .. })),
                "{text:?}"
            );
        }
        // A TPM that does not answer.
        std::fs::write(state.path().join(RECORD), "44\n").expect("written");
        tpm.fails = true;
        assert_eq!(
            atomos_error::said(&started(&mut tpm, state.path()).expect_err("silent")),
            format!(
                "the member's anchor in the TPM was not read or not counted: {}",
                elsewhere()
            )
        );
        // A counter at the most a TPM counts.
        let mut full = Counter {
            count: Some(u64::MAX),
            begun: Some(40),
            fails: false,
        };
        std::fs::write(state.path().join(RECORD), format!("{}\n", u64::MAX)).expect("written");
        assert!(matches!(
            started(&mut full, state.path()),
            Err(Refused::Exhausted)
        ));
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario. Oracle: the
    /// journal's lines -- a start said with its count, a refusal with its
    /// reason, a TPM not read with the anchor's.
    #[test]
    fn the_anchor_s_step_says_what_it_did_and_why_it_refused() {
        let state = state();
        let mut journal = atomos_journal::Recording::default();
        assert!(anchored(Counter::default(), state.path(), &mut journal));
        assert!(!anchored(
            Counter {
                fails: true,
                ..Counter::default()
            },
            state.path(),
            &mut journal
        ));
        let said: Vec<(atomos_journal::Priority, &str)> = journal
            .entries
            .iter()
            .map(|entry| (entry.priority, entry.text.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    atomos_journal::Priority::Info,
                    "atomos-node: the member's state is anchored at 0: it starts"
                ),
                (
                    atomos_journal::Priority::Error,
                    format!(
                        "atomos-node: the member's anchor in the TPM was not read or not counted: \
                         {}",
                        elsewhere()
                    )
                    .as_str()
                ),
            ]
        );
        // A record that is a directory is not read as one.
        let directory = state.path().join("a-directory");
        std::fs::create_dir_all(directory.join(RECORD)).expect("made");
        assert!(matches!(kept(&directory), Err(Refused::Record { .. })));
        // A state that is no directory: its record not opened, said.
        let file = state.path().join("a-file");
        std::fs::write(&file, "").expect("written");
        assert!(matches!(kept(&file), Err(Refused::Record { .. })));
        // A state whose directory is gone: nothing counted is recorded,
        // and the start is refused by its record.
        assert!(matches!(
            started(&mut Counter::default(), &state.path().join("gone")),
            Err(Refused::Record { .. })
        ));
    }

    /// Verifies: REQ-CLUSTER-322. Technique: equivalence partitioning over
    /// the counter's readings a state is behind -- begun, never counted.
    /// Oracle: `atomos_ledger::anchor::behind`, and the refusal's words.
    #[test]
    fn a_refusal_says_the_counter_as_it_reads() {
        let state = state();
        std::fs::write(state.path().join(RECORD), "5\n").expect("written");
        for (counter, reads) in [
            (
                Counter {
                    count: Some(40),
                    begun: Some(40),
                    fails: false,
                },
                "40, as it was begun",
            ),
            (Counter::default(), "never counted"),
        ] {
            let mut counter = counter;
            assert!(
                started(&mut counter, state.path())
                    .expect_err("behind")
                    .to_string()
                    .contains(&format!("it records 5, the counter reads {reads}")),
                "{reads}"
            );
        }
    }
}
